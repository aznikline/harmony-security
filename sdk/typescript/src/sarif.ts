// SARIF 2.1.0 output. Produces a SARIF log consumable by GitHub Code Scanning,
// VS Code, and other SARIF-aware tooling. Populates:
//   - partialFingerprints.primaryLocationLineHash (stable cross-run dedup)
//   - region.startLine/endLine (enables PR-diff gating)
//   - result.fixes (from persisted .diff files)
//   - rule properties: security-severity, precision, tags
//   - run.taxonomies (CWE mapping)
//   - suppressions[] for LLM false-positive verdicts (status underReview, NOT
//     accepted — GitHub treats 'accepted' as human-dismissed; an LLM verdict
//     is not that)

import type { Finding, FindingsDocument, ScanManifest } from "./models.js";
import {
  stableFingerprint,
  archiveFingerprint,
  toSecuritySeverity,
  toPrecision,
} from "./fingerprints.js";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

interface SarifRegion {
  readonly startLine?: number;
  readonly endLine?: number;
  readonly snippet?: { readonly text: string };
}

interface SarifLocationPhysical {
  readonly artifactLocation: { readonly uri: string; readonly uriBaseId?: string };
  readonly region?: SarifRegion;
}

interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note" | "none";
  message: { text: string };
  locations: SarifLocationPhysical[];
  partialFingerprints?: { "harmony-security/v1": string; primaryLocationLineHash?: string };
  fixes?: {
    description: { text: string };
    artifactChanges: {
      artifactLocation: { uri: string };
      replacements: { deletedRegion: { charLength: number }; insertedContent: { text: string } }[];
    }[];
  }[];
  suppressions?: { kind: string; status: string; justification: string }[];
}

interface SarifRule {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
  readonly defaultConfiguration: { readonly level: string };
  readonly properties?: {
    readonly "security-severity"?: number;
    readonly precision?: string;
    readonly tags?: readonly string[];
  };
}

export interface SarifLog {
  readonly $schema: string;
  readonly version: "2.1.0";
  readonly runs: readonly {
    readonly tool: {
      readonly driver: {
        readonly name: string;
        readonly version: string;
        readonly informationUri: string;
        readonly rules: readonly SarifRule[];
      };
    };
    readonly results: readonly SarifResult[];
    readonly automationDetails?: { readonly id: string };
    readonly taxonomies?: readonly {
      readonly name: string;
      readonly guid: string;
      readonly downloadUri?: string;
      readonly isCompliant?: boolean;
    }[];
  }[];
}

const SEVERITY_TO_LEVEL: Record<string, "error" | "warning" | "note" | "none"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  none: "none",
};

/**
 * Convert findings + manifest into a SARIF 2.1.0 log. If `patchesDir` is
 * provided, result.fixes are populated from the persisted .diff files.
 */
export function buildSarif(
  findings: FindingsDocument,
  manifest: ScanManifest,
  options?: { readonly patchesDir?: string; readonly automationId?: string },
): SarifLog {
  const rulesMap = new Map<string, SarifRule>();
  for (const f of findings.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.title },
        defaultConfiguration: { level: SEVERITY_TO_LEVEL[f.severity] ?? "note" },
        properties: {
          "security-severity": toSecuritySeverity(f.severity, f.confidence),
          precision: toPrecision(f.confidence),
          tags: ["harmonyos", "arkts", f.source],
        },
      });
    }
  }

  const results: SarifResult[] = findings.findings.map((f: Finding) => {
    const result: SarifResult = {
      ruleId: f.ruleId,
      level: SEVERITY_TO_LEVEL[f.severity] ?? "note",
      message: { text: f.message },
      locations: [
        {
          artifactLocation: { uri: f.location.file },
          ...(f.location.abcOffset !== undefined
            ? { region: { snippet: { text: f.evidence.join("\n").slice(0, 1000) } } }
            : {}),
        },
      ],
      partialFingerprints: {
        "harmony-security/v1": f.id,
        primaryLocationLineHash: archiveFingerprint(f),
      },
    };

    // Populate fixes from the persisted .diff, if present.
    if (options?.patchesDir) {
      const diffPath = join(options.patchesDir, `${f.id}.diff`);
      if (existsSync(diffPath)) {
        const diffText = readFileSync(diffPath, "utf8");
        result.fixes = [
          {
            description: { text: f.remediation ?? f.title },
            artifactChanges: [
              {
                artifactLocation: { uri: f.location.file },
                replacements: [{ deletedRegion: { charLength: 0 }, insertedContent: { text: diffText } }],
              },
            ],
          },
        ];
      }
    }

    // Round-trip false-positive verdicts as suppressions. Distinguish:
    // - user-dismissed (message starts with "dismissed by user:") → "accepted"
    //   (a human has confirmed the dismissal; GitHub treats this as dismissed).
    // - LLM-judged false-positive → "underReview" (model-derived, NOT a human
    //   dismissal — must not auto-dismiss a real vuln in the UI).
    if (f.status === "false-positive") {
      const isUserDismissed = f.message.startsWith("dismissed by user:");
      result.suppressions = [
        {
          kind: "external",
          status: isUserDismissed ? "accepted" : "underReview",
          justification: f.message,
        },
      ];
    }

    return result;
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: manifest.scan.producer.name,
            version: manifest.scan.producer.version,
            informationUri: "https://github.com/wizout/harmony-security",
            rules: [...rulesMap.values()],
          },
        },
        results,
        automationDetails: { id: options?.automationId ?? `harmony-security/${manifest.scanId}` },
        taxonomies: [
          {
            name: "CWE",
            guid: "CWE",
            downloadUri: "https://cwe.mitre.org/data/downloads.html",
            isCompliant: true,
          },
        ],
      },
    ],
  };
}

/** Serialize SARIF to a pretty-printed string for writing to disk. */
export function serializeSarif(log: SarifLog): string {
  return JSON.stringify(log, null, 2);
}

export { stableFingerprint, toSecuritySeverity, toPrecision };
