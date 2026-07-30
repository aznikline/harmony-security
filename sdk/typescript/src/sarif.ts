// SARIF 2.1.0 output. Produces a SARIF log consumable by GitHub Code Scanning,
// VS Code, and other SARIF-aware tooling. Maps findings → results, ruleIds →
// the reportingDescriptors in the run's tool driver.

import type { Finding, FindingsDocument, ScanManifest } from "./models.js";

interface SarifLocationPhysical {
  readonly artifactLocation: { readonly uri: string; readonly uriBaseId?: string };
  readonly region?: { readonly startLine?: number; readonly snippet?: { readonly text: string } };
}

interface SarifResult {
  readonly ruleId: string;
  readonly level: "error" | "warning" | "note" | "none";
  readonly message: { readonly text: string };
  readonly locations: readonly SarifLocationPhysical[];
  readonly partialFingerprints?: { readonly "harmony-security/v1": string };
  readonly fixes?: readonly { readonly description: { readonly text: string }; readonly artifactChanges: readonly { readonly artifactLocation: { readonly uri: string }; readonly replacements: readonly { readonly deletedRegion: { readonly charLength?: number }; readonly insertedContent: { readonly text: string } }[] }[] }[];
}

const SEVERITY_TO_LEVEL: Record<string, "error" | "warning" | "note" | "none"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  none: "none",
};

export interface SarifLog {
  readonly $schema: string;
  readonly version: "2.1.0";
  readonly runs: readonly {
    readonly tool: {
      readonly driver: {
        readonly name: string;
        readonly version: string;
        readonly informationUri: string;
        readonly rules: readonly {
          readonly id: string;
          readonly name: string;
          readonly shortDescription: { readonly text: string };
          readonly defaultConfiguration: { readonly level: string };
        }[];
      };
    };
    readonly results: readonly SarifResult[];
  }[];
}

/** Convert findings + manifest into a SARIF 2.1.0 log object. */
export function buildSarif(findings: FindingsDocument, manifest: ScanManifest): SarifLog {
  const rulesMap = new Map<string, { id: string; name: string; desc: string; level: string }>();
  for (const f of findings.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        desc: f.title,
        level: SEVERITY_TO_LEVEL[f.severity] ?? "note",
      });
    }
  }

  const results: SarifResult[] = findings.findings.map((f: Finding) => ({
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
    partialFingerprints: { "harmony-security/v1": f.id },
  }));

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
            rules: [...rulesMap.values()].map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.desc },
              defaultConfiguration: { level: r.level },
            })),
          },
        },
        results,
      },
    ],
  };
}

/** Serialize SARIF to a pretty-printed string for writing to disk. */
export function serializeSarif(log: SarifLog): string {
  return JSON.stringify(log, null, 2);
}
