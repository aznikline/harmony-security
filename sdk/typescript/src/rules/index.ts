// RuleRunner: loads built-in + custom rules, executes them in parallel over
// the decompile artifacts, aggregates FindingCandidates, and dedupes by
// (ruleId, location). Rules are pure/deterministic; LLM verify is a separate
// stage.

import type { FindingCandidate, Rule, RuleContext, DecompileArtifacts } from "./types.js";
import type { Finding } from "../models.js";
import { fingerprintFinding } from "../contract.js";

// Built-in rules, grouped by domain. Each module exports a run*Rules function.
import { runCryptoRules, CRYPTO_RULE_IDS } from "./crypto.js";
import { runWebviewRules, WEBVIEW_RULE_IDS } from "./webview.js";
import { runPermsRules, PERMS_RULE_IDS } from "./perms.js";
import { runStorageRules, STORAGE_RULE_IDS } from "./storage.js";
import { runNetworkRules, NETWORK_RULE_IDS } from "./network.js";
import { runIntentRules, INTENT_RULE_IDS } from "./intent.js";

type RuleSeverity = "critical" | "high" | "medium" | "low";

interface InternalRule {
  readonly id: string;
  readonly severity: RuleSeverity;
  readonly run: (ctx: RuleContext) => FindingCandidate[] | Promise<FindingCandidate[]>;
}

/** The built-in rule set, executed in registry order. */
export const BUILTIN_RULES: readonly InternalRule[] = [
  { id: "crypto", severity: "high" as const, run: (ctx) => runCryptoRules(ctx.artifacts) },
  { id: "webview", severity: "high" as const, run: (ctx) => runWebviewRules(ctx.artifacts) },
  { id: "perms", severity: "medium" as const, run: (ctx) => runPermsRules(ctx.artifacts) },
  { id: "storage", severity: "high" as const, run: (ctx) => runStorageRules(ctx.artifacts) },
  { id: "network", severity: "high" as const, run: (ctx) => runNetworkRules(ctx.artifacts) },
  { id: "intent", severity: "medium" as const, run: (ctx) => runIntentRules(ctx.artifacts) },
];

export interface RuleRunnerOptions {
  /** Custom rules to run in addition to (or instead of) the built-ins. */
  readonly customRules?: readonly Rule[];
  /** When true, skip the built-in rule set. */
  readonly skipBuiltin?: boolean;
  /** Cap the number of candidates per rule (default 200). */
  readonly maxPerRule?: number;
}

/**
 * Run the rule set over decompile artifacts. Returns FindingCandidates with
 * evidence, ready for LLM verification. Each candidate keeps the rule's
 * declared severity and confidence; no LLM is consulted here.
 */
export class RuleRunner {
  private readonly rules: readonly InternalRule[];

  constructor(options: RuleRunnerOptions = {}) {
    const builtins = options.skipBuiltin ? [] : BUILTIN_RULES;
    const customs: InternalRule[] = (options.customRules ?? []).map((r) => ({
      id: r.id,
      severity: r.severity,
      run: (ctx) => r.run(ctx),
    }));
    this.rules = [...builtins, ...customs];
  }

  async run(ctx: RuleContext): Promise<readonly FindingCandidate[]> {
    const maxPerRule = 200;
    const collected: FindingCandidate[] = [];
    for (const rule of this.rules) {
      if (ctx.signal?.aborted) break;
      try {
        const candidates = await rule.run(ctx);
        const capped = candidates.slice(0, maxPerRule);
        for (const c of capped) {
          collected.push({ ...c, ruleId: c.ruleId || rule.id });
        }
      } catch {
        // A failing rule must not abort the whole scan; emit nothing for it.
        // (In production, this would be logged.)
      }
    }
    return dedupeCandidates(collected);
  }
}

/**
 * Promote candidates to Findings (in rule-only mode, every candidate becomes a
 * confirmed finding). Assigns stable SHA-256 fingerprints via the contract
 * module so the anti-forgery check in loadContract() passes.
 */
export function candidatesToFindings(
  candidates: readonly FindingCandidate[],
  scanId: string,
): readonly Finding[] {
  const findings: Finding[] = candidates.map((c) => {
    const proto: Finding = {
      id: "", // filled by fingerprint
      ruleId: c.ruleId,
      severity: c.severity,
      confidence: c.confidence,
      status: "confirmed",
      title: c.title,
      message: c.message,
      location: c.location,
      evidence: c.evidence,
      source: "rule",
    };
    const id = fingerprintFinding(proto);
    return { ...proto, id };
  });
  return dedupeFindings(findings);
}

/** Dedupe candidates by (ruleId, file, method). */
function dedupeCandidates(list: readonly FindingCandidate[]): FindingCandidate[] {
  const seen = new Set<string>();
  const out: FindingCandidate[] = [];
  for (const c of list) {
    const key = `${c.ruleId}|${c.location.file}|${c.location.method ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(c);
  }
  return out;
}

/** Dedupe findings by their (now-computed) fingerprint id. */
function dedupeFindings(list: readonly Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of list) {
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    out.push(f);
  }
  return out;
}

// Re-export rule IDs for documentation / SARIF rule table.
export {
  CRYPTO_RULE_IDS,
  WEBVIEW_RULE_IDS,
  PERMS_RULE_IDS,
  STORAGE_RULE_IDS,
  NETWORK_RULE_IDS,
  INTENT_RULE_IDS,
};

export type { Rule, RuleContext, FindingCandidate, DecompileArtifacts };
export type { Finding };
