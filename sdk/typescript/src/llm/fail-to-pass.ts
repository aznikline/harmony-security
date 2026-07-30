// FAIL_TO_PASS acceptance gate: after a patch is applied + builds, re-run the
// originating rule family and confirm the finding (by its SHA-256 fingerprint)
// no longer fires AND no new rule finding was introduced. This is the
// SWE-bench FAIL_TO_PASS analog — a patch that compiles but does not close the
// finding (or introduces a new one) must NOT be marked applied.
//
// Honest boundary (documented in the spec): this gate is only sound when the
// rule family operates on the patched source directly. harmony-security's rules
// consume decompile artifacts (from .abc), and a source patch (.ets) requires
// recompilation to .abc before rules can re-evaluate — which is often
// unavailable in the scan environment. Therefore:
//   - archive targets (.hap/.abc): gate SKIPPED (binary can't be patched anyway;
//     patchFinding returns suggestion-only, never reaches here).
//   - source targets (.ets) WITHOUT a re-run capability: gate SKIPPED with a
//     documented reason (we do not falsely claim the fix is verified).
//   - source targets WITH a re-run injected (rare, requires a build pipeline
//     that produces .abc): gate RUNS.
//
// The gate never silently accepts an unverifiable patch — it either verifies
// (runs the re-scan) or explicitly skips with a reason.

import type { Finding } from "../models.js";
import type { FindingCandidate } from "../rules/types.js";
import { fingerprintFinding } from "../contract.js";
import { PatchFailedError } from "../errors.js";

export interface FailToPassOptions {
  /** The finding the patch claims to fix. */
  readonly finding: Finding;
  /** A re-run that produces fresh candidates after the patch. If not provided,
   *  the gate is skipped (source recompilation unavailable). */
  readonly reRun?: () => Promise<readonly FindingCandidate[]>;
  readonly signal?: AbortSignal;
}

export interface FailToPassResult {
  /** True = the finding is gone and no new finding introduced → patch passes. */
  readonly passed: boolean;
  /** "verified" | "skipped" | "failed" */
  readonly outcome: "verified" | "skipped" | "failed";
  readonly reason: string;
  /** If failed, the candidates still present (including the original, if it
   *  re-fires) and any new ones. */
  readonly remainingCandidates?: readonly FindingCandidate[];
}

/**
 * Run the FAIL_TO_PASS gate. If reRun is not provided, the gate is SKIPPED
 * with a documented reason (we never silently accept an unverifiable patch —
 * the caller must decide how to surface a skipped gate).
 */
export async function failToPassGate(options: FailToPassOptions): Promise<FailToPassResult> {
  // Archive target finding — can't happen here (patchFinding short-circuits
  // archive targets to suggestion-only), but guard anyway.
  const f = options.finding;
  if (f.location.file.endsWith(".abc") || f.location.file.endsWith(".hap")) {
    return {
      passed: false,
      outcome: "skipped",
      reason: "archive target: FAIL_TO_PASS gate not applicable (binary patching forbidden)",
    };
  }

  if (!options.reRun) {
    return {
      passed: false,
      outcome: "skipped",
      reason:
        "source target: no re-run capability injected — would require .ets→.abc recompilation to re-evaluate rules; gate skipped to avoid falsely claiming verification",
    };
  }

  // Re-run the rules on the patched tree.
  let freshCandidates: readonly FindingCandidate[];
  try {
    freshCandidates = await options.reRun();
  } catch (err) {
    return {
      passed: false,
      outcome: "failed",
      reason: `re-run failed: ${(err as Error).message}`,
    };
  }

  if (options.signal?.aborted) {
    return { passed: false, outcome: "skipped", reason: "aborted" };
  }

  // Does the original finding's fingerprint still appear?
  const originalFp = f.id; // the finding's id IS its fingerprint (contract.ts)
  const stillPresent = freshCandidates.some((c) => {
    // Recompute the candidate's fingerprint the same way the finding was built.
    const proto = {
      id: "",
      ruleId: c.ruleId,
      severity: c.severity,
      confidence: c.confidence,
      status: "confirmed" as const,
      title: c.title,
      message: c.message,
      location: c.location,
      evidence: c.evidence,
      source: "rule" as const,
    };
    return fingerprintFinding(proto) === originalFp;
  });

  if (stillPresent) {
    return {
      passed: false,
      outcome: "failed",
      reason: "FAIL_TO_PASS: the finding still fires after the patch (fix did not close it)",
      remainingCandidates: freshCandidates,
    };
  }

  // Did the patch introduce NEW findings (same rule family, new location)?
  // We can't perfectly distinguish "new" from "pre-existing-but-untouched";
  // a conservative check: any candidate whose ruleId matches the patched
  // finding's ruleId but at a NEW location. This catches a patch that, e.g.,
  // hardcoded a key elsewhere while fixing the original.
  const newFromSameRule = freshCandidates.filter((c) => c.ruleId === f.ruleId);
  if (newFromSameRule.length > 0) {
    return {
      passed: false,
      outcome: "failed",
      reason: `FAIL_TO_PASS: patch introduced ${newFromSameRule.length} new finding(s) from the same rule (${f.ruleId})`,
      remainingCandidates: newFromSameRule,
    };
  }

  return {
    passed: true,
    outcome: "verified",
    reason: "FAIL_TO_PASS: original finding gone, no new same-rule finding introduced",
  };
}

/** Convenience: a gate that always skips (for callers that want the reason). */
export function skippedGate(finding: Finding, reason: string): FailToPassResult {
  return { passed: false, outcome: "skipped", reason };
}

export { PatchFailedError };
