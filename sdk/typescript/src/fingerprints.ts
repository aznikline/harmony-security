// Stable finding fingerprints for SARIF. Two strategies:
//
// 1. source targets (.ets): MIT-style rolling hash over normalized source
//    lines at the finding's location — stable across re-runs and re-formats
//    that touch only whitespace. (github/codeql-action uses this approach,
//    MIT-licensed; this is a from-scratch implementation, not copied.)
// 2. archive targets (.hap/.abc): hash of (ruleId, normalized
//    classRef+method+abcOffset) WITHOUT volatile pcode/evidence — decompiler
//    version updates (abcde/dayu) reformat pcode, so evidence-based hashes
//    would churn identity. The stable key is the logical location only.
//
// Both are emitted as partialFingerprints alongside the existing vendor key,
// so consumers (GitHub Code Scanning) can dedup across runs.

import { createHash } from "node:crypto";
import type { Finding } from "./models.js";

/**
 * Normalize a source line for hashing: trim trailing whitespace, collapse
 * runs of internal whitespace. Makes the hash survive reformats that don't
 * change semantics.
 */
function normalizeLine(line: string): string {
  return line.trim().replace(/\s+/g, " ");
}

/**
 * Compute a stable hash for a source-code finding: rolling hash over the
 * normalized source lines around the location. Returns a hex string.
 *
 * If the source file isn't available (archive target), this returns null —
 * the caller falls back to the archive-stable key.
 */
export function primaryLocationLineHash(finding: Finding, sourceLines?: readonly string[]): string | null {
  // Archive target → no source lines, caller must use archiveFingerprint.
  if (finding.location.file.endsWith(".abc") || finding.location.file.endsWith(".hap")) {
    return null;
  }
  if (!sourceLines || sourceLines.length === 0) return null;
  // Use up to 3 normalized lines starting at the finding's location.
  // (FindingLocation has no line number for .abc-derived findings; for source
  // scans the file + method anchor is the stable part.)
  const anchor = finding.location.method ?? finding.location.file;
  const material = [
    finding.ruleId,
    anchor,
    ...sourceLines.slice(0, 3).map(normalizeLine),
  ].join("|");
  return createHash("sha256").update(material).digest("hex");
}

/**
 * Compute a stable fingerprint for an archive-target finding: hash of
 * (ruleId, classRef, method, abcOffset) — the logical location, WITHOUT
 * pcode/evidence which are volatile across decompiler versions.
 */
export function archiveFingerprint(finding: Finding): string {
  const material = [
    finding.ruleId,
    finding.location.classRef ?? "",
    finding.location.method ?? "",
    finding.location.abcOffset?.toString(16) ?? "",
  ].join("|");
  return createHash("sha256").update(material).digest("hex");
}

/**
 * The best stable fingerprint for a finding, by target type.
 */
export function stableFingerprint(finding: Finding, sourceLines?: readonly string[]): string {
  return primaryLocationLineHash(finding, sourceLines) ?? archiveFingerprint(finding);
}

/**
 * Map harmony-security's severity + confidence to a SARIF security-severity
 * (0-10) per GitHub Code Scanning. Deterministic so consumers see consistent
 * ordering. Low confidence nudges the severity down.
 */
export function toSecuritySeverity(
  severity: "critical" | "high" | "medium" | "low" | "none",
  confidence: "high" | "medium" | "low",
): number {
  const base: Record<string, number> = {
    critical: 9.5,
    high: 7.5,
    medium: 5.0,
    low: 2.5,
    none: 0,
  };
  const nudge: Record<string, number> = { high: 0, medium: -0.5, low: -1.0 };
  const v = base[severity] + nudge[confidence];
  return Math.max(0, Math.min(10, Math.round(v * 10) / 10));
}

/** Map confidence to SARIF precision. */
export function toPrecision(confidence: "high" | "medium" | "low"): "very-high" | "high" | "medium" | "low" {
  return confidence === "high" ? "high" : confidence === "medium" ? "medium" : "low";
}
