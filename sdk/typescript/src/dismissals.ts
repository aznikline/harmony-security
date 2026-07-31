// User dismissals: a persistent, cross-scan list of findings the user has
// marked as false-positives. Stored at <stateDir>/dismissals.json (mode 0600),
// keyed by finding SHA-256 fingerprint.
//
// Distinct from the LLM triage cache: these are HUMAN-confirmed dismissals,
// surfaced in SARIF with suppression status "accepted" (vs the LLM's
// "underReview"). A dismissed candidate skips the LLM entirely and is emitted
// directly as a false-positive finding.

import { readFile, writeFile, mkdir, access } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";

export interface Dismissal {
  readonly reason: string;
  readonly dismissedAt: string; // ISO timestamp (caller-supplied)
  readonly source: "user";
  /** Optional: which scan the dismissal originated from (for traceability). */
  readonly originScanId?: string;
}

export type DismissalMap = Record<string, Dismissal>; // fingerprint → Dismissal

const DISMISSALS_FILE = "dismissals.json";

function dismissalsPath(stateDir: string): string {
  return join(stateDir, DISMISSALS_FILE);
}

/** Load the persistent dismissal map. Best-effort: corrupt/missing → empty. */
export async function loadDismissals(stateDir: string | undefined): Promise<DismissalMap> {
  if (!stateDir) return {};
  const path = dismissalsPath(stateDir);
  try {
    if (!existsSync(path)) return {};
    const data = await readFile(path, "utf8");
    const parsed = JSON.parse(data);
    return (parsed && typeof parsed === "object") ? (parsed as DismissalMap) : {};
  } catch {
    return {};
  }
}

/** Write the dismissal map (mode 0600). Best-effort: never throws. */
export async function saveDismissals(stateDir: string | undefined, map: DismissalMap): Promise<void> {
  if (!stateDir) return;
  try {
    await mkdir(stateDir, { recursive: true, mode: 0o700 });
    await writeFile(dismissalsPath(stateDir), JSON.stringify(map, null, 2), { mode: 0o600 });
  } catch {
    // Best-effort: a write failure must not block a scan or CLI command.
  }
}

/**
 * Add a dismissal for a finding fingerprint. Returns the updated map.
 * If already dismissed, overwrites the reason/timestamp.
 */
export function addDismissal(
  map: DismissalMap,
  fingerprint: string,
  reason: string,
  dismissedAt: string,
  originScanId?: string,
): DismissalMap {
  return {
    ...map,
    [fingerprint]: { reason, dismissedAt, source: "user", ...(originScanId ? { originScanId } : {}) },
  };
}

/** Remove a dismissal. Returns the updated map (entry removed if present). */
export function removeDismissal(map: DismissalMap, fingerprint: string): DismissalMap {
  if (!(fingerprint in map)) return map;
  const out: DismissalMap = { ...map };
  delete out[fingerprint];
  return out;
}

/** True if the fingerprint is dismissed. Returns the dismissal if so. */
export function isDismissed(
  map: DismissalMap,
  fingerprint: string,
): Dismissal | null {
  return map[fingerprint] ?? null;
}
