// Scan history: read-only views over the persistent scan store at
// <stateDir>/scans/<target-label>/<scanId>/. Each scan dir holds
// scan-manifest.json + findings.json + coverage.json + report.md.
//
// No writes here — scans are written by api.ts; this module only reads &
// summarizes. Tolerant: malformed/missing dirs are skipped, never throw.

import { readdir, readFile, stat } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { ScanManifest, FindingsDocument, Finding, SeverityLevel } from "./models.js";

export interface ScanSummary {
  readonly target: string;        // the target-label dir name
  readonly scanId: string;        // the scanId subdir
  readonly scanDir: string;
  readonly mode?: string;
  readonly bundleName?: string;
  readonly archiveSha256?: string;
  readonly completedAt?: string | null;
  readonly findingCount: number;
  readonly severityBreakdown: Record<string, number>;
  readonly lastModified: string; // ISO mtime of the scan dir (newest proxy)
}

export interface FindingDetail {
  readonly scanId: string;
  readonly scanDir: string;
  readonly target: string;
  readonly finding: Finding;
}

function severityBreakdown(findings: readonly Finding[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of findings) {
    if (f.status === "false-positive") continue; // exclude FPs from the count
    out[f.severity] = (out[f.severity] ?? 0) + 1;
  }
  return out;
}

async function readJson<T>(path: string): Promise<T | null> {
  try {
    if (!existsSync(path)) return null;
    return JSON.parse(await readFile(path, "utf8")) as T;
  } catch {
    return null;
  }
}

/**
 * List the most recent scan for each target under <stateDir>/scans/.
 * Returns one summary per target (the newest scanId dir by mtime).
 */
export async function listScans(stateDir: string): Promise<ScanSummary[]> {
  const scansRoot = join(stateDir, "scans");
  if (!existsSync(scansRoot)) return [];

  let targetDirs: import("node:fs").Dirent[];
  try {
    targetDirs = await readdir(scansRoot, { withFileTypes: true });
  } catch {
    return [];
  }

  const summaries: ScanSummary[] = [];
  for (const td of targetDirs) {
    if (!td.isDirectory()) continue;
    const targetPath = join(scansRoot, td.name);
    let scanIdDirs: import("node:fs").Dirent[];
    try {
      scanIdDirs = await readdir(targetPath, { withFileTypes: true });
    } catch {
      continue;
    }
    // Pick the newest scanId dir by mtime.
    let newest: { name: string; mtime: number; path: string } | null = null;
    for (const sd of scanIdDirs) {
      if (!sd.isDirectory()) continue;
      const p = join(targetPath, sd.name);
      try {
        const st = await stat(p);
        if (!newest || st.mtimeMs > newest.mtime) {
          newest = { name: sd.name, mtime: st.mtimeMs, path: p };
        }
      } catch {
        continue;
      }
    }
    if (!newest) continue;

    const manifest = await readJson<ScanManifest>(join(newest.path, "scan-manifest.json"));
    const findings = await readJson<FindingsDocument>(join(newest.path, "findings.json"));
    const fl = findings?.findings ?? [];
    summaries.push({
      target: td.name,
      scanId: newest.name,
      scanDir: newest.path,
      mode: manifest?.scan.mode,
      bundleName: manifest?.target.appModel ? undefined : undefined,
      archiveSha256: manifest?.target.archiveSha256,
      completedAt: manifest?.scan.completedAt,
      findingCount: fl.filter((f) => f.status !== "false-positive").length,
      severityBreakdown: severityBreakdown(fl),
      lastModified: new Date(newest.mtime).toISOString(),
    });
  }
  return summaries.sort((a, b) => b.lastModified.localeCompare(a.lastModified));
}

/**
 * Find a specific scan by scanId across all target dirs.
 * Returns manifest + findings detail, or null if not found.
 */
export async function showScan(stateDir: string, scanId: string): Promise<{
  summary: ScanSummary;
  findings: readonly Finding[];
  manifest: ScanManifest | null;
} | null> {
  const scansRoot = join(stateDir, "scans");
  if (!existsSync(scansRoot)) return null;

  let targetDirs: import("node:fs").Dirent[];
  try {
    targetDirs = await readdir(scansRoot, { withFileTypes: true });
  } catch {
    return null;
  }

  for (const td of targetDirs) {
    if (!td.isDirectory()) continue;
    const candidate = join(scansRoot, td.name, scanId);
    if (!existsSync(candidate)) continue;

    const manifest = await readJson<ScanManifest>(join(candidate, "scan-manifest.json"));
    const findingsDoc = await readJson<FindingsDocument>(join(candidate, "findings.json"));
    const findings = findingsDoc?.findings ?? [];
    let st;
    try {
      st = await stat(candidate);
    } catch {
      continue;
    }
    return {
      summary: {
        target: td.name,
        scanId,
        scanDir: candidate,
        mode: manifest?.scan.mode,
        archiveSha256: manifest?.target.archiveSha256,
        completedAt: manifest?.scan.completedAt,
        findingCount: findings.filter((f) => f.status !== "false-positive").length,
        severityBreakdown: severityBreakdown(findings),
        lastModified: new Date(st.mtimeMs).toISOString(),
      },
      findings,
      manifest,
    };
  }
  return null;
}

/**
 * Find a single finding by its fingerprint across all scans. Returns the
 * finding + the scan it came from.
 */
export async function findFinding(
  stateDir: string,
  findingId: string,
): Promise<FindingDetail | null> {
  const scansRoot = join(stateDir, "scans");
  if (!existsSync(scansRoot)) return null;
  let targetDirs: import("node:fs").Dirent[];
  try {
    targetDirs = await readdir(scansRoot, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const td of targetDirs) {
    if (!td.isDirectory()) continue;
    const targetPath = join(scansRoot, td.name);
    let scanIdDirs: import("node:fs").Dirent[];
    try {
      scanIdDirs = await readdir(targetPath, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const sd of scanIdDirs) {
      if (!sd.isDirectory()) continue;
      const findingsPath = join(targetPath, sd.name, "findings.json");
      const doc = await readJson<FindingsDocument>(findingsPath);
      if (!doc) continue;
      const f = doc.findings.find((x) => x.id === findingId);
      if (f) {
        return { scanId: sd.name, scanDir: join(targetPath, sd.name), target: td.name, finding: f };
      }
    }
  }
  return null;
}

export { readFile };
export type { SeverityLevel };
