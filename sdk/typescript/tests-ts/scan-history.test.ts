// Tests for scan-history: listScans/showScan/findFinding over a synthetic
// scan store. No real scans needed — we build the on-disk layout directly.

import { test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { listScans, showScan, findFinding } from "../src/scan-history.js";
import { fingerprintFinding } from "../src/contract.js";
import type { Finding, ScanManifest, FindingsDocument, CoverageDocument } from "../src/models.js";

let stateDir: string;
beforeEach(async () => { stateDir = await mkdtemp(join(tmpdir(), "hmsh-")); });
afterEach(async () => { await rm(stateDir, { recursive: true, force: true }); });

async function writeScan(target: string, scanId: string, findings: Finding[], mode = "standard", completedAt = "2026-07-30T00:00:00Z") {
  const d = join(stateDir, "scans", target, scanId);
  await mkdir(d, { recursive: true, mode: 0o700 });
  const manifest: ScanManifest = {
    scanId,
    target: { kind: "hap", path: target, archiveSha256: "abc" },
    scan: { mode, producer: { name: "harmony-security", version: "0.1.0" }, startedAt: completedAt, completedAt, toolchain: { abcdeJar: null, dayuDir: null, dayuPython: null, arkDisasm: false }, config: {} },
  };
  const findingsDoc: FindingsDocument = { scanId, findings };
  const coverage: CoverageDocument = { scanId, include: [], exclude: [], entries: [] };
  await writeFile(join(d, "scan-manifest.json"), JSON.stringify(manifest), { mode: 0o600 });
  await writeFile(join(d, "findings.json"), JSON.stringify(findingsDoc), { mode: 0o600 });
  await writeFile(join(d, "coverage.json"), JSON.stringify(coverage), { mode: 0o600 });
}

function makeFinding(ruleId: string, severity: "critical" | "high" | "medium" | "low", evidence: string[]): Finding {
  const proto: Finding = {
    id: "",
    ruleId, severity, confidence: "high", status: "confirmed",
    title: "t", message: "m", location: { file: "a.abc" }, evidence, source: "rule",
  };
  return { ...proto, id: fingerprintFinding(proto) };
}

test("listScans returns the newest scan per target, sorted by recency", async () => {
  const f1 = makeFinding("HMOS-CRYPTO-001", "high", ["k"]);
  await writeScan("app.hap", "scan-old", [f1], "standard", "2026-07-29T00:00:00Z");
  await writeScan("app.hap", "scan-new", [f1], "standard", "2026-07-30T00:00:00Z");
  await writeScan("other.hap", "scan-other", [], "deep", "2026-07-28T00:00:00Z");

  const scans = await listScans(stateDir);
  expect(scans.length).toBe(2); // one per target
  // newest first (by mtime; the "new" scan was written last)
  expect(scans[0].target).toBe("app.hap");
  expect(scans[0].scanId).toBe("scan-new");
  expect(scans[0].findingCount).toBe(1);
  expect(scans[0].severityBreakdown.high).toBe(1);
  expect(scans[1].target).toBe("other.hap");
});

test("listScans on empty state returns []", async () => {
  expect(await listScans(stateDir)).toEqual([]);
});

test("listScans excludes false-positive findings from the count", async () => {
  const real = makeFinding("HMOS-CRYPTO-001", "high", ["k"]);
  const fp: Finding = { ...real, id: "fp1", status: "false-positive" };
  await writeScan("app.hap", "s1", [real, fp]);
  const scans = await listScans(stateDir);
  expect(scans[0].findingCount).toBe(1); // only the real one
});

test("showScan returns manifest + findings detail by scanId", async () => {
  const f = makeFinding("HMOS-NET-001", "medium", ["http://x"]);
  await writeScan("app.hap", "s1", [f]);
  const r = await showScan(stateDir, "s1");
  expect(r).not.toBeNull();
  expect(r!.summary.scanId).toBe("s1");
  expect(r!.summary.target).toBe("app.hap");
  expect(r!.findings.length).toBe(1);
  expect(r!.findings[0].ruleId).toBe("HMOS-NET-001");
  expect(r!.manifest?.scan.mode).toBe("standard");
});

test("showScan returns null for unknown scanId", async () => {
  expect(await showScan(stateDir, "nope")).toBeNull();
});

test("findFinding locates a finding by fingerprint across scans", async () => {
  const f = makeFinding("HMOS-CRYPTO-001", "high", ["secret"]);
  await writeScan("app.hap", "s1", [f]);
  const r = await findFinding(stateDir, f.id);
  expect(r).not.toBeNull();
  expect(r!.finding.id).toBe(f.id);
  expect(r!.finding.ruleId).toBe("HMOS-CRYPTO-001");
  expect(r!.scanId).toBe("s1");
  expect(r!.target).toBe("app.hap");
});

test("findFinding returns null for unknown id", async () => {
  const f = makeFinding("HMOS-CRYPTO-001", "high", ["k"]);
  await writeScan("app.hap", "s1", [f]);
  expect(await findFinding(stateDir, "nonexistent")).toBeNull();
});

test("listScans tolerates a malformed manifest (skips, doesn't throw)", async () => {
  await mkdir(join(stateDir, "scans", "app.hap", "s1"), { recursive: true });
  await writeFile(join(stateDir, "scans", "app.hap", "s1", "scan-manifest.json"), "{not json");
  // No findings.json — should still produce a summary with 0 findings.
  const scans = await listScans(stateDir);
  expect(scans.length).toBe(1);
  expect(scans[0].findingCount).toBe(0);
});
