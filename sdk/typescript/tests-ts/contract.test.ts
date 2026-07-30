// Unit tests for contract validation (anti-forgery boundary) and targets.

import { test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, mkdir, writeFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fingerprintFinding, loadContract } from "../src/contract.js";
import { ContractValidationError, IncompleteScanError } from "../src/errors.js";
import { normalizeTarget, isHarmonyArchive, validateMode } from "../src/targets.js";
import { archiveSha256 } from "../src/targets.js";
import type { Finding, ScanManifest, FindingsDocument, CoverageDocument } from "../src/models.js";

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "hmsc-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function writeScan(scanDir: string, opts: {
  manifest?: Partial<ScanManifest>;
  findings?: Finding[];
  coverage?: Partial<CoverageDocument>;
} = {}) {
  await mkdir(scanDir, { recursive: true });
  const scanId = opts.manifest?.scanId ?? "scan-test";
  const manifest: ScanManifest = {
    scanId,
    target: { kind: "hap", path: "app.hap", ...(opts.manifest?.target ?? {}) },
    scan: {
      mode: "standard",
      producer: { name: "harmony-security", version: "0.1.0" },
      startedAt: "2026-07-30T00:00:00.000Z",
      completedAt: "2026-07-30T00:00:00.000Z",
      toolchain: { abcdeJar: null, dayuDir: null, dayuPython: null, arkDisasm: false },
      config: {},
      ...(opts.manifest?.scan ?? {}),
    },
    ...opts.manifest,
  } as ScanManifest;
  const findingsDoc: FindingsDocument = { scanId, findings: opts.findings ?? [] };
  const coverageDoc: CoverageDocument = {
    scanId,
    include: opts.coverage?.include ?? [],
    exclude: [],
    entries: opts.coverage?.entries ?? [],
    ...opts.coverage,
  } as CoverageDocument;
  await writeFile(join(scanDir, "scan-manifest.json"), JSON.stringify(manifest));
  await writeFile(join(scanDir, "findings.json"), JSON.stringify(findingsDoc));
  await writeFile(join(scanDir, "coverage.json"), JSON.stringify(coverageDoc));
  return { manifest, findingsDoc, coverageDoc };
}

test("loadContract accepts a well-formed scan", async () => {
  const f: Finding = {
    id: "",
    ruleId: "HMOS-CRYPTO-001",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    title: "t",
    message: "m",
    location: { file: "ets/modules.abc" },
    evidence: ["ev"],
    source: "rule",
  };
  f.id = fingerprintFinding(f);
  const scanDir = join(dir, "scan1");
  await writeScan(scanDir, { findings: [f], coverage: { include: [], entries: [] } });

  const contract = await loadContract(scanDir);
  expect(contract.manifest.scanId).toBe("scan-test");
  expect(contract.findings.findings[0].id).toBe(f.id);
});

test("loadContract rejects a tampered finding (fingerprint mismatch)", async () => {
  const f: Finding = {
    id: "deadbeef",
    ruleId: "HMOS-CRYPTO-001",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    title: "t",
    message: "m",
    location: { file: "ets/modules.abc" },
    evidence: ["tampered"],
    source: "rule",
  };
  const scanDir = join(dir, "scan2");
  await writeScan(scanDir, { findings: [f] });

  await expect(loadContract(scanDir)).rejects.toThrow(ContractValidationError);
});

test("loadContract rejects scanId mismatch across docs", async () => {
  const scanDir = join(dir, "scan3");
  await writeScan(scanDir, {});
  // Corrupt findings scanId.
  const fpath = join(scanDir, "findings.json");
  const { readFile } = await import("node:fs/promises");
  const doc = JSON.parse(await readFile(fpath, "utf8"));
  doc.scanId = "different";
  await writeFile(fpath, JSON.stringify(doc));

  await expect(loadContract(scanDir)).rejects.toThrow(ContractValidationError);
});

test("loadContract rejects a symlinked scan file", async () => {
  const scanDir = join(dir, "scan4");
  await writeScan(scanDir, {});
  // Replace findings.json with a symlink.
  const real = join(scanDir, "findings.real.json");
  const { rename } = await import("node:fs/promises");
  await rename(join(scanDir, "findings.json"), real);
  await symlink(real, join(scanDir, "findings.json"));

  await expect(loadContract(scanDir)).rejects.toThrow();
});

test("loadContract throws IncompleteScanError when a required file is missing", async () => {
  const scanDir = join(dir, "scan5");
  await mkdir(scanDir, { recursive: true });
  await expect(loadContract(scanDir)).rejects.toThrow(IncompleteScanError);
});

test("fingerprintFinding is stable and content-addressed", () => {
  const base: Finding = {
    id: "",
    ruleId: "R1",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    title: "t",
    message: "m",
    location: { file: "a.abc" },
    evidence: ["e1"],
    source: "rule",
  };
  const a = fingerprintFinding(base);
  const b = fingerprintFinding({ ...base, evidence: ["e1"] });
  const c = fingerprintFinding({ ...base, evidence: ["e2"] });
  expect(a).toBe(b); // same content → same id
  expect(a).not.toBe(c); // different evidence → different id
  expect(a).toMatch(/^[0-9a-f]{64}$/);
});

// ── targets ──────────────────────────────────────────────────────────────

test("isHarmonyArchive detects .hap/.app/.abc", () => {
  expect(isHarmonyArchive("app.hap")).toBe(true);
  expect(isHarmonyArchive("bundle.app")).toBe(true);
  expect(isHarmonyArchive("modules.abc")).toBe(true);
  expect(isHarmonyArchive("index.ets")).toBe(false);
  expect(isHarmonyArchive("readme.md")).toBe(false);
});

test("validateMode rejects deep mode for .abc/.app targets", () => {
  expect(() =>
    validateMode({ kind: "abc", paths: ["x.abc"] }, "deep"),
  ).toThrow();
  expect(() =>
    validateMode({ kind: "app", paths: ["x.app"] }, "deep"),
  ).toThrow();
  expect(() =>
    validateMode({ kind: "hap", paths: ["x.hap"] }, "deep"),
  ).not.toThrow();
  expect(() =>
    validateMode({ kind: "repository", paths: [] }, "standard"),
  ).not.toThrow();
});

test("archiveSha256 returns a hex digest", async () => {
  const f = join(dir, "empty.abc");
  await writeFile(f, "");
  const sha = await archiveSha256(f);
  expect(sha).toMatch(/^[0-9a-f]{64}$/);
  // empty file sha256 is the well-known constant
  expect(sha).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});
