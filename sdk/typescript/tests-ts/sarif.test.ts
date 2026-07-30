// Tests for SARIF output: stable fingerprints, fixes population, rule
// properties (security-severity/precision), suppressions for LLM
// false-positives, and archive vs source fingerprint strategy.

import { test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, rm, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildSarif } from "../src/sarif.js";
import {
  stableFingerprint,
  archiveFingerprint,
  toSecuritySeverity,
  toPrecision,
} from "../src/fingerprints.js";
import type { Finding, FindingsDocument, ScanManifest } from "../src/models.js";

const MANIFEST: ScanManifest = {
  scanId: "s1",
  target: { kind: "hap", path: "app.hap" },
  scan: {
    mode: "standard",
    producer: { name: "harmony-security", version: "0.1.0" },
    startedAt: "t",
    completedAt: "t",
    toolchain: { abcdeJar: null, dayuDir: null, dayuPython: null, arkDisasm: false },
    config: {},
  },
};

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "abc123",
    ruleId: "HMOS-NET-001",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    title: "Plaintext HTTP",
    message: "insecure",
    location: { file: "ets/modules.abc" },
    evidence: ["http://api.example.com"],
    source: "rule",
    ...overrides,
  };
}

test("SARIF has stable partialFingerprints for dedup", () => {
  const f = makeFinding();
  const doc: FindingsDocument = { scanId: "s1", findings: [f] };
  const sarif = buildSarif(doc, MANIFEST);
  const fp = sarif.runs[0].results[0].partialFingerprints;
  expect(fp).toBeDefined();
  expect(fp!["harmony-security/v1"]).toBe(f.id);
  // archive target → primaryLocationLineHash should be the archive fingerprint
  expect(fp!.primaryLocationLineHash).toBe(archiveFingerprint(f));
});

test("archive fingerprint excludes volatile evidence (stable across recompiler runs)", () => {
  const f1 = makeFinding({ evidence: ["old pcode"] });
  const f2 = makeFinding({ evidence: ["new pcode"] });
  // Same logical location → same archive fingerprint, even with different evidence.
  expect(archiveFingerprint(f1)).toBe(archiveFingerprint(f2));
});

test("source fingerprint differs by source lines", () => {
  const f1 = makeFinding({ location: { file: "a.ets", method: "m" } });
  const f2 = makeFinding({ location: { file: "a.ets", method: "m" } });
  const a = stableFingerprint(f1, ["line1", "line2"]);
  const b = stableFingerprint(f2, ["line1", "line2"]);
  const c = stableFingerprint(f2, ["line1", "CHANGED"]);
  expect(a).toBe(b); // same content → same hash
  expect(a).not.toBe(c); // different lines → different hash
});

test("rule properties carry security-severity and precision", () => {
  const doc: FindingsDocument = { scanId: "s1", findings: [makeFinding()] };
  const sarif = buildSarif(doc, MANIFEST);
  const rule = sarif.runs[0].tool.driver.rules[0];
  expect(rule.properties).toBeDefined();
  expect(rule.properties!["security-severity"]).toBe(toSecuritySeverity("high", "high"));
  expect(rule.properties!.precision).toBe(toPrecision("high"));
  expect(rule.properties!.tags).toContain("harmonyos");
});

test("fixes are populated when a .diff is persisted", async () => {
  const tmp = await mkdtemp(join(tmpdir(), "hmsarif-"));
  const f = makeFinding({ id: "fixtest" });
  const patchesDir = join(tmp, "patches");
  await mkdir(patchesDir, { recursive: true });
  await writeFile(join(patchesDir, "fixtest.diff"), "--- a/x\n+++ b/x\n", "utf8");

  const doc: FindingsDocument = { scanId: "s1", findings: [f] };
  const sarif = buildSarif(doc, MANIFEST, { patchesDir });
  expect(sarif.runs[0].results[0].fixes).toBeDefined();
  expect(sarif.runs[0].results[0].fixes![0].artifactChanges[0].artifactLocation.uri).toBe("ets/modules.abc");

  await rm(tmp, { recursive: true, force: true });
});

test("LLM false-positive becomes a suppression with status underReview (not accepted)", () => {
  const f = makeFinding({ status: "false-positive", message: "LLM: doc url" });
  const doc: FindingsDocument = { scanId: "s1", findings: [f] };
  const sarif = buildSarif(doc, MANIFEST);
  const sup = sarif.runs[0].results[0].suppressions;
  expect(sup).toBeDefined();
  expect(sup![0].status).toBe("underReview"); // NOT 'accepted'
});

test("automationDetails.id and CWE taxonomy present", () => {
  const sarif = buildSarif({ scanId: "s1", findings: [makeFinding()] }, MANIFEST, { automationId: "x/y" });
  expect(sarif.runs[0].automationDetails!.id).toBe("x/y");
  expect(sarif.runs[0].taxonomies!.some((t) => t.name === "CWE")).toBe(true);
});

test("severity→security-severity mapping is deterministic and confidence-nudged", () => {
  const hi = toSecuritySeverity("critical", "high");
  const lo = toSecuritySeverity("critical", "low");
  expect(hi).toBeGreaterThan(lo); // low confidence nudges down
  expect(toSecuritySeverity("low", "high")).toBeLessThan(toSecuritySeverity("high", "high"));
});
