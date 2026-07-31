// Tests for skill-script integrity (pinned SHA-256 manifest).
// Uses the real harmonyos-reverse-skill scripts + a tampered copy.
//
// The "real skill" tests only run when HARMONYOS_SKILL_ROOT points at a real
// skill checkout (set by the developer on their machine). On CI / other
// machines they are skipped — the pinned manifest is developer-local, and the
// logic tests below cover the verify/tamper/escape-hatch behavior without it.

import { test, expect, beforeEach, afterEach } from "bun:test";
import { existsSync } from "node:fs";
import { mkdtemp, cp, rm, writeFile, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  verifySkillScripts,
  requireSkillScriptsIntegrity,
  fileSha256,
  trustSkillDev,
  SKILL_SCRIPT_HASHES,
  SKILL_SCRIPT_RELS,
  computeScriptHashes,
} from "../src/skill-integrity.js";
import { PluginBootstrapError } from "../src/errors.js";

const REAL_SKILL_ROOT = process.env["HARMONYOS_SKILL_ROOT"] ?? "";
const REAL_SCRIPTS_DIR = REAL_SKILL_ROOT
  ? join(REAL_SKILL_ROOT, "plugins/harmonyos-reverse/skills/harmonyos-reverse/scripts")
  : "";
const HAS_REAL_SKILL = REAL_SCRIPTS_DIR !== "" && existsSync(join(REAL_SCRIPTS_DIR, "fingerprint.sh"));
const realSkillTest = HAS_REAL_SKILL ? test : test.skip;

let tmpDir: string;
beforeEach(async () => {
  tmpDir = await mkdtemp(join(tmpdir(), "hmsinteg-"));
});
afterEach(async () => {
  await rm(tmpDir, { recursive: true, force: true });
});

realSkillTest("the pinned manifest matches the real skill scripts", async () => {
  // Arrange: the manifest was generated from these scripts. Verify it still holds.
  const report = await verifySkillScripts(REAL_SCRIPTS_DIR, {});
  // Assert
  expect(report.checked).toBe(SKILL_SCRIPT_HASHES.length);
  expect(report.mismatches).toEqual([]);
  expect(report.missing).toEqual([]);
  expect(report.verified).toBe(true);
});

realSkillTest("a tampered script fails verification", async () => {
  // Arrange: copy the real scripts, mutate one, recompute the manifest is NOT
  // updated → the mismatch surfaces.
  const copy = join(tmpDir, "scripts");
  await cp(REAL_SCRIPTS_DIR, copy, { recursive: true });
  // Tamper with string-sweep.sh.
  const swPath = join(copy, "string-sweep.sh");
  const orig = await readFile(swPath, "utf8");
  await writeFile(swPath, orig + "\n# tampered\n", "utf8");

  // Act
  const report = await verifySkillScripts(copy, {});

  // Assert
  expect(report.verified).toBe(false);
  const mismatch = report.mismatches.find((m) => m.rel === "string-sweep.sh");
  expect(mismatch).toBeDefined();
  expect(mismatch!.expected).not.toBe(mismatch!.actual);
});

realSkillTest("a missing script fails verification", async () => {
  const copy = join(tmpDir, "scripts");
  await cp(REAL_SCRIPTS_DIR, copy, { recursive: true });
  const { rm } = await import("node:fs/promises");
  await rm(join(copy, "fingerprint.sh"));

  const report = await verifySkillScripts(copy, {});
  expect(report.verified).toBe(false);
  expect(report.missing).toContain("fingerprint.sh");
});

realSkillTest("HARMONY_SECURITY_TRUST_SKILL_DEV=1 skips verification", async () => {
  // Even with a tampered script, the escape hatch makes it a no-op pass.
  const copy = join(tmpDir, "scripts");
  await cp(REAL_SCRIPTS_DIR, copy, { recursive: true });
  await writeFile(join(copy, "fingerprint.sh"), "tampered", "utf8");

  const report = await verifySkillScripts(copy, { HARMONY_SECURITY_TRUST_SKILL_DEV: "1" });
  expect(report.verified).toBe(true);
  expect(report.checked).toBe(0); // no-op
});

realSkillTest("requireSkillScriptsIntegrity throws on tamper", async () => {
  const copy = join(tmpDir, "scripts");
  await cp(REAL_SCRIPTS_DIR, copy, { recursive: true });
  await writeFile(join(copy, "dump-classes.sh"), "tampered", "utf8");

  await expect(requireSkillScriptsIntegrity(copy, {})).rejects.toThrow(PluginBootstrapError);
  await expect(requireSkillScriptsIntegrity(copy, {})).rejects.toThrow(/integrity check FAILED/);
});

test("fileSha256 matches a known value for empty input", async () => {
  const f = join(tmpDir, "empty");
  await writeFile(f, "");
  const sha = await fileSha256(f);
  expect(sha).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

realSkillTest("computeScriptHashes returns hashes for all present scripts", async () => {
  const hashes = await computeScriptHashes(REAL_SCRIPTS_DIR, SKILL_SCRIPT_RELS);
  expect(hashes.length).toBe(SKILL_SCRIPT_RELS.length);
  for (const h of hashes) {
    expect(h.sha256).toMatch(/^[0-9a-f]{64}$/);
  }
});

test("trustSkillDev honors env variants", () => {
  expect(trustSkillDev({ HARMONY_SECURITY_TRUST_SKILL_DEV: "1" })).toBe(true);
  expect(trustSkillDev({ HARMONY_SECURITY_TRUST_SKILL_DEV: "true" })).toBe(true);
  expect(trustSkillDev({ HARMONY_SECURITY_TRUST_SKILL_DEV: "0" })).toBe(false);
  expect(trustSkillDev({})).toBe(false);
});
