// Tests for patch-safety primitives: dirty-tree checkpoint (no data loss),
// drift cascade (3way / already-applied / guard), and verifyBuild's
// "no verifier = reject" (not optimistic accept). Uses real git repos in tmp.

import { test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, writeFile, rm, mkdir, readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exec } from "node:child_process";
import { promisify } from "node:util";
const execAsync = promisify(exec);

import {
  checkpointTree,
  applyWithCascade,
  rollbackPatch,
  verifyBuild,
  anyVerifierPresent,
  patchCommitId,
} from "../src/llm/patch-safety.js";

async function gitInit(dir: string, file: string, content: string) {
  await execAsync("git init -q", { cwd: dir });
  await execAsync('git config user.email "test@test"', { cwd: dir });
  await execAsync('git config user.name "test"', { cwd: dir });
  await writeFile(join(dir, file), content, "utf8");
  await execAsync(`git add ${file}`, { cwd: dir });
  await execAsync('git commit -qm init', { cwd: dir });
}

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "hmspatch-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

test("checkpointTree: clean tree → wasDirty false, no stash", async () => {
  await gitInit(dir, "a.ts", "export const x = 1;\n");
  const cp = await checkpointTree(dir);
  expect(cp.wasDirty).toBe(false);
  expect(cp.stashRef).toBeNull();
});

test("checkpointTree: dirty tree → wasDirty true, stash ref created", async () => {
  await gitInit(dir, "a.ts", "export const x = 1;\n");
  await writeFile(join(dir, "a.ts"), "export const x = 2;\n", "utf8"); // uncommitted change
  const cp = await checkpointTree(dir);
  expect(cp.wasDirty).toBe(true);
  expect(cp.stashRef).toBeTruthy();
  // The stash ref should exist in git.
  const { stdout } = await execAsync(`git rev-parse --verify ${cp.stashRef}`, { cwd: dir });
  expect(stdout.trim()).toMatch(/^[0-9a-f]{40}$/);
});

test("rollbackPatch on dirty tree preserves unrelated uncommitted changes", async () => {
  // Arrange: a repo with two files; file a.ts has the user's uncommitted work,
  // b.ts is clean. We apply a patch to b.ts then roll back — a.ts must survive.
  await gitInit(dir, "a.ts", "export const userWork = 1;\n");
  await writeFile(join(dir, "b.ts"), "export const oldVal = 1;\n", "utf8");
  await execAsync("git add b.ts && git commit -qm add-b", { cwd: dir });
  // User's uncommitted change to a.ts (must NOT be lost).
  await writeFile(join(dir, "a.ts"), "export const userWork = 999;\n", "utf8");
  // b.ts clean at HEAD.

  const cp = await checkpointTree(dir);
  expect(cp.wasDirty).toBe(true);

  // Write a patch for b.ts and apply it.
  const patch = `--- a/b.ts\n+++ b/b.ts\n@@ -1 +1 @@\n-export const oldVal = 1;\n+export const oldVal = 2;\n`;
  const patchPath = join(dir, "test.diff");
  await writeFile(patchPath, patch, "utf8");
  const outcome = await applyWithCascade(dir, patchPath);
  expect(outcome.applied).toBe(true);

  // Roll back b.ts only (a.ts untouched).
  await rollbackPatch(dir, cp, ["b.ts"]);
  // a.ts retains the user's uncommitted change.
  const aContent = await readFile(join(dir, "a.ts"), "utf8");
  expect(aContent).toContain("999");
  // b.ts reverted to oldVal = 1.
  const bContent = await readFile(join(dir, "b.ts"), "utf8");
  expect(bContent).toContain("oldVal = 1");
});

test("applyWithCascade: already-applied patch is a no-op success", async () => {
  await gitInit(dir, "a.ts", "export const x = 1;\n");
  const patch = `--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-export const x = 1;\n+export const x = 2;\n`;
  const patchPath = join(dir, "p.diff");
  await writeFile(patchPath, patch, "utf8");
  // Apply once.
  const first = await applyWithCascade(dir, patchPath);
  expect(first.applied).toBe(true);
  // Applying again should be detected as already-applied.
  const second = await applyWithCascade(dir, patchPath);
  expect(second.applied).toBe(true);
  expect(second.method).toBe("already-applied");
});

test("applyWithCascade: clean apply for a well-formed diff", async () => {
  await gitInit(dir, "a.ts", "export const x = 1;\n");
  const patch = `--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-export const x = 1;\n+export const x = 2;\n`;
  const patchPath = join(dir, "p.diff");
  await writeFile(patchPath, patch, "utf8");
  const outcome = await applyWithCascade(dir, patchPath);
  expect(outcome.applied).toBe(true);
  expect(outcome.method).toBe("clean");
  const content = await readFile(join(dir, "a.ts"), "utf8");
  expect(content).toContain("x = 2");
});

test("verifyBuild: returns false when no verifier available", async () => {
  // An empty repo with no package.json / tsconfig — none of tsc/hvigorw/pnpm/npm
  // will succeed. Must return false (was: optimistic true).
  await gitInit(dir, "a.ts", "export const x = 1;\n");
  const result = await verifyBuild({ sourceRoot: dir });
  expect(result).toBe(false);
});

test("verifyBuild: requireBuildVerify=false still rejects when no verifier passes", async () => {
  // The escape hatch only suppresses the explicit "no verifier present" reject
  // reason; it never turns a no-verifier situation into an accept. A security
  // tool must not label an unverified patch as verified, regardless of the flag.
  await gitInit(dir, "a.ts", "export const x = 1;\n");
  const result = await verifyBuild({ sourceRoot: dir, requireBuildVerify: false });
  expect(result).toBe(false);
});

test("patchCommitId is stable and namespaced", () => {
  const id = patchCommitId("abcdef0123456789");
  expect(id).toBe("harmony-security/patch/abcdef0123456789");
});
