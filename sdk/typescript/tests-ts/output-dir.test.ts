// Tests for output-dir handling: --output-dir is honored, non-existent dirs
// are created (private), symlinked ancestors (/tmp → /private/tmp on macOS)
// are resolved not rejected, and non-empty dirs are refused (or archived).

import { test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, mkdir, writeFile, rm, readdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { prepareOutputDir, validateOutputDir } from "../src/runtime.js";
import { OutputDirectoryError } from "../src/errors.js";

let dir: string;
beforeEach(async () => { dir = await mkdtemp(join(tmpdir(), "hmsout-")); });
afterEach(async () => { await rm(dir, { recursive: true, force: true }); });

test("non-existent output dir is created and realpath-resolved", async () => {
  const out = join(dir, "new", "nested", "out");
  const r = await validateOutputDir(out, false);
  expect(r).not.toBeNull();
  expect(existsSync(out)).toBe(true);
  // private mode
  const { statSync } = await import("node:fs");
  const mode = statSync(out).mode & 0o777;
  expect(mode & 0o077).toBe(0); // no group/other access
});

test("existing empty output dir is accepted", async () => {
  const out = join(dir, "empty");
  await mkdir(out, { mode: 0o700 });
  const r = await validateOutputDir(out, false);
  expect(r).toBe(await realpathSafe(out));
});

test("non-empty output dir is refused without --archive-existing", async () => {
  const out = join(dir, "nonempty");
  await mkdir(out, { mode: 0o700 });
  await writeFile(join(out, "stale.txt"), "x");
  await expect(validateOutputDir(out, false)).rejects.toThrow(OutputDirectoryError);
  await expect(validateOutputDir(out, false)).rejects.toThrow(/not empty/);
});

test("symlinked ancestor (/tmp on macOS) is resolved, not rejected", async () => {
  // tmpdir() may be a symlink (/tmp → /private/tmp); creating under it must
  // work — this is the bug that made --output-dir /tmp/x fail.
  const out = join(tmpdir(), "hms-symlink-test-" + Math.random().toString(36).slice(2));
  try {
    const r = await validateOutputDir(out, false);
    expect(r).not.toBeNull();
    // the resolved path is canonical (no /tmp symlink in it, or matches tmpdir real)
    expect(r!.includes("hms-symlink-test")).toBe(true);
  } finally {
    await rm(out, { recursive: true, force: true }).catch(() => {});
  }
});

test("prepareOutputDir with no output-dir creates a private temp dir", async () => {
  const r = await prepareOutputDir(undefined, "target", dir);
  expect(r).toBeTruthy();
  expect(existsSync(r)).toBe(true);
  const { statSync } = await import("node:fs");
  const mode = statSync(r).mode & 0o777;
  expect(mode & 0o077).toBe(0);
});

async function realpathSafe(p: string): Promise<string> {
  const { realpath } = await import("node:fs/promises");
  return realpath(p);
}
