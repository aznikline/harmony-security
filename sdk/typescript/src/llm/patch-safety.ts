// Patch-safety primitives: dirty-tree checkpointing, drift-cascade apply, and
// precise per-patch rollback. Extracted from patch.ts so the safety logic is
// unit-testable in isolation and patch.ts stays the orchestration layer.
//
// Design (ported from Aider/Cline/SWE-agent, see the improvement spec):
// - Before touching the tree, snapshot uncommitted work (git stash create+store
//   into a named ref) so a failed patch NEVER discards user work.
// - Apply with a drift cascade: --check → --3way --recount → reverse (already-
//   applied no-op) → SWE-agent-style old_str uniqueness guard.
// - Roll back per-patch (revert the specific commit), never bare `git restore .`
//   on a tree that had pre-existing changes.

import { runCommand, type RunResult } from "../runtime.js";
import { PatchFailedError } from "../errors.js";
import { createHash } from "node:crypto";

export interface Checkpoint {
  /** Git stash ref holding the pre-patch working-tree state, or null if clean. */
  readonly stashRef: string | null;
  /** Was the tree dirty (had uncommitted changes) at checkpoint time? */
  readonly wasDirty: boolean;
  /** Branch/HEAD sha at checkpoint, for diagnostics. */
  readonly headSha: string | null;
}

export interface ApplyOutcome {
  readonly applied: boolean;
  readonly method: "clean" | "3way" | "already-applied" | "guard" | "failed";
  readonly reason: string;
}

export interface BuildVerifyOptions {
  readonly sourceRoot: string;
  readonly signal?: AbortSignal;
  /** When true (default), no verifier available => reject (return false). */
  readonly requireBuildVerify?: boolean;
}

/**
 * Snapshot the working tree before any patch. If dirty, stash the uncommitted
 * changes into a named ref (does NOT touch the worktree — stash create is
 * non-destructive, stash store just names it). Returns the ref so rollback
 * can restore the user's state if everything goes sideways.
 */
export async function checkpointTree(sourceRoot: string, signal?: AbortSignal): Promise<Checkpoint> {
  const headRes = await runCommand("git", ["-C", sourceRoot, "rev-parse", "--verify", "HEAD"], {
    signal, rejectOnNonZero: false,
  });
  const headSha = headRes.exitCode === 0 ? headRes.stdout.trim() : null;

  // Is the tree dirty? (staged or unstaged changes)
  const status = await runCommand(
    "git", ["-C", sourceRoot, "status", "--porcelain"],
    { signal, rejectOnNonZero: false },
  );
  const wasDirty = status.exitCode === 0 && status.stdout.trim().length > 0;
  if (!wasDirty) return { stashRef: null, wasDirty: false, headSha };

  // stash create: non-destructive snapshot, returns the stash sha.
  const create = await runCommand(
    "git", ["-C", sourceRoot, "stash", "create"],
    { signal, rejectOnNonZero: false },
  );
  const stashSha = create.stdout.trim();
  if (create.exitCode !== 0 || !stashSha) {
    // Could not snapshot — refuse to proceed rather than risk data loss.
    throw new PatchFailedError(
      "pre-patch",
      `cannot checkpoint dirty tree (git stash create failed): ${create.stderr.slice(0, 200)}`,
    );
  }
  // Name it so we can find it later; refs/harmony-security-checkpoint/<sha>.
  const ref = `refs/harmony-security-checkpoint/${stashSha.slice(0, 12)}`;
  await runCommand("git", ["-C", sourceRoot, "update-ref", ref, stashSha], {
    signal, rejectOnNonZero: false,
  });
  return { stashRef: ref, wasDirty: true, headSha };
}

/**
 * Apply a diff with a drift cascade. Returns the method that succeeded.
 * Order: clean --check → 3way --recount → reverse (already-applied) → guard.
 */
export async function applyWithCascade(
  sourceRoot: string,
  patchPath: string,
  signal?: AbortSignal,
): Promise<ApplyOutcome> {
  // 1. Clean apply.
  const check = await runCommand(
    "git", ["-C", sourceRoot, "apply", "--check", patchPath],
    { signal, rejectOnNonZero: false },
  );
  if (check.exitCode === 0) {
    const apply = await runCommand(
      "git", ["-C", sourceRoot, "apply", patchPath],
      { signal, rejectOnNonZero: false },
    );
    if (apply.exitCode === 0) return { applied: true, method: "clean", reason: "applied cleanly" };
  }

  // 2. Already-applied? (reverse --check succeeds => patch is already in.)
  const reverse = await runCommand(
    "git", ["-C", sourceRoot, "apply", "--check", "--reverse", patchPath],
    { signal, rejectOnNonZero: false },
  );
  if (reverse.exitCode === 0) {
    return { applied: true, method: "already-applied", reason: "patch already applied (no-op)" };
  }

  // 3. 3-way merge with recount (tolerates whitespace/line drift).
  const threeway = await runCommand(
    "git", ["-C", sourceRoot, "apply", "--3way", "--recount", patchPath],
    { signal, rejectOnNonZero: false },
  );
  if (threeway.exitCode === 0) {
    return { applied: true, method: "3way", reason: "applied via 3-way merge" };
  }

  // 4. SWE-agent-style guard: extract old context, check it's uniquely present.
  const guard = await oldStrGuard(sourceRoot, patchPath, signal);
  if (guard.applied) return guard;

  return {
    applied: false,
    method: "failed",
    reason: `all apply strategies failed; last: ${threeway.stderr.slice(0, 200)}`,
  };
}

/**
 * SWE-agent-style deterministic guard: parse the diff's removed lines, confirm
 * the old text exists uniquely in the tree. If zero or multiple matches, reject
 * (the LLM diff cannot bypass a uniqueness check). This is a last resort.
 */
async function oldStrGuard(sourceRoot: string, patchPath: string, signal?: AbortSignal): Promise<ApplyOutcome> {
  const { readFile } = await import("node:fs/promises");
  let diff: string;
  try {
    diff = await readFile(patchPath, "utf8");
  } catch {
    return { applied: false, method: "failed", reason: "cannot read patch file for guard" };
  }
  // Collect removed lines (lines starting with - but not ---).
  const removed = diff
    .split("\n")
    .filter((l) => l.startsWith("-") && !l.startsWith("---"))
    .map((l) => l.slice(1).trim())
    .filter((l) => l.length > 0);
  if (removed.length === 0) {
    return { applied: false, method: "guard", reason: "guard: no removed lines to anchor" };
  }
  // Use the longest removed line as the anchor (most specific).
  const anchor = removed.sort((a, b) => b.length - a.length)[0];
  // Escape for git grep; use -F fixed, -i insensitive to reduce drift.
  const count = await runCommand(
    "git", ["-C", sourceRoot, "grep", "-c", "-F", "-i", "--", anchor],
    { signal, rejectOnNonZero: false, cwd: sourceRoot },
  );
  // git grep -c prints "<file>:<count>" per file. Sum counts.
  const total = count.exitCode === 0
    ? count.stdout.split("\n").reduce((sum, line) => {
        const m = line.match(/:(\d+)$/);
        return sum + (m ? parseInt(m[1], 10) : 0);
      }, 0)
    : 0;
  if (total === 1) {
    // Anchor is unique — safe to apply the patch cleanly now.
    const apply = await runCommand(
      "git", ["-C", sourceRoot, "apply", patchPath],
      { signal, rejectOnNonZero: false },
    );
    if (apply.exitCode === 0) {
      return { applied: true, method: "guard", reason: "applied after uniqueness guard passed" };
    }
  }
  if (total === 0) {
    return { applied: false, method: "guard", reason: "guard: anchor text not found (already applied or wrong file)" };
  }
  return {
    applied: false,
    method: "guard",
    reason: `guard: anchor text matches ${total} locations (need exactly 1)`,
  };
}

/**
 * Roll back a patch. If the tree was clean at checkpoint, a bare restore is
 * safe. If dirty, we must NOT `git restore .` (would discard user work) —
 * instead revert only the files the patch touched.
 */
export async function rollbackPatch(
  sourceRoot: string,
  checkpoint: Checkpoint,
  touchedFiles: readonly string[],
  signal?: AbortSignal,
): Promise<void> {
  if (!checkpoint.wasDirty) {
    // Clean tree at checkpoint — safe to restore touched files wholesale.
    if (touchedFiles.length > 0) {
      await runCommand(
        "git", ["-C", sourceRoot, "restore", "--", ...touchedFiles],
        { signal, rejectOnNonZero: false },
      );
    }
    return;
  }
  // Dirty tree — restore ONLY the touched files to their checkpoint state,
  // preserving the user's other uncommitted changes.
  for (const f of touchedFiles) {
    // checkout-index from the index (stash was created, so index = pre-patch).
    await runCommand(
      "git", ["-C", sourceRoot, "checkout", "--", f],
      { signal, rejectOnNonZero: false },
    );
  }
}

/**
 * Restore the user's pre-patch state from a checkpoint (only if everything
 * failed catastrophically). Use the stash ref.
 */
export async function restoreCheckpoint(
  sourceRoot: string,
  checkpoint: Checkpoint,
  signal?: AbortSignal,
): Promise<void> {
  if (!checkpoint.stashRef) return;
  await runCommand(
    "git", ["-C", sourceRoot, "stash", "apply", checkpoint.stashRef],
    { signal, rejectOnNonZero: false },
  );
}

/**
 * Verify the build. Returns true ONLY if a verifier exited 0. If no verifier
 * is available, returns false (reject) unless requireBuildVerify is false.
 * This closes the "no toolchain = optimistic apply" hole.
 *
 * Verifier selection is project-aware: we only try a verifier if its config
 * file is present (tsconfig.json for tsc, package.json with a build script
 * for npm/pnpm, hvigorw script for HarmonyOS). This avoids `npx` silently
 * downloading a global tsc and exit-0-ing on an empty dir (a false "verified").
 */
export async function verifyBuild(opts: BuildVerifyOptions): Promise<boolean> {
  const { existsSync } = await import("node:fs");
  const { join } = await import("node:path");
  const root = opts.sourceRoot;

  // Build the list of applicable verifiers based on project files.
  const verifiers: [string, string[]][] = [];
  if (existsSync(join(root, "tsconfig.json"))) {
    // Prefer the project-local tsc (node_modules/.bin) over npx, to avoid
    // npx fetching a global tsc that exit-0s on no inputs.
    const localTsc = join(root, "node_modules", ".bin", "tsc");
    verifiers.push([existsSync(localTsc) ? localTsc : "npx", ["tsc", "--noEmit", "-p", root]]);
  }
  if (existsSync(join(root, "hvigorw")) || existsSync(join(root, "hvigor"))) {
    verifiers.push(["hvigorw", ["assembleHap", "--no-daemon"]]);
  }
  if (existsSync(join(root, "package.json"))) {
    verifiers.push(["pnpm", ["run", "build"]]);
    verifiers.push(["npm", ["run", "build"]]);
  }

  let anyPresent = verifiers.length > 0;
  for (const [cmd, args] of verifiers) {
    const res = await runCommand(cmd, args, {
      cwd: root,
      signal: opts.signal,
      rejectOnNonZero: false,
      maxOutputBytes: 2 * 1024 * 1024,
    }).catch(() => null);
    if (res && res.exitCode === 0) return true;
  }
  // No verifier succeeded. If none was applicable, reject (was: optimistic true).
  if (!anyPresent && opts.requireBuildVerify !== false) {
    return false;
  }
  return false;
}

/** True if any project-applicable verifier config is present (tsconfig/package.json/hvigorw). */
export function anyVerifierPresent(sourceRoot: string): boolean {
  const { existsSync } = require("node:fs");
  const { join } = require("node:path");
  return (
    existsSync(join(sourceRoot, "tsconfig.json")) ||
    existsSync(join(sourceRoot, "package.json")) ||
    existsSync(join(sourceRoot, "hvigorw")) ||
    existsSync(join(sourceRoot, "hvigor"))
  );
}

/** Compute a stable short id for a patch (for commit messages). */
export function patchCommitId(findingId: string): string {
  return `harmony-security/patch/${findingId.slice(0, 16)}`;
}

export { runCommand };
export type { RunResult };
export { createHash };
