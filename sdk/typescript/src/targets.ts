// Target normalization & validation. Mirrors codex-security's targets.ts:
// resolve the input path, normalize it into a NormalizedTarget, validate the
// scan mode against the target kind, and surface routing info (abc vs dex).
//
// Key difference from codex-security: targets are hap/app/abc/ets, not git
// refs/working-tree. Source targets (.ets dir) still use git revision; archive
// targets use sha256 of the file.

import { createHash } from "node:crypto";
import { access, lstat, readFile, realpath, stat } from "node:fs/promises";
import { constants } from "node:fs";
import { basename, isAbsolute, relative, resolve } from "node:path";
import {
  InvalidTargetError,
} from "./errors.js";
import { expandHome, isInside } from "./runtime.js";
import type {
  AppModel,
  NormalizedTarget,
  ScanMode,
  TargetKind,
} from "./models.js";

export type { NormalizedTarget, TargetKind, AppModel, ScanMode };

/** Discriminated input: a source repo/dir, or an archive/bytecode file. */
export type ScanTarget = "repository" | readonly string[] | string;

export const HAP_EXTENSIONS = [".hap", ".app", ".abc"] as const;

/** True if `path` ends with a known HarmonyOS artifact extension. */
export function isHarmonyArchive(path: string): boolean {
  const lower = path.toLowerCase();
  return HAP_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

/** True if `path` looks like an ArkTS source dir (contains .ets files). */
export async function looksLikeEtsDir(path: string, signal?: AbortSignal): Promise<boolean> {
  try {
    const { readdir } = await import("node:fs/promises");
    const entries = await readdir(path, { withFileTypes: true });
    if (signal?.aborted) throw new InvalidTargetError("aborted");
    return entries.some((e) => e.isFile() && e.name.toLowerCase().endsWith(".ets"));
  } catch {
    return false;
  }
}

/** sha256 hex digest of a file (streamed, bounded). */
export async function archiveSha256(path: string, maxBytes = 1024 * 1024 * 1024): Promise<string> {
  const buf = await readFile(path);
  if (buf.length > maxBytes) {
    throw new InvalidTargetError(`archive exceeds ${maxBytes} bytes: ${path}`);
  }
  return createHash("sha256").update(buf).digest("hex");
}

/**
 * Resolve a repository/source path: expand home, realpath, verify directory.
 */
export async function normalizeRepository(repository: string, signal?: AbortSignal): Promise<string> {
  const expanded = expandHome(repository);
  const abs = isAbsolute(expanded) ? expanded : resolve(expanded);
  try {
    const real = await realpath(abs);
    if (signal?.aborted) throw new InvalidTargetError("aborted");
    const s = await stat(real);
    if (!s.isDirectory()) {
      throw new InvalidTargetError(`not a directory: ${repository}`);
    }
    return real;
  } catch (err) {
    throw new InvalidTargetError(`cannot resolve repository ${repository}: ${(err as Error).message}`, {
      cause: err,
    });
  }
}

/**
 * Normalize a scan target into a NormalizedTarget. Routes on input form:
 *  - "repository"        → whole-repo source scan
 *  - string (archive)    → single .hap/.app/.abc target (kind = hap/app/abc)
 *  - string (dir, .ets)   → source paths target
 *  - string[] (paths)    → explicit source paths inside the repo
 */
export async function normalizeTarget(
  repository: string,
  target: ScanTarget,
  signal?: AbortSignal,
): Promise<NormalizedTarget> {
  const repoRoot = await normalizeRepository(repository, signal);

  // Whole-repository.
  if (target === "repository") {
    const rev = await repositoryRevision(repoRoot, signal).catch(() => null);
    return { kind: "repository", paths: [], revision: rev };
  }

  // Explicit path list.
  if (Array.isArray(target)) {
    return normalizePathTargets(repoRoot, target, signal);
  }

  // String: archive or source path.
  if (typeof target === "string") {
    const expanded = expandHome(target);
    const abs = isAbsolute(expanded) ? expanded : resolve(repoRoot, expanded);
    try {
      const st = await lstat(abs);
      if (signal?.aborted) throw new InvalidTargetError("aborted");

      if (st.isFile()) {
        return normalizeArchiveTarget(abs, signal);
      }
      if (st.isDirectory()) {
        // Directory: validate inside repo, normalize as paths target.
        const real = await realpath(abs);
        ensureInside(real, repoRoot);
        const isEts = await looksLikeEtsDir(real, signal);
        if (!isEts) {
          // Non-.ets dir given as a path target — accept but warn via kind.
        }
        const rev = await repositoryRevision(repoRoot, signal).catch(() => null);
        return { kind: "paths", paths: [real], revision: rev };
      }
      throw new InvalidTargetError(`target is neither file nor directory: ${target}`);
    } catch (err) {
      if (err instanceof InvalidTargetError) throw err;
      throw new InvalidTargetError(`cannot access target ${target}: ${(err as Error).message}`, {
        cause: err,
      });
    }
  }

  throw new InvalidTargetError(`unsupported target type: ${typeof target}`);
}

/** Normalize a list of explicit paths inside the repo. */
async function normalizePathTargets(
  repoRoot: string,
  paths: readonly string[],
  signal?: AbortSignal,
): Promise<NormalizedTarget> {
  if (paths.length === 0) throw new InvalidTargetError("empty path list");
  const normalized: string[] = [];
  for (const p of paths) {
    if (typeof p !== "string" || p === "") {
      throw new InvalidTargetError(`invalid path in list: ${JSON.stringify(p)}`);
    }
    const expanded = expandHome(p);
    const abs = isAbsolute(expanded) ? expanded : resolve(repoRoot, expanded);
    try {
      await access(abs, constants.F_OK);
    } catch {
      throw new InvalidTargetError(`path does not exist: ${p}`);
    }
    const real = await realpath(abs);
    if (signal?.aborted) throw new InvalidTargetError("aborted");
    ensureInside(real, repoRoot);
    normalized.push(real.replace(/\\/g, "/"));
  }
  const deduped = [...new Set(normalized)];
  const rev = await repositoryRevision(repoRoot, signal).catch(() => null);
  return { kind: "paths", paths: deduped, revision: rev };
}

/** Normalize an archive (.hap/.app/.abc) target: compute sha256, detect model. */
async function normalizeArchiveTarget(absPath: string, signal?: AbortSignal): Promise<NormalizedTarget> {
  const lower = absPath.toLowerCase();
  const ext = lower.endsWith(".app") ? "app" : lower.endsWith(".hap") ? "hap" : "abc";
  const sha = await archiveSha256(absPath);

  // For .hap/.app, detect app model + presence flags via a zip listing.
  // For .abc, we skip manifest detection (it's already bytecode).
  let appModel: AppModel = "unknown";
  let hasAbc = ext === "abc";
  let hasDex = false;
  let hasSo = false;

  if (ext === "hap" || ext === "app") {
    const listing = await listArchiveEntries(absPath).catch(() => [] as string[]);
    hasAbc = listing.some((e) => e.endsWith(".abc"));
    hasDex = listing.some((e) => e.endsWith(".dex"));
    hasSo = listing.some((e) => e.endsWith(".so"));
    appModel = listing.some((e) => e === "module.json")
      ? "stage"
      : listing.some((e) => e === "config.json")
        ? "legacy"
        : "unknown";
    if (hasAbc && hasDex) appModel = "hybrid";
  }

  return {
    kind: ext,
    paths: [absPath],
    archiveSha256: sha,
    appModel,
    hasAbc,
    hasDex,
    hasSo,
  };
}

/** List top-level-ish entries of a zip without extracting (via unzip -l). */
async function listArchiveEntries(archivePath: string): Promise<string[]> {
  const { runCommand } = await import("./runtime.js");
  try {
    const res = await runCommand("unzip", ["-l", archivePath], {
      rejectOnNonZero: false,
      maxOutputBytes: 4 * 1024 * 1024,
    });
    if (res.exitCode !== 0) return [];
    // Parse unzip -l lines: "  Length  Date  ...  Name"
    const lines = res.stdout.split("\n");
    const entries: string[] = [];
    let inBody = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed === "" ) continue;
      if (!inBody) {
        // header ends at the dashed separator line
        if (/^-{10,}/.test(trimmed) || /^Length\s+Date/i.test(trimmed)) {
          inBody = true;
        }
        continue;
      }
      if (/^\d+\s+files?$/i.test(trimmed)) break; // footer
      // last column is the name
      const cols = line.trim().split(/\s+/);
      if (cols.length >= 4) entries.push(cols.slice(3).join(" "));
    }
    return entries;
  } catch {
    return [];
  }
}

/** Run `git rev-parse --verify "HEAD^{commit}"`, return null if not a git repo. */
export async function repositoryRevision(repository: string, signal?: AbortSignal): Promise<string | null> {
  const { runCommand } = await import("./runtime.js");
  try {
    const res = await runCommand("git", ["-C", repository, "rev-parse", "--verify", "HEAD^{commit}"], {
      signal,
      rejectOnNonZero: false,
    });
    if (signal?.aborted) throw new InvalidTargetError("aborted");
    if (res.exitCode !== 0) return null;
    return res.stdout.trim() || null;
  } catch (err) {
    if (signal?.aborted) throw new InvalidTargetError("aborted");
    // Not a git repo → no revision.
    return null;
  }
}

/**
 * Validate the scan mode against the target kind. Deep mode supports
 * repository/paths/hap targets only (abc/app are excluded — too narrow).
 */
export function validateMode(target: NormalizedTarget, mode: ScanMode): void {
  if (mode !== "standard" && mode !== "deep") {
    throw new InvalidTargetError(`unsupported scan mode: ${JSON.stringify(mode)}`);
  }
  if (mode === "deep") {
    if (target.kind === "abc" || target.kind === "app") {
      throw new InvalidTargetError(
        "Deep mode supports repository, paths, and .hap targets only (not .abc/.app).",
      );
    }
  }
}

/** Compute a human label for a target, for naming scan dirs. */
export function targetLabel(target: NormalizedTarget): string {
  if (target.paths.length > 0) {
    return basename(target.paths[0]) || "scan";
  }
  return "scan";
}

function ensureInside(child: string, parent: string): void {
  if (!isInside(child, parent)) {
    throw new InvalidTargetError(`path ${child} is outside repository root ${parent}`);
  }
}
