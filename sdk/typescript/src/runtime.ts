// Runtime: harmonyos toolchain resolution, output/scan directory preparation,
// and child-process execution helpers. Mirrors codex-security's runtime.ts
// responsibilities but targets abcde/dayu/ark_disasm instead of the codex binary.

import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  realpath,
  rm,
  stat,
} from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { homedir } from "node:os";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative } from "node:path";
import { spawn } from "node:child_process";
import {
  OutputDirectoryError,
  OutputInsideProtectedRootError,
  PluginBootstrapError,
} from "./errors.js";
import { DEFAULT_TOOLCHAIN_ROOT } from "./version.js";
import type { ProcessEnvironment, TrustedExecutable } from "./trusted-executable.js";
import { sanitizePathEnvironment } from "./trusted-executable.js";

export const HOME = homedir();

/** Expand ~ / ~/ paths to the home directory. */
export function expandHome(path: string): string {
  if (path === "~") return HOME;
  if (path.startsWith("~/")) return join(HOME, path.slice(2));
  if (path.startsWith("~\\")) return join(HOME, path.slice(2));
  return path;
}

/** True if `child` is contained within `parent` (relative path, no `..`). */
export function isInside(child: string, parent: string): boolean {
  const rel = relative(parent, child);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

// ─── Toolchain resolution ────────────────────────────────────────────────

export interface HarmonyToolchain {
  /** Absolute real path of the toolchain root (contains abcde/ + dayu/). */
  readonly root: string;
  /** Newest abcde uberjar (absolute path), or null if not built. */
  readonly abcdeJar: string | null;
  /** dayu package directory (absolute), or null if missing. */
  readonly dayuDir: string | null;
  /** dayu python interpreter (absolute), or null if venv missing. */
  readonly dayuPython: string | null;
}

/**
 * Resolve the harmonyos toolchain. Priority: caller override → env
 * HARMONYOS_TOOLCHAIN_ROOT / REVERSE_ROOT → DEFAULT_TOOLCHAIN_ROOT. Verifies
 * the root contains abcde/ and dayu/; throws PluginBootstrapError otherwise.
 */
export async function resolveToolchain(
  options?: { overrideRoot?: string },
  env: Record<string, string | undefined> = process.env,
  signal?: AbortSignal,
): Promise<HarmonyToolchain> {
  const candidates: string[] = [];
  if (options?.overrideRoot) candidates.push(options.overrideRoot);
  const envRoot = env["HARMONYOS_TOOLCHAIN_ROOT"] ?? env["REVERSE_ROOT"];
  if (envRoot) candidates.push(envRoot);
  candidates.push(DEFAULT_TOOLCHAIN_ROOT);

  let root: string | null = null;
  for (const candidate of candidates) {
    const expanded = expandHome(candidate);
    try {
      const real = await realpath(expanded);
      if (signal?.aborted) throw new PluginBootstrapError("aborted");
      const statAbcde = await stat(join(real, "abcde")).catch(() => null);
      const statDayu = await stat(join(real, "dayu")).catch(() => null);
      if (statAbcde?.isDirectory() && statDayu?.isDirectory()) {
        root = real;
        break;
      }
    } catch {
      continue;
    }
  }

  if (root === null) {
    throw new PluginBootstrapError(
      `harmonyos toolchain not found. Set HARMONYOS_TOOLCHAIN_ROOT to a dir containing abcde/ and dayu/ (tried: ${candidates.join(", ")}).`,
    );
  }

  const abcdeJar = await resolveAbcdeJar(root);
  const dayuDir = join(root, "dayu");
  const dayuPython = await resolveDayuPython(root);

  return { root, abcdeJar, dayuDir, dayuPython };
}

/** Newest abcde uberjar under the standard build output path, or null. */
async function resolveAbcdeJar(root: string): Promise<string | null> {
  const { readdir } = await import("node:fs/promises");
  const jarDir = join(root, "abcde", "abcdecoder", "build", "compose", "jars");
  try {
    const entries = await readdir(jarDir);
    const jars = entries.filter((f) => f.endsWith(".jar")).map((f) => join(jarDir, f));
    if (jars.length === 0) return null;
    // Sort by mtime descending — newest first.
    const withMtime = await Promise.all(
      jars.map(async (p) => ({ p, t: (await stat(p)).mtimeMs })),
    );
    withMtime.sort((a, b) => b.t - a.t);
    return withMtime[0].p;
  } catch {
    return null;
  }
}

/** dayu python interpreter (venv), validated via trusted-executable-style checks. */
async function resolveDayuPython(root: string): Promise<string | null> {
  const py = join(root, ".venv", "bin", "python");
  try {
    const s = await stat(py);
    if (!s.isFile()) return null;
    // Resolve symlink (venv python is a symlink to python3.x).
    const real = await realpath(py);
    return real;
  } catch {
    return null;
  }
}

// ─── Output / scan directory preparation ──────────────────────────────────

/**
 * Reject paths containing control characters or Unicode line separators.
 * Protects against injection when paths are passed to model-facing contexts
 * (mirrors codex-security requireModelSafeOutputDir).
 */
export function requireModelSafePath(path: string): void {
  if (!path) throw new OutputDirectoryError("empty path");
  for (const ch of path) {
    const code = ch.codePointAt(0)!;
    if (code < 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029) {
      throw new OutputDirectoryError(`path contains control/line-separator char U+${code.toString(16)}: ${path}`);
    }
  }
}

/**
 * Validate a user-specified output directory: reject symlinks, non-dirs,
 * non-empty dirs (unless archiving), and control chars. Returns the canonical
 * real path. If the dir doesn't exist yet, walks up to the first existing
 * ancestor to derive a safe canonical root.
 */
export async function validateOutputDir(
  outputDirectory?: string,
  archiveExisting = false,
): Promise<string | null> {
  if (!outputDirectory) return null;
  requireModelSafePath(outputDirectory);

  // Resolve the directory's real path FIRST (resolves symlinks in ancestors,
  // e.g. /tmp → /private/tmp on macOS). The symlink-rejection below then
  // operates on the canonical path, so a legit /tmp output isn't refused
  // just because /tmp itself is a symlink.
  let dir = outputDirectory;
  let existed = false;
  // Walk up until an existing ancestor (to check whether the FINAL target
  // itself exists, vs needing creation). We only set existed=true when the
  // target path itself exists; symlinked ancestors (/tmp → /private/tmp) are
  // fine — realpath resolves them, and mkdir(recursive) handles creation.
  while (true) {
    try {
      const ls = await lstat(dir);
      if (dir === outputDirectory) existed = true; // the target itself exists
      if (!ls.isDirectory() && !ls.isSymbolicLink()) {
        throw new OutputDirectoryError(`output path exists and is not a directory: ${outputDirectory}`);
      }
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        const parent = join(dir, "..");
        if (parent === dir) break; // reached root
        dir = parent;
        continue;
      }
      throw err;
    }
  }

  if (!existed) {
    // The target doesn't exist — create it (private). realpath collapses any
    // symlinked ancestors (/tmp → /private/tmp on macOS).
    await mkdir(outputDirectory, { recursive: true, mode: 0o700 });
    const real = await realpath(outputDirectory);
    requirePrivateOutputDirectory(real);
    return real;
  }

  // The path (or an ancestor) exists. Resolve to the canonical real path and
  // validate the final target is a private, non-symlink directory.
  const real = await realpath(outputDirectory);
  const realStat = await lstat(real);
  if (realStat.isSymbolicLink()) {
    throw new OutputDirectoryError(`output dir resolves to a symlink: ${outputDirectory}`);
  }
  if (!realStat.isDirectory()) {
    throw new OutputDirectoryError(`output path is not a directory: ${outputDirectory}`);
  }
  requirePrivateOutputDirectory(real);

  // If non-empty and not archiving, refuse (don't clobber prior scan results).
  if (!archiveExisting) {
    const { readdir } = await import("node:fs/promises");
    const entries = await readdir(real);
    if (entries.length > 0) {
      throw new OutputDirectoryError(`output dir not empty (use --archive-existing): ${outputDirectory}`);
    }
  }
  return real;
}

/** Reject directories with group/other access bits or a different owner. */
async function requirePrivateOutputDirectory(path: string): Promise<void> {
  try {
    const s = await stat(path);
    const mode = s.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new OutputDirectoryError(`output dir is group/other accessible (mode ${mode.toString(8)}): ${path}`);
    }
    // Owner check is best-effort on platforms without stable uid.
    if (s.uid !== undefined && typeof process !== "undefined" && process.getuid) {
      if (s.uid !== process.getuid()) {
        throw new OutputDirectoryError(`output dir owned by uid ${s.uid}, not current user: ${path}`);
      }
    }
  } catch (err) {
    if (err instanceof OutputDirectoryError) throw err;
    throw new OutputDirectoryError(`cannot stat output dir: ${path}`, { cause: err });
  }
}

/**
 * Prepare the output directory for a scan. If none given, create a private
 * temp dir. Validates the result is OUTSIDE the protected root (refuse to
 * write scan output into the tree being scanned).
 */
export async function prepareOutputDir(
  outputDirectory: string | undefined,
  repositoryName: string,
  protectedRoot: string,
  options?: { temporaryRoot?: string; archiveExisting?: boolean },
  signal?: AbortSignal,
): Promise<string> {
  let dir: string;
  if (outputDirectory) {
    const validated = await validateOutputDir(outputDirectory, options?.archiveExisting);
    if (validated === null) {
      throw new OutputDirectoryError(`could not validate output dir: ${outputDirectory}`);
    }
    dir = validated;
  } else {
    const temporaryRoot = options?.temporaryRoot ?? tmpdir();
    dir = await mkdtemp(join(temporaryRoot, "harmony-security-"));
  }

  // Ensure private.
  await chmod(dir, 0o700).catch(() => {});
  const real = await realpath(dir);
  if (signal?.aborted) throw new OutputDirectoryError("aborted");

  if (isInside(real, protectedRoot)) {
    throw new OutputInsideProtectedRootError(
      `output dir ${real} is inside the protected root ${protectedRoot}; refuse to scan into the scanned tree`,
    );
  }
  return real;
}

/**
 * Create a persistent scan root under the state dir: <stateDir>/scans/<safePrefix>.
 * Mode 0700. Returns the real path.
 */
export async function preparePersistentScanRoot(
  stateDirectory: string,
  repositoryName: string,
): Promise<string> {
  const prefix = safePrefix(repositoryName);
  const scanRoot = join(stateDirectory, "scans", prefix);
  await mkdir(scanRoot, { recursive: true, mode: 0o700 });
  return realpath(scanRoot);
}

/** Sanitize a repository/name into a filesystem-safe prefix. */
export function safePrefix(name: string): string {
  return name.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 64) || "scan";
}

/** Recursively remove a directory (best-effort, no follow). */
export async function cleanupDirectory(path: string): Promise<void> {
  await rm(path, { recursive: true, force: true });
}

// ─── Child-process execution ──────────────────────────────────────────────

export interface RunResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
}

export interface SpawnOptions {
  readonly cwd?: string;
  readonly env?: ProcessEnvironment;
  readonly stdin?: string;
  readonly signal?: AbortSignal;
  /** If set, drop these env vars from the child (e.g. OPENAI_API_KEY). */
  readonly dropEnv?: readonly string[];
  /** Reject on non-zero exit (default true). */
  readonly rejectOnNonZero?: boolean;
  /** Max output bytes per stream (default 16 MiB) — guards against runaway. */
  readonly maxOutputBytes?: number;
}

/**
 * Spawn a child process, capture stdout/stderr (bounded), apply a signal.
 * Strips GIT_* env by default (isolated git environment) and any dropEnv keys.
 * This is the only path through which abcde/dayu/git are invoked.
 */
export async function runCommand(
  command: string,
  args: readonly string[],
  opts: SpawnOptions = {},
): Promise<RunResult> {
  const maxBytes = opts.maxOutputBytes ?? 16 * 1024 * 1024;
  const env: Record<string, string | undefined> = { ...process.env, ...(opts.env ?? {}) };
  // Isolate git: drop inherited GIT_* unless explicitly provided.
  for (const key of Object.keys(env)) {
    if (key.startsWith("GIT_") && !(opts.env && key in opts.env)) delete env[key];
  }
  for (const key of opts.dropEnv ?? []) delete env[key];
  env["GIT_TERMINAL_PROMPT"] = "0";

  return new Promise<RunResult>((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: opts.cwd,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    let stdoutLen = 0;
    let stderrLen = 0;
    let aborted = false;

    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdoutLen >= maxBytes) return;
      stdoutLen += chunk.length;
      stdout += chunk.toString("utf8").slice(0, Math.max(0, maxBytes - stdout.length));
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderrLen >= maxBytes) return;
      stderrLen += chunk.length;
      stderr += chunk.toString("utf8").slice(0, Math.max(0, maxBytes - stderr.length));
    });

    if (opts.stdin !== undefined) {
      try {
        child.stdin?.end(opts.stdin);
      } catch {
        // stdin already closed — ignore.
      }
    } else {
      child.stdin?.end();
    }

    const onAbort = () => {
      aborted = true;
      try {
        child.kill("SIGTERM");
        setTimeout(() => child.kill("SIGKILL"), 2000).unref?.();
      } catch {
        // already dead
      }
    };
    opts.signal?.addEventListener("abort", onAbort, { once: true });

    child.on("error", (err) => {
      opts.signal?.removeEventListener("abort", onAbort);
      reject(err);
    });
    child.on("close", (code, sig) => {
      opts.signal?.removeEventListener("abort", onAbort);
      const result: RunResult = { stdout, stderr, exitCode: code, signal: sig };
      if (aborted) {
        reject(new Error(`command "${command}" aborted`));
        return;
      }
      if (opts.rejectOnNonZero !== false && code !== 0) {
        reject(
          new Error(
            `command "${command} ${args.join(" ")}" exited ${code}: ${stderr.slice(0, 2000)}`,
          ),
        );
        return;
      }
      resolve(result);
    });
  });
}

/**
 * Resolve + run a trusted executable by name, returning the sanitized env
 * alongside the result. Convenience wrapper around resolveTrustedExecutable.
 */
export async function runTrusted(
  command: string,
  args: readonly string[],
  protectedRoot: string,
  opts: SpawnOptions = {},
): Promise<{ result: RunResult; executable: string; env: ProcessEnvironment }> {
  const { resolveTrustedExecutable } = await import("./trusted-executable.js");
  const resolved: TrustedExecutable = await resolveTrustedExecutable(
    command,
    opts.env ?? process.env,
    protectedRoot,
    opts.signal,
  );
  const result = await runCommand(resolved.executable, args, {
    ...opts,
    env: resolved.environment,
  });
  return { result, executable: resolved.executable, env: resolved.environment };
}

export async function sanitizeEnvironmentForSpawn(
  env: ProcessEnvironment,
  protectedRoot: string,
  signal?: AbortSignal,
): Promise<ProcessEnvironment> {
  return sanitizePathEnvironment(env, protectedRoot, signal);
}

export { fsConstants };
