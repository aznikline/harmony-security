// Trusted-executable resolution. Ported from codex-security's design:
// trust is filesystem-location-based — an executable is "trusted" only if its
// symlink-resolved real path lies OUTSIDE the "protected root" directory.
// There is NO cryptographic verification here (no signatures, no hashes).
// This guards against PATH injection / hijacking from within a scanned tree
// (e.g. a malicious .hap shipping a `git` or `python3` on a hostile PATH).
// It does NOT protect against a hostile writable trusted directory.
//
// The protected root is typically the scan target root; the harmonyos
// toolchain root (/Users/wizout/op/reverse) is explicitly OUTSIDE the
// protected root so abcde/dayu remain usable.

import { access, constants, lstat, realpath } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { isAbsolute, relative } from "node:path";
import { platform } from "node:os";
import { InvalidTargetError } from "./errors.js";

const isWindows = platform() === "win32";

export interface ProcessEnvironment {
  [key: string]: string | undefined;
}

export interface TrustedExecutable {
  /** Canonical real path of the resolved executable (symlinks resolved). */
  readonly executable: string;
  /** A copy of the input environment with unsafe PATH entries removed. */
  readonly environment: ProcessEnvironment;
}

/**
 * True if `path` is contained within `root`. A path is "within" root when the
 * relative path does not start with `..` and is not absolute.
 */
function isWithin(path: string, root: string): boolean {
  const rel = relative(root, path);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

/**
 * Resolve a command name into a concrete executable path by searching PATH,
 * excluding any candidate whose real path falls inside the protected root.
 * Returns the sanitized environment (unsafe PATH entries removed) plus the
 * resolved executable, or throws InvalidTargetError if nothing safe is found.
 */
export async function resolveTrustedExecutable(
  command: string,
  environment: ProcessEnvironment,
  protectedRoot: string,
  signal?: AbortSignal,
): Promise<TrustedExecutable> {
  if (!command) throw new InvalidTargetError("resolveTrustedExecutable: empty command");

  const pathEntries = environment["PATH"]?.split(":").filter(Boolean) ?? [];

  const sanitizedEntries: string[] = [];
  let resolvedExecutable: string | null = null;

  for (const dir of pathEntries) {
    const candidate = `${dir}/${command}`;
    try {
      // Reject symlinks at the candidate level first.
      const stat = await lstat(candidate);
      if (!stat.isFile()) continue;

      const canonical = await realpath(candidate);
      if (signal?.aborted) throw new InvalidTargetError("aborted");

      // Exclude executables inside the protected root — untrusted.
      if (isWithin(canonical, protectedRoot)) continue;

      // Verify execute bit (Unix) or existence (Windows).
      const mode = isWindows ? fsConstants.F_OK : fsConstants.X_OK;
      await access(canonical, mode);
      if (signal?.aborted) throw new InvalidTargetError("aborted");

      sanitizedEntries.push(dir);
      // Take the FIRST trusted hit; later entries are still sanitized for the env.
      if (resolvedExecutable === null) resolvedExecutable = canonical;
    } catch {
      // Candidate missing or inaccessible — drop the entry, keep scanning.
      continue;
    }
  }

  if (resolvedExecutable === null) {
    throw new InvalidTargetError(
      `No trusted executable found for "${command}" outside protected root "${protectedRoot}"`,
    );
  }

  const sanitizedEnvironment: ProcessEnvironment = { ...environment };
  if (sanitizedEntries.length > 0) {
    sanitizedEnvironment["PATH"] = sanitizedEntries.join(":");
  } else {
    // No PATH entries survived; the resolved executable is absolute anyway.
    delete sanitizedEnvironment["PATH"];
  }

  return { executable: resolvedExecutable, environment: sanitizedEnvironment };
}

/**
 * Sanitize an environment for spawning child processes: strip PATH entries
 * that resolve inside the protected root, without resolving a specific command.
 * Used when we shell out to abcde/dayu with a known absolute path but still
 * want a hostile PATH entry to not leak into their child lookups.
 */
export async function sanitizePathEnvironment(
  environment: ProcessEnvironment,
  protectedRoot: string,
  signal?: AbortSignal,
): Promise<ProcessEnvironment> {
  const pathEntries = environment["PATH"]?.split(":").filter(Boolean) ?? [];
  const sanitizedEntries: string[] = [];

  for (const dir of pathEntries) {
    try {
      // Resolve the directory's real path; if the dir doesn't exist yet, skip it.
      const canonical = await realpath(dir).catch(() => null);
      if (canonical === null) continue;
      if (signal?.aborted) throw new InvalidTargetError("aborted");
      if (isWithin(canonical, protectedRoot)) continue;
      sanitizedEntries.push(dir);
    } catch {
      continue;
    }
  }

  const sanitized: ProcessEnvironment = { ...environment };
  if (sanitizedEntries.length > 0) {
    sanitized["PATH"] = sanitizedEntries.join(":");
  } else {
    delete sanitized["PATH"];
  }
  return sanitized;
}

/** Re-export for tests / consumers that need the isWithin heuristic. */
export const __internal = { isWithin, isWindows };
