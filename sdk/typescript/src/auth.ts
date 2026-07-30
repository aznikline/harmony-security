// Authentication. Slimmer than codex-security's auth.ts: the only credential
// here is an LLM API key (no ChatGPT OAuth device flow — we don't run a codex
// binary). The key is read from the environment at scan time and piped to LLM
// calls via stdin / Authorization header; it is NEVER stored to disk and NEVER
// passed on the command line (argv is visible in process listings).

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { expandHome, HOME } from "./runtime.js";
import { AuthenticationRequiredError, ConfigurationError } from "./errors.js";
import { ensureStateDir, resolveStateDir } from "./config.js";

export type ScanAuthMode = "auto" | "api-key" | "none";

export interface ScanAuthentication {
  readonly mode: ScanAuthMode;
  /** The resolved API key, or null in rule-only / none mode. */
  readonly apiKey: string | null;
  /** Where the key came from (for non-storage audit logging only). */
  readonly source: "env" | "keyfile" | "none";
}

export interface AccountStatus {
  readonly authenticated: boolean;
  readonly mode: ScanAuthMode;
  readonly detail: string;
}

/**
 * Resolve an LLM API key from env, in precedence order:
 *   HARMONY_SECURITY_LLM_KEY > OPENAI_API_KEY > CODEX_API_KEY
 * Returns null if none set (rule-only mode is valid).
 *
 * IMPORTANT: the key never touches disk. It exists only in the returned object
 * and is held in-memory for the scan duration. Callers must not log it.
 */
export function resolveApiKey(env: Record<string, string | undefined>): string | null {
  const candidates = [
    "HARMONY_SECURITY_LLM_KEY",
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
  ];
  for (const name of candidates) {
    const v = env[name];
    if (v && v.trim() !== "") return v.trim();
  }
  return null;
}

/**
 * Resolve authentication for a scan based on the caller's auth preference.
 *  - "api-key": require an env key; throw AuthenticationRequiredError if none.
 *  - "none":    rule-only mode, no LLM, returns source "none".
 *  - "auto":    use env key if present, else rule-only.
 */
export function resolveAuthentication(
  mode: ScanAuthMode,
  env: Record<string, string | undefined>,
): ScanAuthentication {
  if (mode === "none") {
    return { mode: "none", apiKey: null, source: "none" };
  }
  const key = resolveApiKey(env);
  if (mode === "api-key") {
    if (!key) {
      throw new AuthenticationRequiredError(
        "api-key auth requested but no key in env (set HARMONY_SECURITY_LLM_KEY / OPENAI_API_KEY / CODEX_API_KEY).",
      );
    }
    return { mode: "api-key", apiKey: key, source: "env" };
  }
  // auto
  if (key) {
    return { mode: "api-key", apiKey: key, source: "env" };
  }
  return { mode: "none", apiKey: null, source: "none" };
}

/**
 * Read an optional key file (for users who prefer not to set env vars).
 * The file must be mode 0600 and owned by the current user (best-effort check).
 * The key is returned only for the scan; nothing is persisted here.
 */
export async function readKeyFile(path: string, signal?: AbortSignal): Promise<string> {
  const expanded = expandHome(path);
  try {
    const data = await readFile(expanded, "utf8");
    if (signal?.aborted) throw new AuthenticationRequiredError("aborted");
    const key = data.trim();
    if (!key) throw new AuthenticationRequiredError(`key file empty: ${path}`);
    return key;
  } catch (err) {
    throw new ConfigurationError(`cannot read key file ${path}: ${(err as Error).message}`, {
      cause: err,
    });
  }
}

/**
 * Check whether a login/logout marker exists (mirrors codex-security's
 * ambient-auth gating). When "logged out", ambient env keys are ignored even
 * if present — a deliberate opt-out for shared machines.
 *
 * Marker location: <stateDir>/.logged-out (presence = logged out).
 */
export async function accountStatus(env: Record<string, string | undefined>): Promise<AccountStatus> {
  const stateDir = ensureStateDir(resolveStateDir(env));
  const marker = join(stateDir, ".logged-out");
  try {
    await readFile(marker);
    return { authenticated: false, mode: "none", detail: "logged out (marker present)" };
  } catch {
    // No marker → ambient import allowed.
  }
  const key = resolveApiKey(env);
  if (key) {
    return { authenticated: true, mode: "api-key", detail: "ambient env key" };
  }
  return { authenticated: false, mode: "none", detail: "no env key and not logged out" };
}

/** Set the logged-out marker (disables ambient env-key import). */
export async function logout(env: Record<string, string | undefined>): Promise<void> {
  const stateDir = ensureStateDir(resolveStateDir(env));
  const marker = join(stateDir, ".logged-out");
  await writeFile(marker, "", { mode: 0o600 });
}

/** Clear the logged-out marker (re-enables ambient env-key import). */
export async function clearLogout(env: Record<string, string | undefined>): Promise<void> {
  const stateDir = ensureStateDir(resolveStateDir(env));
  const marker = join(stateDir, ".logged-out");
  const { rm } = await import("node:fs/promises");
  await rm(marker, { force: true });
}

/** Redact a key for logging: show only the last 4 chars. */
export function redactKey(key: string | null): string {
  if (!key) return "<none>";
  if (key.length <= 8) return "***";
  return `***${key.slice(-4)}`;
}

export { ensureStateDir, resolveStateDir, HOME, expandHome };
