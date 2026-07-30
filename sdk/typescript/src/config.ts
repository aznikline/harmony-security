// Configuration model + merge. Mirrors codex-security's config.ts shape but
// slimmed: the "runtime" here is abcde/dayu, not the codex binary, so config
// is just model/effort/toolchain/output defaults.

import { expandHome, HOME } from "./runtime.js";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";

export type JsonObject = { readonly [key: string]: JsonValue };
export type JsonValue = string | number | boolean | null | JsonObject | readonly JsonValue[];

/** Severity threshold below which findings are not surfaced / fail the scan. */
export type SeverityLevel = "critical" | "high" | "medium" | "low" | "none";

export interface HarmonySecurityConfig {
  /** LLM model used for verify + patch (empty → rule-only mode). */
  readonly model?: string;
  /** Reasoning effort for the LLM verify/patch calls. */
  readonly reasoningEffort?: "low" | "medium" | "high";
  /** Override the auto-detected harmonyos toolchain root. */
  readonly toolchainRoot?: string;
  /** Directory for persistent scan state (history, manifest cache). */
  readonly stateDir?: string;
  /** Severity at/below which findings fail a scan in CI mode. */
  readonly failureSeverity?: SeverityLevel;
  /** Maximum estimated USD cost (LLM tokens) before aborting a scan. */
  readonly maxCostUsd?: number;
  /** Disable LLM verify/patch entirely — rule-only findings. */
  readonly noLlm?: boolean;
}

/**
 * Resolved, absolute, validated state directory. Falls back to
 * $CODEX_SECURITY_STATE_DIR-compatible env, then to ~/.harmony-security/state.
 */
export function resolveStateDir(env: Record<string, string | undefined>): string {
  const override = env["HARMONY_SECURITY_STATE_DIR"];
  if (override && override.trim() !== "") return expandHome(override);
  return join(HOME, ".harmony-security", "state");
}

/** Ensure the state dir exists with private permissions (0700). */
export function ensureStateDir(stateDir: string): string {
  if (!existsSync(stateDir)) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  }
  return stateDir;
}

export const DEFAULT_CONFIG: HarmonySecurityConfig = {
  model: "gpt-5",
  reasoningEffort: "medium",
  failureSeverity: "high",
  maxCostUsd: undefined,
  noLlm: false,
};

export const SEVERITY_RANK: Readonly<Record<SeverityLevel, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  none: 0,
};

/** True if `level` meets the `threshold` (e.g. high meets high, low does not). */
export function severityMeetsThreshold(level: SeverityLevel, threshold: SeverityLevel): boolean {
  return SEVERITY_RANK[level] >= SEVERITY_RANK[threshold];
}

/**
 * Merge a caller-provided partial config over defaults, validating fields.
 * Later keys win; explicit `undefined` is treated as "unset".
 */
export function mergedConfig(...partials: (HarmonySecurityConfig | undefined)[]): HarmonySecurityConfig {
  const merged: Record<string, unknown> = {};
  for (const partial of partials) {
    if (!partial) continue;
    for (const [key, value] of Object.entries(partial)) {
      if (value === undefined) continue;
      merged[key] = value;
    }
  }
  const out: HarmonySecurityConfig = { ...DEFAULT_CONFIG, ...(merged as HarmonySecurityConfig) };

  if (out.maxCostUsd !== undefined) {
    if (typeof out.maxCostUsd !== "number" || !Number.isFinite(out.maxCostUsd) || out.maxCostUsd <= 0) {
      throw new TypeError("maxCostUsd must be a positive finite number");
    }
  }
  return out;
}

/** Serialize config to a JSON-safe object (for manifest writing). */
export function configToJsonObject(config: HarmonySecurityConfig): JsonObject {
  const out: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(config)) {
    if (v === undefined) continue;
    out[k] = typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? v : String(v);
  }
  return out;
}
