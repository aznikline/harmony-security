// Error hierarchy. Mirrors the codex-security shape: a base class carrying a
// machine-readable code, plus narrow subclasses for each failure mode the
// orchestrator can distinguish and handle programmatically.

export type ErrorCode =
  | "HARMONY_SECURITY_ERROR"
  | "AUTHENTICATION_REQUIRED"
  | "CONFIGURATION"
  | "CONTRACT_VALIDATION"
  | "INCOMPLETE_SCAN"
  | "INVALID_TARGET"
  | "OUTPUT_DIRECTORY"
  | "OUTPUT_INSIDE_PROTECTED_ROOT"
  | "PLUGIN_BOOTSTRAP"
  | "PLUGIN_PYTHON_UNAVAILABLE"
  | "SCAN_COST_LIMIT_EXCEEDED"
  | "SCAN_INTERRUPTED"
  | "DECOMPILE_FAILED"
  | "LLM_UNAVAILABLE"
  | "PATCH_FAILED";

/**
 * Base class for all errors thrown by the SDK. Wraps a `cause` (per the
 * ES2022 cause convention) and exposes a stable `code` for programmatic
 * handling. Never stringify secrets into `message` — scrub first.
 */
export class HarmonySecurityError extends Error {
  readonly code: ErrorCode;

  constructor(message: string, options?: { cause?: unknown; code?: ErrorCode }) {
    super(message, { cause: options?.cause });
    this.name = new.target.name;
    this.code = options?.code ?? "HARMONY_SECURITY_ERROR";
  }
}

/** No usable LLM credential or stored auth found. */
export class AuthenticationRequiredError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "AUTHENTICATION_REQUIRED" });
  }
}

/** Malformed config, unsupported option combination, or missing required config. */
export class ConfigurationError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "CONFIGURATION" });
  }
}

/** Scan contract failed validation — manifest/findings/coverage inconsistent,
 * schema mismatch, symlink/path-traversal, or SHA-256 fingerprint drift.
 * Indicates a scan was forged, truncated, or corrupted. */
export class ContractValidationError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "CONTRACT_VALIDATION" });
  }
}

/** Required scan artifacts missing after a run (manifest/findings/coverage/report). */
export class IncompleteScanError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "INCOMPLETE_SCAN" });
  }
}

/** Target path missing, not a file/dir, outside the repo root, or wrong model. */
export class InvalidTargetError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "INVALID_TARGET" });
  }
}

/** Output directory invalid (symlink, non-dir, non-empty, control chars). */
export class OutputDirectoryError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "OUTPUT_DIRECTORY" });
  }
}

/** Output/temp dir would resolve inside the protected root — refuse to avoid
 * the scan writing into the very tree it scans. */
export class OutputInsideProtectedRootError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "OUTPUT_INSIDE_PROTECTED_ROOT" });
  }
}

/** The bundled plugin / skill scripts could not be located or bootstrapped. */
export class PluginBootstrapError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "PLUGIN_BOOTSTRAP" });
  }
}

/** No Python 3.10+ interpreter available for the dayu runtime. */
export class PluginPythonUnavailableError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "PLUGIN_PYTHON_UNAVAILABLE" });
  }
}

/** Scan aborted because the estimated cost exceeded the caller's ceiling. */
export class ScanCostLimitExceededError extends HarmonySecurityError {
  readonly costUsd: number;
  readonly maxCostUsd: number;

  constructor(costUsd: number, maxCostUsd: number) {
    super(`Estimated cost $${costUsd.toFixed(4)} exceeds limit $${maxCostUsd.toFixed(4)}`, {
      code: "SCAN_COST_LIMIT_EXCEEDED",
    });
    this.costUsd = costUsd;
    this.maxCostUsd = maxCostUsd;
  }
}

/** Scan was interrupted (signal aborted, runtime killed). */
export class ScanInterruptedError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "SCAN_INTERRUPTED" });
  }
}

/** A decompile-pipeline script (abcde/dayu/ark_disasm) exited non-zero. */
export class DecompileFailedError extends HarmonySecurityError {
  readonly script: string;
  readonly exitCode: number | null;

  constructor(script: string, exitCode: number | null, message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "DECOMPILE_FAILED" });
    this.script = script;
    this.exitCode = exitCode;
  }
}

/** LLM endpoint unreachable or returned no usable response for verify/patch. */
export class LlmUnavailableError extends HarmonySecurityError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "LLM_UNAVAILABLE" });
  }
}

/** Patch generation, apply --check, or post-apply build verification failed. */
export class PatchFailedError extends HarmonySecurityError {
  readonly findingId: string;

  constructor(findingId: string, message: string, options?: { cause?: unknown }) {
    super(message, { ...options, code: "PATCH_FAILED" });
    this.findingId = findingId;
  }
}

/** True if the thrown value is (or wraps) a HarmonySecurityError. */
export function isHarmonySecurityError(value: unknown): value is HarmonySecurityError {
  return value instanceof HarmonySecurityError;
}

/** Extract the innermost HarmonySecurityError from a cause chain, if any. */
export function unwrapHarmonySecurityError(value: unknown): HarmonySecurityError | null {
  let current: unknown = value;
  let depth = 0;
  while (current && depth < 32) {
    if (current instanceof HarmonySecurityError) return current;
    current = (current as { cause?: unknown })?.cause;
    depth++;
  }
  return null;
}
