// Decompile bridge: locate the harmonyos-reverse-skill scripts and drive the
// Phase 0→4 pipeline over a target. The skill scripts are invoked by path
// (the skill is NOT bundled — it lives at /Users/wizout/op/reverse/harmonyos-
// reverse-skill). We resolve the script dir, validate it, and spawn each
// phase with a trusted environment, capturing stdout for parse.ts.
//
// Pipeline:
//   Phase 0  fingerprint.sh      — routing (abc vs dex)
//   Phase 1  unpack-hap.sh       — module.json, ets/*.abc, libs/*.so
//   Phase 2  string-sweep.sh     — urls/crypto/auth markers
//   Phase 3a dump-classes.sh     — class list
//   Phase 3b list-methods.sh     — methods per class (needs .pa)
//   Phase 4  decompile-method.sh — pcode for target methods (best-effort)
//
// We never run Phase 5 (dynamic hdc) from the SDK — that's a manual step.

import { stat } from "node:fs/promises";
import { join } from "node:path";
import { existsSync } from "node:fs";
import { PluginBootstrapError, DecompileFailedError } from "../errors.js";
import { runCommand, type RunResult } from "../runtime.js";
import { parsePipelineOutput } from "./parse.js";
import type { DecompileArtifacts } from "../rules/types.js";
import type { HarmonyToolchain } from "../runtime.js";
import { DEFAULT_TOOLCHAIN_ROOT } from "../version.js";

const SKILL_DEFAULT = "/Users/wizout/op/reverse/harmonyos-reverse-skill";

export interface DecompileBridgeOptions {
  /** Override the skill root (contains plugins/harmonyos-reverse/...). */
  readonly skillRoot?: string;
  /** Resolved harmonyos toolchain. */
  readonly toolchain: HarmonyToolchain;
  /** Where to write decompile artifacts for this scan. */
  readonly workDir: string;
  readonly signal?: AbortSignal;
  /** Protected root for PATH sanitization (the scan target's parent). */
  readonly protectedRoot: string;
  /** Environment (for the TRUST_SKILL_DEV escape hatch + toolchain vars). */
  readonly env?: Record<string, string | undefined>;
}

export interface DecompileOutput {
  readonly artifacts: DecompileArtifacts;
  /** Raw concatenated stdout (for evidence/debugging). */
  readonly rawStdout: string;
  /** Files processed (for coverage). */
  readonly files: { readonly path: string; readonly kind: string }[];
  /** Whether abcde/dayu were actually available. */
  readonly toolchainReady: boolean;
}

const SCRIPTS_DIR =
  "plugins/harmonyos-reverse/skills/harmonyos-reverse/scripts";

/** Resolve the skill scripts directory, validating the known entry exists. */
export function resolveSkillScripts(skillRoot: string): string {
  const dir = join(skillRoot, SCRIPTS_DIR);
  if (!existsSync(join(dir, "fingerprint.sh"))) {
    throw new PluginBootstrapError(
      `harmonyos-reverse-skill scripts not found at ${dir} (looked for fingerprint.sh). Set skillRoot to the repo root.`,
    );
  }
  return dir;
}

/** Resolve the skill root: caller override → env → default path. */
export function resolveSkillRoot(env: Record<string, string | undefined> = process.env): string {
  const candidates = [
    env["HARMONYOS_SKILL_ROOT"],
    DEFAULT_TOOLCHAIN_ROOT === "/Users/wizout/op/reverse"
      ? SKILL_DEFAULT
      : join(DEFAULT_TOOLCHAIN_ROOT, "harmonyos-reverse-skill"),
  ].filter(Boolean) as string[];
  for (const c of candidates) {
    if (existsSync(join(c, SCRIPTS_DIR, "fingerprint.sh"))) return c;
  }
  // Fall back to the first candidate anyway — resolveSkillScripts will throw a clear error.
  return candidates[0] ?? SKILL_DEFAULT;
}

/**
 * Check the toolchain readiness via check-deps.sh. Returns false if incomplete
 * (scan can still proceed with a degraded pipeline, but decompile is skipped).
 */
export async function checkDeps(
  scriptsDir: string,
  protectedRoot: string,
  signal?: AbortSignal,
): Promise<boolean> {
  const toolchainEnv = buildToolchainEnv(protectedRoot);
  try {
    const res = await runCommand("bash", [join(scriptsDir, "check-deps.sh")], {
      env: toolchainEnv,
      signal,
      rejectOnNonZero: false,
      maxOutputBytes: 1 * 1024 * 1024,
    });
    if (res.exitCode !== 0) return false;
    // check-deps prints OK/INCOMPLETE; treat INCOMPLETE as not ready.
    return !/INCOMPLETE/i.test(res.stdout);
  } catch {
    return false;
  }
}

/**
 * Run the full Phase 0→4 pipeline over a target path. For source-target scans
 * (.ets dir), only string-sweep + (optionally) dump-classes apply — there is
 * no .abc. For archive scans (.hap/.app/.abc), the full pipeline runs.
 */
export async function runPipeline(
  targetPath: string,
  options: DecompileBridgeOptions,
): Promise<DeompilePipelineResult> {
  const skillRoot = options.skillRoot ?? resolveSkillRoot();
  const scriptsDir = resolveSkillScripts(skillRoot);
  // Verify skill-script integrity before any spawn (pinned SHA-256 manifest,
  // unless HARMONY_SECURITY_TRUST_SKILL_DEV is set). Guards against a tampered
  // script forging decompile output that feeds every rule.
  const { requireSkillScriptsIntegrity } = await import("../skill-integrity.js");
  await requireSkillScriptsIntegrity(scriptsDir, options.env ?? process.env);
  const toolchainEnv = buildToolchainEnv(options.protectedRoot, options.toolchain);

  const outputs: RunResult[] = [];
  const files: { path: string; kind: string }[] = [];
  let routing: "abc" | "dex" | "hybrid" | "unknown" = "unknown";

  const run = async (script: string, args: readonly string[]): Promise<RunResult> => {
    try {
      const res = await runCommand("bash", [join(scriptsDir, script), ...args], {
        env: toolchainEnv,
        signal: options.signal,
        rejectOnNonZero: false,
        maxOutputBytes: 8 * 1024 * 1024,
        cwd: options.workDir,
      });
      outputs.push(res);
      return res;
    } catch (err) {
      throw new DecompileFailedError(script, null, (err as Error).message, { cause: err });
    }
  };

  // Phase 0: fingerprint (only meaningful for archives; harmless for dirs).
  const isArchive = /\.(hap|app|abc)$/i.test(targetPath);
  if (isArchive) {
    const fp = await run("fingerprint.sh", [targetPath]);
    if (/→ DEX, no ABC/i.test(fp.stdout)) routing = "dex";
    else if (/ABC present/i.test(fp.stdout)) routing = "abc";
    else if (/Hybrid/i.test(fp.stdout)) routing = "hybrid";
    if (routing === "dex") {
      // DEX-only → this skill doesn't apply; surface a clear signal.
      return {
        artifacts: emptyArtifacts(targetPath, files),
        rawStdout: outputs.map((o) => o.stdout).join("\n"),
        files,
        toolchainReady: options.toolchain.abcdeJar !== null,
        routing: "dex",
        routedAway: true,
      };
    }
  }

  // Phase 1: unpack only .hap/.app (ZIP containers). A bare .abc is already
  // bytecode — it needs no unpack, and string-sweep/dump-classes run on it
  // directly.
  const isContainer = /\.(hap|app)$/i.test(targetPath);
  let abcPath: string | null = null;
  if (isContainer) {
    await run("unpack-hap.sh", [targetPath, options.workDir]).catch(() => null);
    abcPath = join(options.workDir, "ets", "modules.abc");
    files.push({ path: abcPath, kind: "abc" });
    files.push({ path: join(options.workDir, "module.json"), kind: "hap-entry" });
  } else if (/\.abc$/i.test(targetPath)) {
    abcPath = targetPath;
    files.push({ path: targetPath, kind: "abc" });
  } else {
    // Source directory.
    files.push({ path: targetPath, kind: "ets" });
    abcPath = findSourceAbc(targetPath);
  }

  // Phase 2: string sweep over the resolved .abc.
  if (abcPath) {
    await run("string-sweep.sh", [abcPath]).catch(() => null);
    // Phase 3a: dump classes.
    await run("dump-classes.sh", [abcPath]).catch(() => null);
    // Phase 3b/4 need a .pa (Panda Assembly) from ark_disasm — not on PATH
    // by default; skip (the skill documents this limitation).
  }

  const rawStdout = outputs.map((o) => o.stdout).join("\n");
  const artifacts = parsePipelineOutput(rawStdout, files);

  return {
    artifacts,
    rawStdout,
    files,
    toolchainReady: options.toolchain.abcdeJar !== null,
    routing,
    routedAway: false,
  };
}

/** Build an environment for the skill scripts: toolchain vars + sanitized PATH. */
function buildToolchainEnv(
  protectedRoot: string,
  toolchain?: HarmonyToolchain,
): Record<string, string | undefined> {
  const env: Record<string, string | undefined> = { ...process.env };
  env["HARMONYOS_TOOLCHAIN_ROOT"] = toolchain?.root ?? DEFAULT_TOOLCHAIN_ROOT;
  env["REVERSE_ROOT"] = toolchain?.root ?? DEFAULT_TOOLCHAIN_ROOT;
  env["GIT_TERMINAL_PROMPT"] = "0";
  if (toolchain?.abcdeJar) env["ABCDE_JAR"] = toolchain.abcdeJar;
  if (toolchain?.dayuDir) env["DAYU_DIR"] = toolchain.dayuDir;
  if (toolchain?.dayuPython) {
    env["DAYU_PY"] = toolchain.dayuPython;
    env["PYTHON"] = toolchain.dayuPython;
  }
  // The scripts probe JAVA_HOME; let them (they probe common paths).
  return env;
}

/** Locate a .abc under a source dir (best-effort). */
function findSourceAbc(sourceDir: string): string | null {
  // ArkTS build output usually under build/.../ets/modules.abc — but for a
  // source-only scan we likely don't have a build dir. Return null to skip.
  const candidate = join(sourceDir, "build", "default", "outputs", "default", "entry-default-signed.hap");
  return existsSync(candidate) ? candidate : null;
}

function emptyArtifacts(
  targetPath: string,
  files: { path: string; kind: string }[],
): DecompileArtifacts {
  return {
    permissions: [],
    abilities: [],
    classes: [],
    methods: {},
    methodBodies: {},
    strings: { urls: [], crypto: [], auth: [], jsonFields: [], base64Blobs: [] },
    nativeLibs: [],
    files: files.length ? files : [{ path: targetPath, kind: "unknown" }],
  };
}

export interface DeompilePipelineResult {
  readonly artifacts: DecompileArtifacts;
  readonly rawStdout: string;
  readonly files: { readonly path: string; readonly kind: string }[];
  readonly toolchainReady: boolean;
  readonly routing: "abc" | "dex" | "hybrid" | "unknown";
  /** True when the target was DEX-only and routed to an Android skill. */
  readonly routedAway: boolean;
}

export { parsePipelineOutput };
