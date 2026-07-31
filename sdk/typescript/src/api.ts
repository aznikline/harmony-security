// HarmonySecurity — the main SDK class. Mirrors codex-security's CodexSecurity:
// preflight() does a dry-run validation, run() executes the full pipeline and
// returns a ScanResult, close() cleans up. The pipeline:
//
//   normalize target → prepare scan dir → decompile pipeline → rule engine →
//   LLM verify (optional) → LLM patch (source targets only) → collect/contract
//   validate → ScanResult
//
// Anti-concurrency: a single instance runs one operation at a time (the runtime
// holds a shared scan dir + credential state). close() is idempotent.

import { createHash, randomBytes } from "node:crypto";
import { join } from "node:path";
import { writeFile, mkdir } from "node:fs/promises";
import type {
  Confidence,
  CoverageDocument,
  FindingsDocument,
  Finding,
  NormalizedTarget,
  ScanManifest,
  ScanMode,
  TurnResultMetadata,
} from "./models.js";
import type { HarmonySecurityConfig, SeverityLevel } from "./config.js";
import { mergedConfig, resolveStateDir, ensureStateDir, configToJsonObject, severityMeetsThreshold } from "./config.js";
import { normalizeTarget, validateMode, targetLabel, repositoryRevision } from "./targets.js";
import type { ScanTarget } from "./targets.js";
import {
  resolveToolchain,
  prepareOutputDir,
  preparePersistentScanRoot,
  cleanupDirectory,
  HOME,
} from "./runtime.js";
import { resolveAuthentication } from "./auth.js";
import type { ScanAuthMode, ScanAuthentication } from "./auth.js";
import { estimateScanCost, enforceCostLimit } from "./cost.js";
import type { ScanCost } from "./cost.js";
import { RuleRunner } from "./rules/index.js";
import type { FindingCandidate } from "./rules/types.js";
import { runPipeline } from "./decompile/bridge.js";
import { createLlmClient } from "./llm/client.js";
import { verifyCandidates, candidatesToFindingsRuleOnly } from "./llm/verify.js";
import { patchFinding, suggestRemediation } from "./llm/patch.js";
import { loadContract, fingerprintFinding, requireScanFile } from "./contract.js";
import { buildSarif, serializeSarif } from "./sarif.js";
import {
  HarmonySecurityError,
  AuthenticationRequiredError,
  IncompleteScanError,
  ScanInterruptedError,
  isHarmonySecurityError,
} from "./errors.js";
import { VERSION, BUNDLED_PLUGIN_VERSION } from "./version.js";

export interface HarmonySecurityMetadata {
  readonly version: string;
  readonly pluginVersion: string;
  readonly home: string;
}

export interface ScanReconnectDetails {
  readonly scanId: string;
  readonly scanDir: string;
}

export interface ScanOptions {
  /** Authentication preference. */
  readonly auth?: ScanAuthMode;
  /** Scan target: "repository", a path list, or an archive/dir string. */
  readonly target: ScanTarget;
  /** Scan depth. */
  readonly mode?: ScanMode;
  /** Override the output directory. */
  readonly outputDir?: string;
  /** Archive existing output instead of refusing non-empty dirs. */
  readonly archiveExisting?: boolean;
  /** Cost ceiling (USD) for LLM calls. */
  readonly maxCostUsd?: number;
  /** Severity at/below which the scan fails (CI mode). */
  readonly failureSeverity?: SeverityLevel;
  /** Abort signal. */
  readonly signal?: AbortSignal;
  /** Override the skill root (harmonyos-reverse-skill location). */
  readonly skillRoot?: string;
  /** Observers. */
  readonly onScanStarted?: (scanId: string, scanDir: string) => void;
  readonly onProgress?: (phase: string, detail: string) => void;
  readonly onCost?: (cost: ScanCost) => void;
  readonly onWarning?: (message: string) => void;
}

/** Validated scan metadata computed BEFORE runtime initialization. */
export interface ScanPreflight {
  readonly repository: string;
  readonly target: NormalizedTarget;
  readonly mode: ScanMode;
  readonly outputDir: string | null;
  readonly authentication: ScanAuthentication;
  readonly model: string | undefined;
  readonly reasoningEffort: "low" | "medium" | "high" | undefined;
  readonly maxCostUsd: number | undefined;
  readonly protectedRoot: string;
}

export interface ClientDependencies {
  readonly env: Record<string, string | undefined>;
  readonly toolchainRoot?: string;
}

const DEFAULT_DEPENDENCIES: ClientDependencies = {
  env: process.env,
};

export class HarmonySecurity {
  readonly #config: HarmonySecurityConfig;
  readonly #deps: ClientDependencies;
  #closed = false;
  #closePromise: Promise<void> | null = null;
  #operation: Promise<unknown> | null = null;
  readonly #abort = new AbortController();

  public constructor(
    config: HarmonySecurityConfig = {},
    dependencies: ClientDependencies = DEFAULT_DEPENDENCIES,
  ) {
    this.#config = mergedConfig(config);
    this.#deps = dependencies;
  }

  public get metadata(): HarmonySecurityMetadata {
    return {
      version: VERSION,
      pluginVersion: BUNDLED_PLUGIN_VERSION,
      home: HOME,
    };
  }

  /** Dry-run validation: resolve + normalize the target, check auth, cost.
   * Does NOT initialize the toolchain or start a scan. */
  public async preflight(repository: string, options: ScanOptions): Promise<ScanPreflight> {
    this.#assertOpen();
    const config = mergedConfig(this.#config, {
      maxCostUsd: options.maxCostUsd ?? this.#config.maxCostUsd,
      failureSeverity: options.failureSeverity ?? this.#config.failureSeverity,
    });
    // When the target is an archive file (.hap/.app/.abc), there is no source
    // repository — use the file's parent dir as the protected root. The
    // normalizeTarget call below routes on file-vs-directory regardless.
    let effectiveRepository = repository;
    if (typeof options.target === "string" && options.target !== "repository") {
      const { isHarmonyArchive } = await import("./targets.js");
      if (isHarmonyArchive(options.target)) {
        const { dirname } = await import("node:path");
        effectiveRepository = dirname(options.target);
      }
    }
    const target = await normalizeTarget(effectiveRepository, options.target, options.signal);
    const mode = options.mode ?? "standard";
    validateMode(target, mode);

    const protectedRoot = effectiveRepository;
    const outputDir = await prepareOutputDir(
      options.outputDir,
      targetLabel(target),
      protectedRoot,
      { archiveExisting: options.archiveExisting, temporaryRoot: join(HOME, ".harmony-security", "tmp") },
      options.signal,
    ).catch(() => null);

    const auth = resolveAuthentication(options.auth ?? "auto", this.#deps.env);
    const maxCostUsd = config.maxCostUsd;
    if (maxCostUsd !== undefined) {
      if (target.kind === "hap" || target.kind === "app" || target.kind === "abc") {
        // Cost estimate is rough; enforce before spending.
        const est = estimateScanCost(config.model, 50_000);
        enforceCostLimit(est, maxCostUsd);
      }
    }
    return {
      repository: effectiveRepository,
      target,
      mode,
      outputDir,
      authentication: auth,
      model: config.model,
      reasoningEffort: config.reasoningEffort,
      maxCostUsd,
      protectedRoot,
    };
  }

  /** Execute a scan. Returns the completed ScanResult. */
  public async run(repository: string, options: ScanOptions): Promise<import("./result.js").ScanResult> {
    this.#assertOpen();
    if (this.#operation) {
      throw new HarmonySecurityError("a scan is already running on this instance");
    }
    const op = this.#runScan(repository, options).finally(() => {
      this.#operation = null;
    });
    this.#operation = op;
    return op;
  }

  async #runScan(repository: string, options: ScanOptions): Promise<import("./result.js").ScanResult> {
    const signal = this.#mergeSignal(options.signal);
    const pre = await this.preflight(repository, options);
    const { ScanResult } = await import("./result.js");

    const stateDir = ensureStateDir(resolveStateDir(this.#deps.env));
    // Scan-id: sha256 of (target + mode) + a short random suffix so repeated
    // scans of the same target don't overwrite each other's history.
    const baseId = sha256(
      [pre.target.kind, pre.target.paths.join(","), pre.target.archiveSha256 ?? "", pre.mode].join("|"),
    ).slice(0, 12);
    const scanId = `${baseId}-${randomBytes(2).toString("hex")}`;

    // If the caller passed --output-dir (preflight validated it), use it
    // directly as the scan dir. Otherwise fall back to the persistent state
    // root (backward-compatible: scans land under ~/.harmony-security/state).
    const scanDir = pre.outputDir
      ? pre.outputDir
      : join(await preparePersistentScanRoot(stateDir, targetLabel(pre.target)), scanId);
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    options.onScanStarted?.(scanId, scanDir);

    try {
      // ── Phase A: decompile pipeline ──────────────────────────────────
      options.onProgress?.("decompile", "resolving toolchain");
      const toolchain = await resolveToolchain(
        { overrideRoot: this.#config.toolchainRoot },
        this.#deps.env,
        signal,
      );

      const targetPath = pre.target.paths[0] ?? repository;
      const decompileWorkdir = join(scanDir, "decompile");
      await mkdir(decompileWorkdir, { recursive: true, mode: 0o700 });

      options.onProgress?.("decompile", "running phase 0→4");
      const decomp = await runPipeline(targetPath, {
        skillRoot: options.skillRoot,
        toolchain,
        workDir: decompileWorkdir,
        signal,
        protectedRoot: pre.protectedRoot,
      });
      if (decomp.routedAway) {
        options.onWarning?.("target routed to Android skill (DEX, no ABC); empty findings returned");
      }

      // ── Phase B: rule engine ─────────────────────────────────────────
      options.onProgress?.("rules", `running ${RuleRunner.name}`);
      const runner = new RuleRunner({});
      const candidates = await runner.run({
        artifacts: decomp.artifacts,
        signal,
        sourceRoot: pre.target.kind === "repository" || pre.target.kind === "paths" ? repository : undefined,
      });
      options.onProgress?.("rules", `${candidates.length} candidate findings`);

      // ── Phase C: LLM verify (optional) ──────────────────────────────
      let findings: readonly Finding[];
      let turn: TurnResultMetadata;
      if (pre.authentication.mode === "none" || this.#config.noLlm) {
        options.onProgress?.("verify", "rule-only mode (no LLM)");
        findings = candidatesToFindingsRuleOnly(candidates);
        turn = { status: "rule-only", model: undefined };
      } else {
        options.onProgress?.("verify", "LLM verifying candidates");
        const client = createLlmClient({ apiKey: pre.authentication.apiKey });
        const cost = estimateScanCost(pre.model, JSON.stringify(candidates).length);
        enforceCostLimit(cost, pre.maxCostUsd);
        options.onCost?.(cost);
        findings = await verifyCandidates(candidates, {
          client,
          model: pre.model!,
          reasoningEffort: pre.reasoningEffort,
          signal,
          stateDir,                       // persistent cross-scan cache
          cacheDir: join(scanDir, "triage"), // per-scan debugging mirror
        });
        turn = { status: "verified", model: pre.model, usage: { candidates: candidates.length } };
      }

      // ── Phase D: LLM patch (source targets only) ─────────────────────
      const patchesDir = join(scanDir, "patches");
      if ((pre.target.kind === "repository" || pre.target.kind === "paths") && !this.#config.noLlm && pre.authentication.mode !== "none") {
        options.onProgress?.("patch", "generating/applying patches for source target");
        const client = createLlmClient({ apiKey: pre.authentication.apiKey });
        for (const f of findings.filter((x) => x.status !== "false-positive")) {
          const pr = await patchFinding(f, {
            client,
            model: pre.model!,
            sourceRoot: repository,
            patchesDir,
            signal,
          });
          if (pr.applied) {
            // Mutate-immutable: produce a new finding with patchPath set.
            const idx = findings.indexOf(f);
            findings = [
              ...findings.slice(0, idx),
              { ...f, patchPath: pr.patchPath ?? undefined },
              ...findings.slice(idx + 1),
            ];
          } else if (f.location.file.endsWith(".abc") || f.location.file.endsWith(".hap")) {
            const rem = await suggestRemediation(f, client, pre.model!, signal);
            if (rem) {
              const idx = findings.indexOf(f);
              findings = [
                ...findings.slice(0, idx),
                { ...f, remediation: rem },
                ...findings.slice(idx + 1),
              ];
            }
          }
        }
      } else if (pre.authentication.mode !== "none" && !this.#config.noLlm) {
        // Archive target: remediation suggestions only.
        const client = createLlmClient({ apiKey: pre.authentication.apiKey });
        for (const f of findings.filter((x) => x.status !== "false-positive")) {
          const rem = await suggestRemediation(f, client, pre.model!, signal);
          if (rem) {
            const idx = findings.indexOf(f);
            findings = [
              ...findings.slice(0, idx),
              { ...f, remediation: rem },
              ...findings.slice(idx + 1),
            ];
          }
        }
      }

      // ── Phase E: collect + contract validate ────────────────────────
      options.onProgress?.("collect", "writing artifacts + validating contract");
      const manifest = await this.#writeArtifacts({
        scanDir,
        scanId,
        target: pre.target,
        mode: pre.mode,
        toolchain,
        config: this.#config,
        findings,
        coverage: decomp.files,
        turn,
        startedAt: options.signal ? "" : "",
      });

      const { manifest: loadedManifest, findings: loadedFindings, coverage: loadedCoverage } =
        await loadContract(scanDir, {
          targetPath,
          kind: pre.target.kind,
          mode: pre.mode,
          producerVersion: VERSION,
          archiveSha256: pre.target.archiveSha256,
          revision: pre.target.revision ?? null,
        });

      // Write SARIF.
      const sarifDir = join(scanDir, "exports");
      await mkdir(sarifDir, { recursive: true });
      const sarifPath = join(sarifDir, "results.sarif");
      await writeFile(
        sarifPath,
        serializeSarif(
          buildSarif(loadedFindings, loadedManifest, {
            patchesDir: join(scanDir, "patches"),
            automationId: `harmony-security/${scanId}`,
          }),
        ),
        { mode: 0o600 },
      );

      // Write human report.
      await writeFile(join(scanDir, "report.md"), renderReport(loadedManifest, loadedFindings, loadedCoverage), {
        mode: 0o600,
      });

      const result = new ScanResult({
        manifest: loadedManifest,
        findings: loadedFindings,
        coverage: loadedCoverage,
        scanDir,
        turnResult: turn,
        sarifPath,
      });

      // CI failure check.
      if (options.failureSeverity) {
        const failing = findings.filter(
          (f) => f.status !== "false-positive" && severityMeetsThreshold(f.severity, options.failureSeverity!),
        );
        if (failing.length > 0) {
          // Don't throw — return the result; the CLI decides exit code.
          options.onWarning?.(`${failing.length} findings at/above ${options.failureSeverity} severity`);
        }
      }

      return result;
    } catch (err) {
      if (signal.aborted && !isHarmonySecurityError(err)) {
        throw new ScanInterruptedError(`scan ${scanId} interrupted`, { cause: err });
      }
      throw err;
    }
  }

  async #writeArtifacts(args: {
    scanDir: string;
    scanId: string;
    target: NormalizedTarget;
    mode: ScanMode;
    toolchain: import("./runtime.js").HarmonyToolchain;
    config: HarmonySecurityConfig;
    findings: readonly Finding[];
    coverage: readonly { path: string; kind: string }[];
    turn: TurnResultMetadata;
    startedAt: string;
  }): Promise<ScanManifest> {
    const manifest: ScanManifest = {
      scanId: args.scanId,
      target: {
        kind: args.target.kind,
        path: args.target.paths[0] ?? "",
        revision: args.target.revision ?? null,
        archiveSha256: args.target.archiveSha256,
        appModel: args.target.appModel,
      },
      scan: {
        mode: args.mode,
        producer: { name: "harmony-security", version: VERSION },
        startedAt: args.startedAt || isoNow(),
        completedAt: isoNow(),
        toolchain: {
          abcdeJar: args.toolchain.abcdeJar,
          dayuDir: args.toolchain.dayuDir,
          dayuPython: args.toolchain.dayuPython,
          arkDisasm: false,
        },
        config: configToJsonObject(args.config),
      },
    };
    await writeFile(join(args.scanDir, "scan-manifest.json"), JSON.stringify(manifest, null, 2), { mode: 0o600 });

    const findingsDoc: FindingsDocument = { scanId: args.scanId, findings: args.findings };
    await writeFile(join(args.scanDir, "findings.json"), JSON.stringify(findingsDoc, null, 2), { mode: 0o600 });

    const coverageDoc: CoverageDocument = {
      scanId: args.scanId,
      include: args.coverage.map((c) => c.path),
      exclude: [],
      entries: args.coverage.map((c) => ({
        path: c.path,
        kind: c.kind as CoverageDocument["entries"][number]["kind"],
        processed: true,
      })),
    };
    await writeFile(join(args.scanDir, "coverage.json"), JSON.stringify(coverageDoc, null, 2), { mode: 0o600 });

    return manifest;
  }

  #mergeSignal(caller?: AbortSignal): AbortSignal {
    if (!caller) return this.#abort.signal;
    // Combine: if either aborts, abort the scan.
    const combined = new AbortController();
    const fwd = () => combined.abort(caller.reason);
    caller.addEventListener("abort", fwd, { once: true });
    this.#abort.signal.addEventListener("abort", fwd, { once: true });
    return combined.signal;
  }

  #assertOpen(): void {
    if (this.#closed) throw new HarmonySecurityError("HarmonySecurity instance is closed");
  }

  /** Idempotent cleanup. Aborts in-flight operations, releases state. */
  public async close(): Promise<void> {
    if (this.#closePromise) return this.#closePromise;
    this.#closed = true;
    this.#closePromise = (async () => {
      this.#abort.abort(new Error("closed"));
      if (this.#operation) await this.#operation.catch(() => {});
    })();
    return this.#closePromise;
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function sha256(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

/** ISO timestamp. Passed in via args in a workflow engine; here it's scan-only context. */
function isoNow(): string {
  return new Date().toISOString();
}

/** Render a minimal human-readable markdown report. */
function renderReport(
  manifest: ScanManifest,
  findings: FindingsDocument,
  _coverage: CoverageDocument,
): string {
  const lines: string[] = [];
  lines.push(`# Harmony Security Scan Report`);
  lines.push("");
  lines.push(`- **Scan ID**: ${manifest.scanId}`);
  lines.push(`- **Target**: ${manifest.target.path} (${manifest.target.kind})`);
  lines.push(`- **Mode**: ${manifest.scan.mode}`);
  lines.push(`- **Producer**: ${manifest.scan.producer.name} v${manifest.scan.producer.version}`);
  lines.push(`- **Completed**: ${manifest.scan.completedAt}`);
  lines.push("");
  const active = findings.findings.filter((f) => f.status !== "false-positive");
  lines.push(`## Summary`);
  lines.push("");
  lines.push(`${active.length} finding(s) confirmed (of ${findings.findings.length} candidates).`);
  lines.push("");
  lines.push(`## Findings`);
  lines.push("");
  for (const f of active) {
    lines.push(`### [${f.severity}] ${f.title}`);
    lines.push(`- **Rule**: ${f.ruleId}`);
    lines.push(`- **Location**: ${f.location.file}${f.location.method ? ` :: ${f.location.method}` : ""}`);
    lines.push(`- **Confidence**: ${f.confidence}`);
    lines.push(`- **Source**: ${f.source}`);
    if (f.patchPath) lines.push(`- **Patch applied**: ${f.patchPath}`);
    if (f.remediation) lines.push(`- **Remediation**:`, "```arkts", f.remediation, "```");
    lines.push("");
    lines.push(`> ${f.message}`);
    lines.push("");
    if (f.evidence.length > 0) {
      lines.push("**Evidence**:");
      lines.push("```");
      for (const e of f.evidence) lines.push(e);
      lines.push("```");
      lines.push("");
    }
  }
  return lines.join("\n");
}

// keep imports alive for type-only usage in closures
void fingerprintFinding;
void requireScanFile;
void repositoryRevision;
void candidatesToFindingsRuleOnly;
