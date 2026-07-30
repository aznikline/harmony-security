// ScanResult — the object returned by HarmonySecurity.run(). Mirrors
// codex-security's result.ts: holds the manifest/findings/coverage documents,
// the scan directory, thread/turn metadata, estimated cost, and SARIF path.

import { statSync } from "node:fs";
import { join } from "node:path";
import type {
  CoverageDocument,
  FindingsDocument,
  ScanCost,
  ScanManifest,
  TurnResultMetadata,
} from "./models.js";
import { estimateScanCost } from "./cost.js";

export interface ScanResultOptions {
  readonly manifest: ScanManifest;
  readonly findings: FindingsDocument;
  readonly coverage: CoverageDocument;
  readonly scanDir: string;
  readonly turnResult: TurnResultMetadata;
  readonly sarifPath?: string | null;
}

/**
 * Immutable result of a completed scan. All fields readonly; the scan
 * directory contains the canonical artifacts (manifest/findings/coverage/
 * report/sarif). Getters resolve canonical paths under scanDir.
 */
export class ScanResult {
  readonly manifest: ScanManifest;
  readonly findings: FindingsDocument;
  readonly coverage: CoverageDocument;
  readonly scanDir: string;
  readonly turnResult: TurnResultMetadata;
  readonly cost: Readonly<ScanCost> | null;
  readonly sarifPath: string | null;

  constructor(options: ScanResultOptions) {
    this.manifest = options.manifest;
    this.findings = options.findings;
    this.coverage = options.coverage;
    this.scanDir = options.scanDir;
    this.turnResult = options.turnResult;

    if (options.sarifPath !== undefined) {
      this.sarifPath = options.sarifPath;
    } else {
      const defaultSarif = join(options.scanDir, "exports", "results.sarif");
      try {
        statSync(defaultSarif, { throwIfNoEntry: false });
        this.sarifPath = defaultSarif;
      } catch {
        this.sarifPath = null;
      }
    }

    this.cost = options.turnResult.model
      ? estimateScanCost(options.turnResult.model, /* evidenceChars */ 0, options.turnResult.usage ? 4000 : 0)
      : null;
  }

  get reportPath(): string {
    return join(this.scanDir, "report.md");
  }

  get pluginVersion(): string {
    return this.manifest.scan.producer.version;
  }

  get manifestPath(): string {
    return join(this.scanDir, "scan-manifest.json");
  }

  get findingsPath(): string {
    return join(this.scanDir, "findings.json");
  }

  get coveragePath(): string {
    return join(this.scanDir, "coverage.json");
  }

  get artifactsDir(): string {
    return join(this.scanDir, "artifacts");
  }

  get decompileDir(): string {
    return join(this.scanDir, "decompile");
  }

  /** Serialize to a JSON-safe object (for the scan-history renderer / CLI). */
  toJSON(): Record<string, unknown> {
    return {
      manifest: this.manifest,
      findings: this.findings,
      coverage: this.coverage,
      scanDir: this.scanDir,
      turn: this.turnResult,
      reportPath: this.reportPath,
      artifactsDir: this.artifactsDir,
      sarifPath: this.sarifPath,
      cost: this.cost,
    };
  }
}

export { ScanResult as default };
export type { ScanManifest, FindingsDocument, CoverageDocument, ScanCost, TurnResultMetadata };
