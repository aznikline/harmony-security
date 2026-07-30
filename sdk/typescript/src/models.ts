// Data model types: scan manifest, findings, coverage. These are the
// authoritative shapes serialized to scan-manifest.json / findings.json /
// coverage.json. Schemas/ contains the JSON Schemas; this file holds the
// hand-maintained TS types (kept in sync by tests, not codegen, for now).

import type { JsonObject, JsonValue } from "./config.js";
import type { HarmonySecurityConfig, SeverityLevel } from "./config.js";

export type ScanMode = "standard" | "deep";

/** Target kind, routed from input form. */
export type TargetKind = "repository" | "paths" | "hap" | "app" | "abc" | "ets";
export type AppModel = "stage" | "legacy" | "hybrid" | "unknown";

export interface NormalizedTarget {
  readonly kind: TargetKind;
  readonly paths: readonly string[];
  /** For source targets: git revision (HEAD^{commit}) or null. */
  readonly revision?: string | null;
  /** For hap/app targets: sha256 of the archive. */
  readonly archiveSha256?: string;
  /** Detected app model (hap/app targets only). */
  readonly appModel?: AppModel;
  /** Detected presence flags (hap/app targets). */
  readonly hasAbc?: boolean;
  readonly hasDex?: boolean;
  readonly hasSo?: boolean;
}

// ─── Manifest ─────────────────────────────────────────────────────────────

export interface ScanProducer {
  readonly name: "harmony-security";
  readonly version: string;
}

export interface ScanManifestTarget {
  readonly kind: TargetKind;
  readonly path: string;
  readonly revision?: string | null;
  readonly archiveSha256?: string;
  readonly appModel?: AppModel;
}

export interface ScanManifestScan {
  readonly mode: ScanMode;
  readonly producer: ScanProducer;
  readonly startedAt: string; // ISO timestamp passed in via args (no Date.now in hot paths)
  readonly completedAt: string | null;
  readonly toolchain: {
    readonly abcdeJar: string | null;
    readonly dayuDir: string | null;
    readonly dayuPython: string | null;
    readonly arkDisasm: boolean;
  };
  readonly config: JsonObject;
}

export interface ScanManifest {
  readonly scanId: string;
  readonly target: ScanManifestTarget;
  readonly scan: ScanManifestScan;
}

// ─── Findings ─────────────────────────────────────────────────────────────

export type Confidence = "high" | "medium" | "low";
export type FindingStatus =
  | "confirmed"
  | "false-positive"
  | "needs-runtime"
  | "needs-human-review";

export interface FindingLocation {
  readonly file: string;
  readonly method?: string;
  readonly abcOffset?: number;
  readonly classRef?: string;
}

export interface Finding {
  readonly id: string; // SHA-256 fingerprint of (ruleId, location, evidence hash)
  readonly ruleId: string;
  readonly severity: SeverityLevel;
  readonly confidence: Confidence;
  readonly status: FindingStatus;
  readonly title: string;
  readonly message: string;
  readonly location: FindingLocation;
  readonly evidence: readonly string[];
  readonly source: "rule" | "llm";
  readonly remediation?: string;
  readonly patchPath?: string;
}

export interface FindingsDocument {
  readonly scanId: string;
  readonly findings: readonly Finding[];
}

// ─── Coverage ─────────────────────────────────────────────────────────────

export interface CoverageEntry {
  readonly path: string;
  readonly kind: "abc" | "so" | "ets" | "hap-entry" | "resource";
  readonly processed: boolean;
  readonly reason?: string; // why excluded, if not processed
  readonly classCount?: number;
  readonly methodCount?: number;
}

export interface CoverageDocument {
  readonly scanId: string;
  readonly include: readonly string[];
  readonly exclude: readonly string[];
  readonly entries: readonly CoverageEntry[];
}

// ─── Cost ─────────────────────────────────────────────────────────────────

export interface ScanCost {
  readonly model: string;
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly estimatedUsd: number;
}

// ─── Turn metadata (LLM call result, for the manifest's turn record) ──────

export interface TurnResultMetadata {
  readonly id?: string;
  readonly status?: string;
  readonly model?: string;
  readonly durationMs?: number;
  readonly finalResponse?: string;
  readonly usage?: unknown;
  readonly [key: string]: unknown;
}

export type { HarmonySecurityConfig, SeverityLevel, JsonObject, JsonValue };
