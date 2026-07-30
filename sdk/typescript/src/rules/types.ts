// Rule engine types. A Rule inspects the structured decompile artifacts (class
// lists, method pcode, string hits) and emits FindingCandidates with evidence.
// Rules are deterministic — no LLM calls. LLM verify happens downstream.

import type { Confidence } from "../models.js";

/** Rule severity — excludes "none" (a rule always has a real severity). */
export type RuleSeverity = "critical" | "high" | "medium" | "low";


export interface FindingLocation {
  readonly file: string;
  readonly method?: string;
  readonly abcOffset?: number;
  readonly classRef?: string;
}

export interface FindingCandidate {
  readonly ruleId: string;
  readonly severity: RuleSeverity;
  readonly confidence: Confidence;
  readonly title: string;
  readonly message: string;
  readonly location: FindingLocation;
  /** Disassembly / string / permission evidence backing the finding. */
  readonly evidence: readonly string[];
}

/**
 * Structured decompile artifacts produced by the decompile bridge (which wraps
 * the harmonyos-reverse-skill scripts). Rules consume this, not raw bytecode.
 */
export interface DecompileArtifacts {
  /** bundleName / module name from module.json, if an archive target. */
  readonly identity?: { readonly bundleName?: string; readonly moduleName?: string };
  /** Detected app model (Stage/Legacy/Hybrid). */
  readonly appModel?: string;
  /** Permissions requested in module.json. */
  readonly permissions: readonly string[];
  /** Abilities declared (with visible flag, skills). */
  readonly abilities: readonly { readonly name: string; readonly visible?: boolean; readonly skills?: readonly string[] }[];
  /** Classes enumerated from .abc (cross-checked abcde + dayu). */
  readonly classes: readonly string[];
  /** Methods per class: class -> method names. */
  readonly methods: Readonly<Record<string, readonly string[]>>;
  /** Decompiled method bodies: class.method -> pcode text. */
  readonly methodBodies: Readonly<Record<string, string>>;
  /** String-sweep hits, grouped by category. */
  readonly strings: {
    readonly urls: readonly string[];
    readonly crypto: readonly string[];
    readonly auth: readonly string[];
    readonly jsonFields: readonly string[];
    readonly base64Blobs: readonly string[];
  };
  /** Native .so libs present. */
  readonly nativeLibs: readonly string[];
  /** File paths that were processed (for coverage). */
  readonly files: readonly { readonly path: string; readonly kind: string }[];
  /** Raw string-sweep output (for evidence quoting). */
  readonly rawSweepOutput?: string;
  /** Cross-reference results: symbol → list of callers (from xref.sh). */
  readonly xrefs?: Readonly<Record<string, readonly XrefHit[]>>;
  /** ABC structural inspection (from abc-inspect.sh). */
  readonly abcInspect?: AbcInspect;
  /** Encrypted-ABC gate result (from fingerprint.sh Phase 0). */
  readonly encryptedAbc?: boolean;
}

/** A single caller reference found by xref.sh. */
export interface XrefHit {
  readonly caller: string;       // the .function context that references the symbol
  readonly line: number;         // .pa line number
  readonly instruction: string;  // the full instruction line
  readonly isCall: boolean;      // true = callarg*/callthis* (real invocation), false = definefunc (reference load)
}

/** ABC structural inspection result (from abc-inspect.sh). */
export interface AbcInspect {
  readonly valid: boolean;       // structurally consistent ABC
  readonly magic?: string;        // "PANDA" if OK, "INVALID" if magic mismatch
  readonly version?: string;      // hex version string
  readonly fileSizeMatch?: boolean;
  readonly detail?: string;      // INVALID reason, if !valid
}

export interface RuleContext {
  readonly artifacts: DecompileArtifacts;
  /** Abort signal shared across the scan. */
  readonly signal?: AbortSignal;
  /** Source root (for source scans); undefined for archive scans. */
  readonly sourceRoot?: string;
}

export interface Rule {
  readonly id: string;
  readonly severity: RuleSeverity;
  run(ctx: RuleContext): FindingCandidate[] | Promise<FindingCandidate[]>;
}
