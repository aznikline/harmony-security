// LLM verification: take rule-engine candidates (with evidence) and ask the
// LLM to judge each as confirmed / false-positive / needs-runtime. This is the
// false-positive suppression layer — rules are deterministic but coarse; the
// LLM reads the disassembly/strings in context and downgrades noise.
//
// The LLM never invents findings here — it only re-judges existing candidates.
// A candidate that the LLM rejects becomes status "false-positive" (kept in the
// document for audit, but excluded from SARIF results).

import type { FindingCandidate } from "../rules/types.js";
import type { Finding } from "../models.js";
import type { LlmClient, ChatRequest } from "./client.js";
import { parseJsonResponse } from "./client.js";
import { LlmUnavailableError } from "../errors.js";
import { fingerprintFinding } from "../contract.js";
import { loadDismissals, isDismissed } from "../dismissals.js";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";

export interface VerifyOptions {
  readonly client: LlmClient;
  readonly model: string;
  readonly reasoningEffort?: "low" | "medium" | "high";
  readonly signal?: AbortSignal;
  /** Max candidates to send per LLM call (default 10). */
  readonly batchSize?: number;
  /** Persistent state dir (cross-scan): verdicts cached here by finding
   *  fingerprint survive across scans, so CI re-runs of unchanged code skip
   *  re-paying LLM cost. Reads/writes <stateDir>/triage-cache.json. */
  readonly stateDir?: string;
  /** Optional per-scan work dir: a copy of the cache for debugging. When set,
   *  the persistent cache is mirrored here after the run. */
  readonly cacheDir?: string;
}

interface VerifyVerdict {
  readonly ruleId: string;
  readonly verdict: "confirmed" | "false-positive" | "needs-runtime" | "needs-human-review";
  readonly reason: string;
  readonly adjustedSeverity?: "critical" | "high" | "medium" | "low";
}

/**
 * A triage cache keyed by the finding's SHA-256 fingerprint. Skips re-paying
 * LLM cost on identical candidates across re-scans (the fingerprint is a
 * perfect cache key: content-addressed over ruleId+location+evidence).
 *
 * Persisted at <stateDir>/triage-cache.json (mode 0600) — survives across scans.
 * Best-effort: a corrupt or unreadable cache degrades to "no cache", never
 * blocks a scan.
 */
interface TriageCache {
  [fingerprint: string]: VerifyVerdict;
}

function cachePath(stateDir: string | undefined): string | null {
  if (!stateDir) return null;
  return join(stateDir, "triage-cache.json");
}

async function loadCache(stateDir: string | undefined): Promise<TriageCache> {
  const path = cachePath(stateDir);
  if (!path) return {};
  try {
    if (!existsSync(path)) return {};
    const data = await readFile(path, "utf8");
    return JSON.parse(data) as TriageCache;
  } catch {
    return {};
  }
}

async function saveCache(stateDir: string | undefined, cache: TriageCache, workDir?: string): Promise<void> {
  const path = cachePath(stateDir);
  if (path) {
    try {
      await mkdir(stateDir!, { recursive: true, mode: 0o700 });
      await writeFile(path, JSON.stringify(cache, null, 2), { mode: 0o600 });
    } catch {
      // Best-effort: a write failure must not block the scan.
    }
  }
  // Mirror to the per-scan work dir if provided (debugging copy).
  if (workDir) {
    try {
      await mkdir(workDir, { recursive: true, mode: 0o700 });
      await writeFile(join(workDir, "triage-cache.json"), JSON.stringify(cache, null, 2), {
        mode: 0o600,
      });
    } catch {
      // Best-effort: a write failure must not block the scan.
    }
  }
}

const SYSTEM_PROMPT = `You are a HarmonyOS (ArkTS / ArkBytecode) security reviewer. You receive security finding candidates produced by a static rule engine, each with its rule ID, severity, message, location, and evidence (disassembly / strings / permissions). For each candidate, output a JSON array of verdicts.

Judge each candidate:
- "confirmed": the evidence supports a real, exploitable security issue.
- "false-positive": the evidence does not support the claim (e.g. the "key" is a label, the "http" is a doc URL, the method is a stub).
- "needs-runtime": plausibly real but cannot be confirmed statically; needs dynamic verification.
- "needs-human-review": the evidence is ambiguous and the LLM cannot reach a confident judgment — surface it for a human to decide (distinct from needs-runtime, which means the vuln is plausible but needs dynamic confirmation).

Do NOT invent new findings. Only judge what you are given. If uncertain between confirmed and false-positive, prefer "needs-human-review".

Respond with ONLY a JSON array, no prose:
[{"ruleId":"...","verdict":"confirmed|false-positive|needs-runtime|needs-human-review","reason":"...","adjustedSeverity":"critical|high|medium|low"}]`;

/**
 * Verify candidates, caching verdicts by finding fingerprint so re-scans of
 * unchanged code skip re-paying LLM cost. Returns Findings.
 *
 * Failures degrade gracefully: if the LLM is unreachable, all candidates
 * pass through as "confirmed" at their rule confidence (no verification).
 */
export async function verifyCandidates(
  candidates: readonly FindingCandidate[],
  options: VerifyOptions,
): Promise<readonly Finding[]> {
  if (candidates.length === 0) return [];
  const batchSize = options.batchSize ?? 10;
  const cache = await loadCache(options.stateDir);
  const results: Finding[] = [];
  let cacheDirty = false;

  // Pre-compute fingerprints for cache lookup.
  const fingerprinted = candidates.map((c) => {
    const proto: Finding = {
      id: "",
      ruleId: c.ruleId,
      severity: c.severity,
      confidence: c.confidence,
      status: "confirmed",
      title: c.title,
      message: c.message,
      location: c.location,
      evidence: c.evidence,
      source: "rule",
    };
    return { c, fp: fingerprintFinding(proto) };
  });

  // ── User dismissals: a dismissed candidate skips the LLM and is emitted ──
  // directly as a false-positive finding (HUMAN-confirmed, not LLM-derived).
  const dismissals = await loadDismissals(options.stateDir);
  const dismissed = fingerprinted.filter(({ fp }) => isDismissed(dismissals, fp));
  const notDismissed = fingerprinted.filter(({ fp }) => !isDismissed(dismissals, fp));

  for (const { c, fp } of dismissed) {
    const d = isDismissed(dismissals, fp)!;
    results.push(toFinding(c, "false-positive", "rule", `dismissed by user: ${d.reason}`));
  }

  // Split the remainder into cached (skip LLM) and uncached (need LLM).
  const uncached = notDismissed.filter(({ fp }) => !cache[fp]);
  const cached = notDismissed.filter(({ fp }) => cache[fp]);

  // Emit cached verdicts directly.
  for (const { c, fp } of cached) {
    const v = cache[fp];
    results.push(verdictToFinding(c, v));
  }

  // Batch-verify uncached candidates.
  for (let i = 0; i < uncached.length; i += batchSize) {
    if (options.signal?.aborted) break;
    const batch = uncached.slice(i, i + batchSize);
    const verdicts = await verifyBatch(batch.map((b) => b.c), options).catch((err) => {
      if (err instanceof LlmUnavailableError) return null;
      throw err;
    });

    for (const { c, fp } of batch) {
      const v = verdicts?.find((x) => x.ruleId === c.ruleId) ?? null;
      const verdict: VerifyVerdict | null = v
        ? { ...v }
        : { ruleId: c.ruleId, verdict: "confirmed", reason: "LLM unavailable — rule-only fallback" };
      // Write to cache.
      if (verdict && options.stateDir) {
        cache[fp] = verdict;
        cacheDirty = true;
      }
      results.push(verdictToFinding(c, verdict));
    }
  }

  if (cacheDirty) await saveCache(options.stateDir, cache, options.cacheDir);
  return results;
}

/** Apply a verdict to a candidate, producing a Finding. */
function verdictToFinding(c: FindingCandidate, v: VerifyVerdict | null): Finding {
  const status: Finding["status"] = v?.verdict ?? "confirmed";
  const severity = v?.adjustedSeverity ?? c.severity;
  return toFinding({ ...c, severity }, status, "rule", v?.reason);
}

async function verifyBatch(
  batch: readonly FindingCandidate[],
  options: VerifyOptions,
): Promise<VerifyVerdict[] | null> {
  const userContent = batch
    .map((c, i) => {
      const ev = c.evidence.map((e) => `    ${e}`).join("\n");
      return `[${i}] ruleId=${c.ruleId} severity=${c.severity}\n  title: ${c.title}\n  message: ${c.message}\n  location: ${c.location.file}${c.location.method ? ` :: ${c.location.method}` : ""}\n  evidence:\n${ev}`;
    })
    .join("\n\n");

  const req: ChatRequest = {
    model: options.model,
    reasoningEffort: options.reasoningEffort,
    temperature: 0,
    messages: [
      { role: "system", content: SYSTEM_PROMPT },
      { role: "user", content: `Judge these ${batch.length} candidates:\n\n${userContent}` },
    ],
    signal: options.signal,
  };

  const resp = await options.client.chat(req);
  const parsed = parseJsonResponse<VerifyVerdict[]>(resp.content);
  if (!Array.isArray(parsed)) return null;
  return parsed;
}

function toFinding(
  c: FindingCandidate,
  status: Finding["status"],
  source: "rule" | "llm",
  reason?: string,
): Finding {
  const proto: Finding = {
    id: "",
    ruleId: c.ruleId,
    severity: c.severity,
    confidence: c.confidence,
    status,
    title: c.title,
    message: reason ? `${c.message} (LLM: ${reason})` : c.message,
    location: c.location,
    evidence: c.evidence,
    source,
  };
  const id = fingerprintFinding(proto);
  return { ...proto, id };
}

/**
 * Rule-only fallback: when no LLM is configured, promote every candidate
 * directly to a confirmed finding at the rule's confidence. The document notes
 * source="rule" and the report flags that no LLM verification ran.
 */
export function candidatesToFindingsRuleOnly(
  candidates: readonly FindingCandidate[],
): readonly Finding[] {
  return candidates.map((c) => toFinding(c, "confirmed", "rule"));
}
