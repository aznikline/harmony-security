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

export interface VerifyOptions {
  readonly client: LlmClient;
  readonly model: string;
  readonly reasoningEffort?: "low" | "medium" | "high";
  readonly signal?: AbortSignal;
  /** Max candidates to send per LLM call (default 10). */
  readonly batchSize?: number;
}

interface VerifyVerdict {
  readonly ruleId: string;
  readonly verdict: "confirmed" | "false-positive" | "needs-runtime";
  readonly reason: string;
  readonly adjustedSeverity?: "critical" | "high" | "medium" | "low";
}

const SYSTEM_PROMPT = `You are a HarmonyOS (ArkTS / ArkBytecode) security reviewer. You receive security finding candidates produced by a static rule engine, each with its rule ID, severity, message, location, and evidence (disassembly / strings / permissions). For each candidate, output a JSON array of verdicts.

Judge each candidate:
- "confirmed": the evidence supports a real, exploitable security issue.
- "false-positive": the evidence does not support the claim (e.g. the "key" is a label, the "http" is a doc URL, the method is a stub).
- "needs-runtime": plausibly real but cannot be confirmed statically; needs dynamic verification.

Do NOT invent new findings. Only judge what you are given. If uncertain, prefer "needs-runtime" over "confirmed".

Respond with ONLY a JSON array, no prose:
[{"ruleId":"...","verdict":"confirmed|false-positive|needs-runtime","reason":"...","adjustedSeverity":"critical|high|medium|low"}]`;

/**
 * Verify a batch of candidates. Returns a map ruleId+location → verdict.
 * Failures degrade gracefully: if the LLM is unreachable, all candidates
 * pass through as "confirmed" at their rule confidence (no verification).
 */
export async function verifyCandidates(
  candidates: readonly FindingCandidate[],
  options: VerifyOptions,
): Promise<readonly Finding[]> {
  if (candidates.length === 0) return [];
  const batchSize = options.batchSize ?? 10;
  const results: Finding[] = [];

  for (let i = 0; i < candidates.length; i += batchSize) {
    if (options.signal?.aborted) break;
    const batch = candidates.slice(i, i + batchSize);
    const verdicts = await verifyBatch(batch, options).catch((err) => {
      // Graceful degradation: treat LLM failure as "all confirmed" (rule-only).
      if (err instanceof LlmUnavailableError) return null;
      throw err;
    });

    for (const c of batch) {
      const v = verdicts?.find((x) => x.ruleId === c.ruleId) ?? null;
      const status: Finding["status"] = v?.verdict ?? "confirmed";
      // false-positives are excluded from results but kept in the document.
      if (status === "false-positive") {
        results.push(toFinding(c, status, "rule", v?.reason));
        continue;
      }
      const severity = v?.adjustedSeverity ?? c.severity;
      results.push(toFinding({ ...c, severity }, status, "rule", v?.reason));
    }
  }
  return results;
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
