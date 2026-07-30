// Cost estimation. Mirrors codex-security's cost.ts shape but with a tiny
// hardcoded price table (no live pricing API). Used to enforce the caller's
// maxCostUsd ceiling BEFORE spending tokens, using a conservative estimate
// of the decompile-artifact token count.

import type { ScanCost } from "./models.js";
export type { ScanCost };
import { ScanCostLimitExceededError } from "./errors.js";

interface ModelPricing {
  readonly inputPer1M: number; // USD per 1M input tokens
  readonly outputPer1M: number; // USD per 1M output tokens
  readonly label: string;
}

// Conservative ballpark pricing (USD / 1M tokens). Update on release.
// These are estimates, not authoritative — the ceiling check just needs to
// be in the right order of magnitude to protect CI budgets.
const PRICING: Readonly<Record<string, ModelPricing>> = {
  "gpt-5": { inputPer1M: 1.25, outputPer1M: 10.0, label: "gpt-5" },
  "gpt-5.6-terra": { inputPer1M: 1.25, outputPer1M: 10.0, label: "gpt-5.6-terra" },
  "gpt-4o": { inputPer1M: 2.5, outputPer1M: 10.0, label: "gpt-4o" },
};

const DEFAULT_PRICING: ModelPricing = {
  inputPer1M: 2.0,
  outputPer1M: 10.0,
  label: "default",
};

function pricingFor(model?: string): ModelPricing {
  if (!model) return DEFAULT_PRICING;
  const lower = model.toLowerCase();
  if (PRICING[lower]) return PRICING[lower];
  // Partial match for model family prefixes.
  for (const key of Object.keys(PRICING)) {
    if (lower.startsWith(key)) return PRICING[key];
  }
  return DEFAULT_PRICING;
}

/** Rough token estimate: ~4 chars/token for code-heavy input. */
export function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.ceil(text.length / 4);
}

/**
 * Estimate the USD cost of a verify+patch pass over `evidenceText` with the
 * given model. Returns a ScanCost record. Output tokens are bounded by the
 * expected patch size (we don't generate reams of text).
 */
export function estimateScanCost(
  model: string | undefined,
  evidenceChars: number,
  expectedOutputTokens = 4000,
): ScanCost {
  const price = pricingFor(model);
  const inputTokens = estimateTokens("x".repeat(Math.max(0, evidenceChars)));
  const outputTokens = expectedOutputTokens;
  const estimatedUsd =
    (inputTokens / 1_000_000) * price.inputPer1M +
    (outputTokens / 1_000_000) * price.outputPer1M;
  return {
    model: price.label,
    inputTokens,
    outputTokens,
    estimatedUsd: Math.round(estimatedUsd * 1e6) / 1e6,
  };
}

/**
 * Enforce the caller's cost ceiling. Throws ScanCostLimitExceededError if the
 * estimate exceeds `maxCostUsd`. Called before any LLM request.
 */
export function enforceCostLimit(cost: ScanCost, maxCostUsd: number | undefined): void {
  if (maxCostUsd === undefined) return;
  if (cost.estimatedUsd > maxCostUsd) {
    throw new ScanCostLimitExceededError(cost.estimatedUsd, maxCostUsd);
  }
}

/** Add two cost records (for accumulating across multi-finding scans). */
export function addCost(a: ScanCost, b: ScanCost): ScanCost {
  return {
    model: a.model,
    inputTokens: a.inputTokens + b.inputTokens,
    outputTokens: a.outputTokens + b.outputTokens,
    estimatedUsd: Math.round((a.estimatedUsd + b.estimatedUsd) * 1e6) / 1e6,
  };
}
