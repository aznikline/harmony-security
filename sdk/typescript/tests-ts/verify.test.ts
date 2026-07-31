// Tests for the verify layer: triage cache (fingerprint-keyed, skip re-pay on
// re-scan) and the four-bucket verdict (incl. needs-human-review). Uses a
// mock LLM client that counts calls.

import { test, expect, beforeEach, afterEach, mock } from "bun:test";
import { mkdtemp, rm, readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyCandidates } from "../src/llm/verify.js";
import type { LlmClient } from "../src/llm/client.js";
import type { FindingCandidate } from "../src/rules/types.js";
import { fingerprintFinding } from "../src/contract.js";

let stateDir: string;
beforeEach(async () => {
  stateDir = await mkdtemp(join(tmpdir(), "hmsverify-"));
});
afterEach(async () => {
  await rm(stateDir, { recursive: true, force: true });
});

const CANDIDATES: FindingCandidate[] = [
  {
    ruleId: "HMOS-CRYPTO-001",
    severity: "high",
    confidence: "high",
    title: "hardcoded key",
    message: "m",
    location: { file: "a.abc" },
    evidence: ["ev1"],
  },
  {
    ruleId: "HMOS-NET-001",
    severity: "medium",
    confidence: "high",
    title: "plaintext http",
    message: "m2",
    location: { file: "b.abc" },
    evidence: ["ev2"],
  },
];

function mockClient(verdicts: { ruleId: string; verdict: string; reason: string }[]): {
  client: LlmClient;
  calls: { value: number };
} {
  const calls = { value: 0 };
  const client: LlmClient = {
    async chat() {
      calls.value++;
      return { content: JSON.stringify(verdicts), model: "gpt-5" };
    },
  };
  return { client, calls };
}

test("verifyCandidates calls the LLM once per batch and caches", async () => {
  const { client, calls } = mockClient([
    { ruleId: "HMOS-CRYPTO-001", verdict: "confirmed", reason: "real" },
    { ruleId: "HMOS-NET-001", verdict: "false-positive", reason: "doc url" },
  ]);

  // First scan: 1 LLM call.
  const findings1 = await verifyCandidates(CANDIDATES, {
    client, model: "gpt-5", stateDir,
  });
  expect(calls.value).toBe(1);
  expect(findings1.find((f) => f.ruleId === "HMOS-CRYPTO-001")?.status).toBe("confirmed");
  expect(findings1.find((f) => f.ruleId === "HMOS-NET-001")?.status).toBe("false-positive");

  // Cache file written.
  expect(existsSync(join(stateDir, "triage-cache.json"))).toBe(true);

  // Second scan of identical candidates: 0 additional LLM calls (cache hit).
  const findings2 = await verifyCandidates(CANDIDATES, {
    client, model: "gpt-5", stateDir,
  });
  expect(calls.value).toBe(1); // unchanged
  expect(findings2.length).toBe(findings1.length);
});

test("needs-human-review is a distinct bucket", async () => {
  const { client } = mockClient([
    { ruleId: "HMOS-CRYPTO-001", verdict: "needs-human-review", reason: "ambiguous" },
    { ruleId: "HMOS-NET-001", verdict: "needs-runtime", reason: "dynamic" },
  ]);
  const findings = await verifyCandidates(CANDIDATES, {
    client, model: "gpt-5", stateDir,
  });
  expect(findings.find((f) => f.ruleId === "HMOS-CRYPTO-001")?.status).toBe("needs-human-review");
  expect(findings.find((f) => f.ruleId === "HMOS-NET-001")?.status).toBe("needs-runtime");
});

test("LLM unavailable degrades to confirmed (rule-only fallback)", async () => {
  const client: LlmClient = {
    async chat() { throw new (await import("../src/errors.js")).LlmUnavailableError("down"); },
  };
  const findings = await verifyCandidates(CANDIDATES, { client, model: "gpt-5", stateDir });
  expect(findings.every((f) => f.status === "confirmed")).toBe(true);
});

test("cache key is the finding fingerprint (content-addressed)", async () => {
  // Pre-seed the cache with a verdict for CRYPTO-001's fingerprint.
  const proto = {
    id: "", ruleId: "HMOS-CRYPTO-001", severity: "high" as const, confidence: "high" as const,
    status: "confirmed" as const, title: "hardcoded key", message: "m",
    location: { file: "a.abc" }, evidence: ["ev1"], source: "rule" as const,
  };
  const fp = fingerprintFinding(proto);
  const cache = {
    [fp]: { ruleId: "HMOS-CRYPTO-001", verdict: "false-positive", reason: "pre-seeded" },
  };
  await writeFile(join(stateDir, "triage-cache.json"), JSON.stringify(cache));

  const { client, calls } = mockClient([]);
  const findings = await verifyCandidates(CANDIDATES, { client, model: "gpt-5", stateDir });
  // CRYPTO-001 came from cache (false-positive), NET-001 needed LLM (1 call).
  expect(calls.value).toBe(1);
  expect(findings.find((f) => f.ruleId === "HMOS-CRYPTO-001")?.status).toBe("false-positive");
});

test("empty candidates → empty results, no LLM call", async () => {
  const { client, calls } = mockClient([]);
  const findings = await verifyCandidates([], { client, model: "gpt-5", stateDir });
  expect(findings).toEqual([]);
  expect(calls.value).toBe(0);
});

test("triage cache persists across scans with DIFFERENT scan dirs (same stateDir)", async () => {
  // Two separate "scan runs" with different per-scan work dirs but the SAME
  // persistent stateDir. The first run pays the LLM; the second must hit the
  // persistent cache and pay zero — this is the CI re-run savings.
  const { client, calls } = mockClient([
    { ruleId: "HMOS-CRYPTO-001", verdict: "confirmed", reason: "real" },
    { ruleId: "HMOS-NET-001", verdict: "false-positive", reason: "doc url" },
  ]);

  const scanDir1 = await mkdtemp(join(tmpdir(), "hmsscan1-"));
  const scanDir2 = await mkdtemp(join(tmpdir(), "hmsscan2-"));
  try {
    // Run 1: pays the LLM, writes the persistent cache to stateDir.
    await verifyCandidates(CANDIDATES, { client, model: "gpt-5", stateDir, cacheDir: join(scanDir1, "triage") });
    expect(calls.value).toBe(1);
    // Persistent cache file exists in stateDir (not just the scan work dir).
    expect(existsSync(join(stateDir, "triage-cache.json"))).toBe(true);

    // Run 2: DIFFERENT scan work dir, SAME stateDir → cache hit, zero LLM calls.
    await verifyCandidates(CANDIDATES, { client, model: "gpt-5", stateDir, cacheDir: join(scanDir2, "triage") });
    expect(calls.value).toBe(1); // unchanged — no additional LLM cost
  } finally {
    await rm(scanDir1, { recursive: true, force: true });
    await rm(scanDir2, { recursive: true, force: true });
  }
});
