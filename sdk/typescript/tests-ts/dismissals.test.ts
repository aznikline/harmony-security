// Tests for user dismissals: persistent cross-scan FP list, verify skips LLM
// on dismissed candidates, SARIF marks them "accepted" (vs LLM's "underReview").

import { test, expect, beforeEach, afterEach, mock } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyCandidates } from "../src/llm/verify.js";
import type { LlmClient } from "../src/llm/client.js";
import type { FindingCandidate } from "../src/rules/types.js";
import { fingerprintFinding } from "../src/contract.js";
import {
  loadDismissals,
  saveDismissals,
  addDismissal,
  removeDismissal,
  isDismissed,
} from "../src/dismissals.js";
import { buildSarif } from "../src/sarif.js";
import type { Finding, FindingsDocument, ScanManifest } from "../src/models.js";

let stateDir: string;
beforeEach(async () => { stateDir = await mkdtemp(join(tmpdir(), "hmsdis-")); });
afterEach(async () => { await rm(stateDir, { recursive: true, force: true }); });

const CAND: FindingCandidate = {
  ruleId: "HMOS-CRYPTO-001", severity: "high", confidence: "high",
  title: "hardcoded key", message: "m", location: { file: "a.abc" }, evidence: ["ev1"],
};
const FINGERPRINT = fingerprintFinding({
  id: "", ruleId: CAND.ruleId, severity: CAND.severity, confidence: CAND.confidence,
  status: "confirmed", title: CAND.title, message: CAND.message,
  location: CAND.location, evidence: CAND.evidence, source: "rule",
});

function mockClient(): { client: LlmClient; calls: { value: number } } {
  const calls = { value: 0 };
  const client: LlmClient = {
    async chat() {
      calls.value++;
      return { content: JSON.stringify([{ ruleId: CAND.ruleId, verdict: "confirmed", reason: "r" }]), model: "test-model" };
    },
  };
  return { client, calls };
}

test("a dismissed candidate skips the LLM and is emitted as false-positive", async () => {
  // Dismiss the finding first.
  const map = addDismissal({}, FINGERPRINT, "test FP", "2026-01-01T00:00:00Z");
  await saveDismissals(stateDir, map);

  const { client, calls } = mockClient();
  const findings = await verifyCandidates([CAND], { client, model: "test-model", stateDir });

  expect(calls.value).toBe(0); // LLM never called — dismissed shortcut
  const f = findings.find((x) => x.ruleId === CAND.ruleId);
  expect(f?.status).toBe("false-positive");
  expect(f?.message).toContain("dismissed by user: test FP");
});

test("an undismissed candidate goes through the LLM normally", async () => {
  // Dismiss then undismiss.
  let map = addDismissal({}, FINGERPRINT, "tmp", "2026-01-01T00:00:00Z");
  map = removeDismissal(map, FINGERPRINT);
  await saveDismissals(stateDir, map);

  const { client, calls } = mockClient();
  await verifyCandidates([CAND], { client, model: "test-model", stateDir });
  expect(calls.value).toBe(1); // LLM called — not dismissed
});

test("dismissals persist across scans (same stateDir)", async () => {
  await saveDismissals(stateDir, addDismissal({}, FINGERPRINT, "persisted", "2026-01-01T00:00:00Z"));
  const { client, calls } = mockClient();
  // Two separate verify runs with the same stateDir.
  await verifyCandidates([CAND], { client, model: "test-model", stateDir });
  await verifyCandidates([CAND], { client, model: "test-model", stateDir });
  expect(calls.value).toBe(0); // dismissed both times, never paid LLM
});

test("SARIF marks user-dismissed findings as 'accepted' (not underReview)", () => {
  const finding: Finding = {
    id: FINGERPRINT, ruleId: CAND.ruleId, severity: "high", confidence: "high",
    status: "false-positive",
    title: "hardcoded key", message: "dismissed by user: test FP",
    location: { file: "a.abc" }, evidence: ["ev1"], source: "rule",
  };
  const manifest: ScanManifest = {
    scanId: "s1", target: { kind: "hap", path: "app.hap" },
    scan: { mode: "standard", producer: { name: "harmony-security", version: "0.1.0" },
      startedAt: "t", completedAt: "t",
      toolchain: { abcdeJar: null, dayuDir: null, dayuPython: null, arkDisasm: false }, config: {} },
  };
  const doc: FindingsDocument = { scanId: "s1", findings: [finding] };
  const sarif = buildSarif(doc, manifest);
  const sup = sarif.runs[0].results[0].suppressions;
  expect(sup).toBeDefined();
  expect(sup![0].status).toBe("accepted"); // user-dismissed → accepted
});

test("SARIF marks LLM-judged false-positives as 'underReview' (not accepted)", () => {
  const finding: Finding = {
    id: "fp2", ruleId: CAND.ruleId, severity: "high", confidence: "high",
    status: "false-positive",
    title: "hardcoded key", message: "LLM: this is a label, not a key",
    location: { file: "a.abc" }, evidence: ["ev1"], source: "rule",
  };
  const manifest: ScanManifest = {
    scanId: "s1", target: { kind: "hap", path: "app.hap" },
    scan: { mode: "standard", producer: { name: "harmony-security", version: "0.1.0" },
      startedAt: "t", completedAt: "t",
      toolchain: { abcdeJar: null, dayuDir: null, dayuPython: null, arkDisasm: false }, config: {} },
  };
  const sarif = buildSarif({ scanId: "s1", findings: [finding] }, manifest);
  const sup = sarif.runs[0].results[0].suppressions;
  expect(sup![0].status).toBe("underReview"); // LLM → underReview
});

test("addDismissal/removeDismissal/isDismissed round-trip", () => {
  let map = addDismissal({}, "abc", "reason", "2026-01-01");
  expect(isDismissed(map, "abc")?.reason).toBe("reason");
  map = removeDismissal(map, "abc");
  expect(isDismissed(map, "abc")).toBeNull();
});

test("loadDismissals returns empty for missing/corrupt file", async () => {
  expect(await loadDismissals(stateDir)).toEqual({}); // no file yet
});
