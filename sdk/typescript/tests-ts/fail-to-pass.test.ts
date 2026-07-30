// Tests for the FAIL_TO_PASS gate: verifies a patch actually closed the finding
// (and introduced no new same-rule finding). Skips honestly when no re-run.

import { test, expect } from "bun:test";
import { failToPassGate, skippedGate } from "../src/llm/fail-to-pass.js";
import type { Finding } from "../src/models.js";
import type { FindingCandidate } from "../src/rules/types.js";
import { fingerprintFinding } from "../src/contract.js";

const FINDING: Finding = {
  id: "",
  ruleId: "HMOS-CRYPTO-001",
  severity: "high",
  confidence: "high",
  status: "confirmed",
  title: "hardcoded key",
  message: "m",
  location: { file: "a.ets", method: "encrypt" },
  evidence: ["key=abcd"],
  source: "rule",
};
// Set the id to the actual fingerprint (as the rule engine / contract does).
(FINDING as { id: string }).id = fingerprintFinding(FINDING);

function candidate(ruleId: string, file: string, evidence: string[]): FindingCandidate {
  return {
    ruleId,
    severity: "high",
    confidence: "high",
    title: "t",
    message: "m",
    location: { file, method: "encrypt" },
    evidence,
  };
}

test("FAIL_TO_PASS passes when the finding no longer fires", async () => {
  // reRun returns NO candidates → original finding gone, no new → pass.
  const result = await failToPassGate({
    finding: FINDING,
    reRun: async () => [],
  });
  expect(result.passed).toBe(true);
  expect(result.outcome).toBe("verified");
});

test("FAIL_TO_PASS fails when the original finding still fires", async () => {
  // reRun returns the same candidate → same fingerprint → still present.
  const result = await failToPassGate({
    finding: FINDING,
    reRun: async () => [candidate("HMOS-CRYPTO-001", "a.ets", ["key=abcd"])],
  });
  expect(result.passed).toBe(false);
  expect(result.outcome).toBe("failed");
  expect(result.reason).toContain("still fires");
});

test("FAIL_TO_PASS fails when the patch introduces a new same-rule finding", async () => {
  // Original gone, but a NEW location fires the same rule → fail.
  const result = await failToPassGate({
    finding: FINDING,
    reRun: async () => [candidate("HMOS-CRYPTO-001", "b.ets", ["key=NEW"])],
  });
  expect(result.passed).toBe(false);
  expect(result.outcome).toBe("failed");
  expect(result.reason).toContain("new finding");
});

test("FAIL_TO_PASS passes when a DIFFERENT rule fires (not introduced by this patch)", async () => {
  // A finding from another rule family is pre-existing, not introduced — pass.
  const result = await failToPassGate({
    finding: FINDING,
    reRun: async () => [candidate("HMOS-NET-001", "a.ets", ["http://x"])],
  });
  expect(result.passed).toBe(true);
  expect(result.outcome).toBe("verified");
});

test("FAIL_TO_PASS skips honestly when no re-run is provided (source target)", async () => {
  const result = await failToPassGate({ finding: FINDING });
  expect(result.passed).toBe(false);
  expect(result.outcome).toBe("skipped");
  expect(result.reason).toContain("no re-run");
  expect(result.reason).toContain("recompilation");
});

test("FAIL_TO_PASS skips for archive targets (not applicable)", async () => {
  const archiveFinding: Finding = {
    ...FINDING,
    id: "",
    location: { file: "ets/modules.abc" },
  };
  (archiveFinding as { id: string }).id = fingerprintFinding(archiveFinding);
  const result = await failToPassGate({
    finding: archiveFinding,
    reRun: async () => [],
  });
  expect(result.outcome).toBe("skipped");
  expect(result.reason).toContain("archive target");
});

test("FAIL_TO_PASS fails when the re-run itself throws", async () => {
  const result = await failToPassGate({
    finding: FINDING,
    reRun: async () => { throw new Error("build broken"); },
  });
  expect(result.passed).toBe(false);
  expect(result.outcome).toBe("failed");
  expect(result.reason).toContain("build broken");
});

test("skippedGate helper produces a skip result", () => {
  const r = skippedGate(FINDING, "caller declined");
  expect(r.outcome).toBe("skipped");
  expect(r.reason).toBe("caller declined");
});
