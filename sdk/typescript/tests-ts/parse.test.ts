// Unit tests for the decompile-output parser + SARIF builder.

import { test, expect } from "bun:test";
import { parsePipelineOutput } from "../src/decompile/parse.js";
import { buildSarif } from "../src/sarif.js";
import { candidatesToFindings } from "../src/rules/index.js";
import { RuleRunner } from "../src/rules/index.js";
import type { ScanManifest, FindingsDocument } from "../src/models.js";

// A realistic, hand-crafted sample of the pipeline stdout (matching the
// === header / --- sub-header format the skill scripts emit).
const PIPELINE_STDOUT = `=== Unpacking app.hap → /work/app.out ===

=== module.json (Stage model) present ===
  bundleName: com.example.app
  module: entry type: entry
  requestPermissions: ["ohos.permission.INTERNET","ohos.permission.READ_MEDIA"]
  abilities: ["EntryAbility"]

=== String sweep: ets/modules.abc ===

--- URLs / hosts ---
http://api.example.com/login
https://api.example.com/auth/token

--- crypto / signature markers ---
aes_key=4f8a2b3c4d5e6f7a8b9c0d1e2f3a4b5c
verifyservercert=false

--- auth / header markers ---
authorization: bearer

--- JSON / field markers (likely API fields) ---
"token"
"password"

--- base64-looking blobs (len>=16) ---

=== dump-classes: ets/modules.abc ===
Lcom/example/app/bridge/JsBridge;
Lcom/example/app/pages/Index;

=== list-methods ===
  com.example.app.bridge.JsBridge / login / exec
  com.example.app.bridge.JsBridge.login
    ldai params
    runjavascript
    return undefined
`;

test("parsePipelineOutput extracts identity, permissions, classes, methods, strings", () => {
  const files = [{ path: "ets/modules.abc", kind: "abc" }, { path: "module.json", kind: "hap-entry" }];
  const a = parsePipelineOutput(PIPELINE_STDOUT, files);

  expect(a.identity?.bundleName).toBe("com.example.app");
  expect(a.permissions).toContain("ohos.permission.INTERNET");
  expect(a.permissions).toContain("ohos.permission.READ_MEDIA");
  expect(a.classes).toContain("com.example.app.bridge.JsBridge");
  expect(a.strings.urls).toContain("http://api.example.com/login");
  expect(a.strings.crypto).toContain("aes_key=4f8a2b3c4d5e6f7a8b9c0d1e2f3a4b5c");
  expect(a.strings.jsonFields).toContain('"token"');
});

test("parsed artifacts feed the rule engine end-to-end", async () => {
  const files = [{ path: "ets/modules.abc", kind: "abc" }];
  const a = parsePipelineOutput(PIPELINE_STDOUT, files);
  const runner = new RuleRunner({});
  const candidates = await runner.run({ artifacts: a });
  const ids = new Set(candidates.map((c) => c.ruleId));
  // The planted http + verifyservercert=false + aes_key should yield findings.
  expect(ids.has("HMOS-NET-001")).toBe(true);
  expect(ids.has("HMOS-NET-002")).toBe(true);
  expect(ids.has("HMOS-CRYPTO-001")).toBe(true);
});

test("buildSarif produces a SARIF 2.1.0 log with rules + results", () => {
  const files = [{ path: "ets/modules.abc", kind: "abc" }];
  // Build findings via the rule engine for a richer log.
  // (synchronous wrapper: precompute a small finding set)
  const finding = {
    id: "abc123",
    ruleId: "HMOS-NET-001",
    severity: "medium" as const,
    confidence: "high" as const,
    status: "confirmed" as const,
    title: "Plaintext HTTP endpoint",
    message: "insecure",
    location: { file: "ets/modules.abc" },
    evidence: ["http://api.example.com"],
    source: "rule" as const,
  };
  const manifest: ScanManifest = {
    scanId: "s1",
    target: { kind: "hap", path: "app.hap" },
    scan: {
      mode: "standard",
      producer: { name: "harmony-security", version: "0.1.0" },
      startedAt: "t",
      completedAt: "t",
      toolchain: { abcdeJar: null, dayuDir: null, dayuPython: null, arkDisasm: false },
      config: {},
    },
  };
  const findingsDoc: FindingsDocument = { scanId: "s1", findings: [finding] };

  const sarif = buildSarif(findingsDoc, manifest);
  expect(sarif.version).toBe("2.1.0");
  expect(sarif.runs).toHaveLength(1);
  expect(sarif.runs[0].tool.driver.name).toBe("harmony-security");
  expect(sarif.runs[0].results).toHaveLength(1);
  expect(sarif.runs[0].results[0].ruleId).toBe("HMOS-NET-001");
  expect(sarif.runs[0].tool.driver.rules.length).toBeGreaterThanOrEqual(1);
});
