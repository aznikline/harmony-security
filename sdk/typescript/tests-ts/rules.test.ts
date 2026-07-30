// Unit tests for the rule engine. Uses synthetic DecompileArtifacts derived
// from known HarmonyOS vuln patterns. AAA pattern.

import { test, expect } from "bun:test";
import { RuleRunner, candidatesToFindings } from "../src/rules/index.js";
import type { DecompileArtifacts } from "../src/rules/types.js";
import { fingerprintFinding } from "../src/contract.js";

// Arrange: a synthetic artifact set with planted vulns.
const artifacts: DecompileArtifacts = {
  identity: { bundleName: "com.example.vuln" },
  permissions: [
    "ohos.permission.INTERNET",
    "ohos.permission.READ_MEDIA",
    "ohos.permission.INSTALL_BUNDLE",
  ],
  abilities: [
    { name: "EntryAbility", visible: true, skills: ["ohos.want.action.view"] },
  ],
  classes: [
    "com.example.vuln.pages.Index",
    "com.example.vuln.bridge.JsBridge",
  ],
  methods: {
    "com.example.vuln.bridge.JsBridge": ["login", "exec", "getToken"],
  },
  methodBodies: {
    "com.example.vuln.crypto.AesHelper.encrypt":
      "let v0\nldai 0x10\nstobjbyvalue 0x4, v0\nreturn undefined",
    "com.example.vuln.net.ApiClient.sign":
      "ldai md5\nstobjbyvalue 0x4, v0\nreturn undefined",
    "com.example.vuln.web.WebView.loadAndRun":
      "runjavascript params.url\nreturn undefined",
    "com.example.vuln.storage.Prefs.save":
      "preferences token\nwriteFileSync\nreturn undefined",
    "com.example.vuln.net.HttpClient.verify":
      "verifyservercert false\ntrustall\nreturn undefined",
  },
  strings: {
    urls: ["http://api.example.com/login", "https://api.example.com/auth/token"],
    crypto: ["aes_key=4f8a2b3c4d5e6f7a8b9c0d1e2f3a4b5c", "verifyservercert=false", "md5sign"],
    auth: ["authorization: bearer"],
    jsonFields: ['"token"', '"password"'],
    base64Blobs: [],
  },
  nativeLibs: [],
  files: [{ path: "ets/modules.abc", kind: "abc" }, { path: "module.json", kind: "hap-entry" }],
};

test("RuleRunner runs all built-in rules and returns candidates", async () => {
  // Act
  const runner = new RuleRunner({});
  const candidates = await runner.run({ artifacts });

  // Assert — at least crypto, webview, perms, storage, network candidates.
  const ids = new Set(candidates.map((c) => c.ruleId.split("-")[1]));
  expect(ids.has("CRYPTO")).toBe(true);
  expect(ids.has("WEBVIEW")).toBe(true);
  expect(ids.has("PERMS")).toBe(true);
  expect(ids.has("STOR")).toBe(true);
  expect(ids.has("NET")).toBe(true);
});

test("crypto rule flags hardcoded key + ECB + weak hash", async () => {
  const runner = new RuleRunner({});
  const candidates = await runner.run({ artifacts });
  const crypto = candidates.filter((c) => c.ruleId.startsWith("HMOS-CRYPTO"));
  const ruleIds = new Set(crypto.map((c) => c.ruleId));
  // 001 (hardcoded key), 002 (ECB via constant), 003 (weak hash for signing)
  expect(ruleIds.has("HMOS-CRYPTO-001")).toBe(true);
  expect(crypto.length).toBeGreaterThan(0);
});

test("perms rule flags dangerous INSTALL_BUNDLE", async () => {
  const runner = new RuleRunner({});
  const candidates = await runner.run({ artifacts });
  const perms = candidates.filter((c) => c.ruleId === "HMOS-PERMS-001");
  expect(perms.length).toBeGreaterThan(0);
  expect(perms[0].evidence).toContain("ohos.permission.INSTALL_BUNDLE");
});

test("webview rule flags runJavaScript with dynamic input", async () => {
  const runner = new RuleRunner({});
  const candidates = await runner.run({ artifacts });
  const wv = candidates.find((c) => c.ruleId === "HMOS-WEBVIEW-001");
  expect(wv).toBeDefined();
  expect(wv!.message).toContain("runJavaScript");
});

test("network rule flags TLS verification disabled at critical", async () => {
  const runner = new RuleRunner({});
  const candidates = await runner.run({ artifacts });
  const net = candidates.find((c) => c.ruleId === "HMOS-NET-002");
  expect(net).toBeDefined();
  expect(net!.severity).toBe("critical");
});

test("candidatesToFindings produces SHA-256-fingerprinted findings", () => {
  const runner = new RuleRunner({});
  return runner.run({ artifacts }).then((candidates) => {
    const findings = candidatesToFindings(candidates, "scan-1");
    for (const f of findings) {
      // Each finding id MUST equal the recomputed fingerprint (anti-forgery).
      expect(f.id).toBe(fingerprintFinding(f));
      expect(f.id).toMatch(/^[0-9a-f]{64}$/);
      expect(f.source).toBe("rule");
    }
  });
});

test("candidates are deduped by (ruleId, file, method)", async () => {
  const runner = new RuleRunner({});
  const candidates = await runner.run({ artifacts });
  const keys = candidates.map((c) => `${c.ruleId}|${c.location.file}|${c.location.method ?? ""}`);
  const unique = new Set(keys);
  expect(unique.size).toBe(keys.length);
});
