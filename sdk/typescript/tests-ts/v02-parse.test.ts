// Tests for v0.2 skill integration: xref parsing, abc-inspect parsing,
// encrypted-ABC gate, and the webview rule's xref-aware confidence downgrade.

import { test, expect } from "bun:test";
import { parsePipelineOutput } from "../src/decompile/parse.js";
import { runWebviewRules } from "../src/rules/webview.js";
import type { DecompileArtifacts } from "../src/rules/types.js";

// ── xref + abc-inspect parsing ────────────────────────────────────────────

const V02_STDOUT = `
=== abc-inspect: modules.abc ===
  file size on disk: 18792 bytes

--- magic ---
  magic: 50 41 4E 44 41 00 00 00 = 'PANDA\\0\\0\\0'  [OK]

--- FileHeader (60 bytes) ---
  version       : 131084 (0x0002000c)
  file_size     : 18792 (0x00004968)
  [OK] header file_size matches disk size

  [VALID] structurally consistent ABC (PANDA magic + size match).

=== xref: 'runJavaScript' in modules.abc.txt ===

  com.example.app.web.WebView.loadAndRun @ line 412
    callarg0.static com.example.app.web.runJavaScript:(any,any)

=== xref: 'loadUrl' in modules.abc.txt ===

  com.example.app.web.WebView.loadAndRun @ line 418
    definefunc 0x2, com.example.app.web.loadUrl:(any,any), 0x1
`;

test("parsePipelineOutput extracts abc-inspect magic/version/valid", () => {
  const a = parsePipelineOutput(V02_STDOUT, [{ path: "modules.abc", kind: "abc" }]);
  expect(a.abcInspect).toBeDefined();
  expect(a.abcInspect!.valid).toBe(true);
  expect(a.abcInspect!.magic).toBe("PANDA");
  expect(a.abcInspect!.version).toBe("0x0002000c");
  expect(a.abcInspect!.fileSizeMatch).toBe(true);
});

test("parsePipelineOutput extracts xref hits with call/ref distinction", () => {
  const a = parsePipelineOutput(V02_STDOUT, [{ path: "modules.abc", kind: "abc" }]);
  expect(a.xrefs).toBeDefined();
  expect(a.xrefs!["runJavaScript"]).toBeDefined();
  expect(a.xrefs!["runJavaScript"][0].isCall).toBe(true); // callarg0.static
  expect(a.xrefs!["runJavaScript"][0].caller).toContain("WebView.loadAndRun");
  expect(a.xrefs!["loadUrl"]).toBeDefined();
  expect(a.xrefs!["loadUrl"][0].isCall).toBe(false); // definefunc = reference load
});

test("encrypted-ABC gate is detected from fingerprint output", () => {
  const enc = `=== Fingerprint: app.hap ===
  [BLOCKED] ABC encrypted (AppGallery code-protect). abcde/dayu cannot parse.`;
  const a = parsePipelineOutput(enc, [{ path: "app.hap", kind: "hap" }]);
  expect(a.encryptedAbc).toBe(true);
});

test("non-encrypted fingerprint does not set encryptedAbc", () => {
  const ok = `=== Fingerprint: app.hap ===
  .abc entries: 1
[harmonyos-reverse] OK: → ABC present`;
  const a = parsePipelineOutput(ok, [{ path: "app.hap", kind: "hap" }]);
  expect(a.encryptedAbc).toBe(false);
});

// ── webview rule xref-aware confidence ────────────────────────────────────

const baseArtifacts = (over: Partial<DecompileArtifacts> = {}): DecompileArtifacts => ({
  permissions: [],
  abilities: [],
  classes: [],
  methods: {},
  methodBodies: {
    "com.app.web.WebView.loadAndRun":
      "runjavascript params.url\nreturn undefined",
  },
  strings: { urls: [], crypto: [], auth: [], jsonFields: [], base64Blobs: [] },
  nativeLibs: [],
  files: [{ path: "ets/modules.abc", kind: "abc" }],
  ...over,
});

test("webview 001 stays high confidence when xref confirms a real caller", () => {
  const a = baseArtifacts({
    xrefs: {
      runJavaScript: [{ caller: "WebView.loadAndRun", line: 412, instruction: "callarg0.static runJavaScript", isCall: true }],
    },
  });
  const findings = runWebviewRules(a);
  const f = findings.find((x) => x.ruleId === "HMOS-WEBVIEW-001");
  expect(f).toBeDefined();
  expect(f!.confidence).toBe("high");
  expect(f!.evidence.some((e) => e.includes("xref:"))).toBe(true);
  expect(f!.message).toContain("xref confirms a real caller");
});

test("webview 001 downgrades to medium when xref shows only a reference (no real call)", () => {
  const a = baseArtifacts({
    xrefs: {
      runJavaScript: [{ caller: "WebView.loadAndRun", line: 418, instruction: "definefunc runJavaScript", isCall: false }],
    },
  });
  const findings = runWebviewRules(a);
  const f = findings.find((x) => x.ruleId === "HMOS-WEBVIEW-001");
  expect(f).toBeDefined();
  expect(f!.confidence).toBe("medium"); // downgraded — sink may be dead/reference-only
});

test("webview 001 stays high when no xref data is available (can't tell)", () => {
  const a = baseArtifacts(); // no xrefs
  const findings = runWebviewRules(a);
  const f = findings.find((x) => x.ruleId === "HMOS-WEBVIEW-001");
  expect(f).toBeDefined();
  expect(f!.confidence).toBe("high"); // no xref → can't downgrade, keep high
});
