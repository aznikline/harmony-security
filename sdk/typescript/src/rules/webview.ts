// HMOS-WEBVIEW-001..003: ArkUI WebView / jsBridge exposure. Detects
// runJavaScript with untrusted data, overly-broad jsBridge method exposure,
// and javaScriptAccess left enabled without restriction.

import type { FindingCandidate, DecompileArtifacts } from "./types.js";

function finding(
  ruleId: string,
  severity: FindingCandidate["severity"],
  confidence: FindingCandidate["confidence"],
  title: string,
  message: string,
  file: string,
  method: string | undefined,
  evidence: string[],
): FindingCandidate {
  return { ruleId, severity, confidence, title, message, location: { file, method }, evidence };
}

/** Gather xref hits for the given sink symbols (from artifacts.xrefs). */
function gatherSinkXref(artifacts: DecompileArtifacts, sinks: readonly string[]): { caller: string; line: number; instruction: string; isCall: boolean }[] {
  const xrefs = artifacts.xrefs;
  if (!xrefs) return [];
  const hits: { caller: string; line: number; instruction: string; isCall: boolean }[] = [];
  for (const [symbol, symbolHits] of Object.entries(xrefs)) {
    if (sinks.some((s) => symbol.includes(s))) {
      hits.push(...symbolHits);
    }
  }
  return hits;
}

export function runWebviewRules(artifacts: DecompileArtifacts): FindingCandidate[] {
  const out: FindingCandidate[] = [];
  const abcFile = artifacts.files.find((f) => f.kind === "abc")?.path ?? "<unknown.abc>";

  // 001: runJavaScript invoked with non-constant (data-tainted) argument.
  // v0.2: use xref to confirm the sink has a real caller (callarg*/callthis*),
  // not just a definefunc reference load. Flow-aware evidence lowers false positives.
  for (const [cls, body] of Object.entries(artifacts.methodBodies)) {
    if (!/runjavascript|loadurl|runjavascriptmatching/i.test(cls + body)) continue;

    const hasDynamicInput = /\b(params|request|query|url|data|input|msg)\b/i.test(body);
    const hasEscape = /escape|encode|sanitize/i.test(body);
    if (hasDynamicInput && !hasEscape) {
      // Gather xref evidence for the sink symbols in this method.
      const sinkHits = gatherSinkXref(artifacts, ["runJavaScript", "loadUrl", "runJavaScriptMatching"]);
      const hasRealCaller = sinkHits.some((h) => h.isCall);
      // If we have xref data and NO real caller, downgrade to medium (the sink
      // may be dead code or reference-only). No xref data → keep high (can't tell).
      const confidence: "high" | "medium" = !artifacts.xrefs || Object.keys(artifacts.xrefs).length === 0 || hasRealCaller
        ? "high"
        : "medium";
      const evidence = [body.slice(0, 500), ...sinkHits.map((h) => `xref: ${h.caller} @ line ${h.line} ${h.isCall ? "(call)" : "(ref)"} :: ${h.instruction.slice(0, 120)}`)];
      out.push(
        finding(
          "HMOS-WEBVIEW-001",
          "high",
          confidence,
          "WebView runJavaScript with untrusted input",
          `Method ${cls} calls runJavaScript with data-derived input without visible escaping; risk of script injection.${hasRealCaller ? " (xref confirms a real caller)" : ""}`,
          abcFile,
          cls,
          evidence,
        ),
      );
    }
  }

  // 002: jsBridge method names that expose sensitive operations.
  const sensitiveBridge = /\b(login|pay|payment|token|password|delete|auth|admin|exec|shell)\b/i;
  for (const cls of artifacts.classes) {
    if (/bridge|jsbridge|javaobjectproxy|register\/as/i.test(cls)) {
      const methods = artifacts.methods[cls] ?? [];
      for (const m of methods) {
        if (sensitiveBridge.test(m)) {
          out.push(
            finding(
              "HMOS-WEBVIEW-002",
              "medium",
              "high",
              "jsBridge exposes sensitive method",
              `Class ${cls} registers bridge method "${m}" that exposes a sensitive operation to web content.`,
              abcFile,
              `${cls}.${m}`,
              [`class: ${cls}`, `method: ${m}`],
            ),
          );
        }
      }
    }
  }

  // 003: javaScriptAccess / domStorageAccess fully enabled (from strings).
  for (const s of [...artifacts.strings.crypto, ...artifacts.strings.jsonFields]) {
    if (/javascriptaccess.*true|domstorageaccess.*true/i.test(s)) {
      out.push(
        finding(
          "HMOS-WEBVIEW-003",
          "low",
          "high",
          "Permissive WebView access flags",
          `WebView access flag set broadly: "${s}". Restrict to the minimum required.`,
          abcFile,
          undefined,
          [s],
        ),
      );
    }
  }

  return out;
}

export const WEBVIEW_RULE_IDS = ["HMOS-WEBVIEW-001", "HMOS-WEBVIEW-002", "HMOS-WEBVIEW-003"];
