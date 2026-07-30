// HMOS-WEBVIEW-001..003: ArkUI WebView / jsBridge exposure. Detects
// runJavaScript with untrusted data, overly-broad jsBridge method exposure,
// and javaScriptAccess left enabled without restriction.

import type { FindingCandidate, DecompileArtifacts } from "./types.js";

function finding(
  ruleId: string,
  severity: FindingCandidate["severity"],
  title: string,
  message: string,
  file: string,
  method: string | undefined,
  evidence: string[],
): FindingCandidate {
  return { ruleId, severity, confidence: "high", title, message, location: { file, method }, evidence };
}

export function runWebviewRules(artifacts: DecompileArtifacts): FindingCandidate[] {
  const out: FindingCandidate[] = [];
  const abcFile = artifacts.files.find((f) => f.kind === "abc")?.path ?? "<unknown.abc>";

  // 001: runJavaScript invoked with non-constant (data-tainted) argument.
  for (const [cls, body] of Object.entries(artifacts.methodBodies)) {
    if (!/runjavascript|loadurl|runjavascriptmatching/i.test(cls + body)) continue;

    // If runJavaScript appears AND the method body references a dynamic field
    // (params/request/url) without visible escaping, flag it.
    const hasDynamicInput = /\b(params|request|query|url|data|input|msg)\b/i.test(body);
    const hasEscape = /escape|encode|sanitize/i.test(body);
    if (hasDynamicInput && !hasEscape) {
      out.push(
        finding(
          "HMOS-WEBVIEW-001",
          "high",
          "WebView runJavaScript with untrusted input",
          `Method ${cls} calls runJavaScript with data-derived input without visible escaping; risk of script injection.`,
          abcFile,
          cls,
          [body.slice(0, 500)],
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
