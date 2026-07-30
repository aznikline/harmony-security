// HMOS-NET-001..003: insecure transport. Detects plaintext HTTP, disabled
// certificate verification, and missing certificate pinning for auth/backends.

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

export function runNetworkRules(artifacts: DecompileArtifacts): FindingCandidate[] {
  const out: FindingCandidate[] = [];
  const abcFile = artifacts.files.find((f) => f.kind === "abc")?.path ?? "<unknown.abc>";

  // 001: plaintext HTTP URLs (auth/api/login flagged high).
  for (const url of artifacts.strings.urls) {
    if (/^http:\/\//i.test(url)) {
      const sensitive = /login|auth|token|api|user|account|pay/i.test(url);
      out.push(
        finding(
          "HMOS-NET-001",
          sensitive ? "high" : "medium",
          "Plaintext HTTP endpoint",
          `App communicates with ${url} over plaintext HTTP${sensitive ? "; sensitive endpoint" : ""}; use HTTPS.`,
          abcFile,
          undefined,
          [url],
        ),
      );
    }
  }

  // 002: certificate verification disabled (string or pcode signal).
  const verifyOffPatterns = [
    /verifyservercert.*false/i,
    /onreceiverrdata.*skip/i,
    /trustall|trust.?all.?certs/i,
    /checkservertrusting\s*\(.*\)\s*\{\s*\}/i,
  ];
  for (const [cls, body] of Object.entries(artifacts.methodBodies)) {
    for (const re of verifyOffPatterns) {
      if (re.test(body)) {
        out.push(
          finding(
            "HMOS-NET-002",
            "critical",
            "TLS certificate verification disabled",
            `Method ${cls} disables certificate verification; MITM possible.`,
            abcFile,
            cls,
            [body.slice(0, 500)],
          ),
        );
        break;
      }
    }
  }
  // Also check crypto strings (config constants).
  for (const s of artifacts.strings.crypto) {
    if (/verifyservercert.*false|trustall/i.test(s)) {
      out.push(
        finding(
          "HMOS-NET-002",
          "critical",
          "TLS certificate verification disabled (constant)",
          `Constant "${s}" indicates certificate verification is disabled.`,
          abcFile,
          undefined,
          [s],
        ),
      );
    }
  }

  // 003: HTTPS auth endpoints without pinning signal.
  const httpsAuth = artifacts.strings.urls.filter(
    (u) => /^https:\/\//i.test(u) && /login|auth|api\/.*token/i.test(u),
  );
  const hasPinSignal = artifacts.strings.crypto.some((s) => /pin|publickey|spki|sha256\/\//i.test(s)) ||
    Object.keys(artifacts.methodBodies).some((c) => /pin/i.test(c));
  if (httpsAuth.length > 0 && !hasPinSignal) {
    out.push(
      finding(
        "HMOS-NET-003",
        "medium",
        "No certificate pinning for sensitive endpoints",
        `HTTPS auth endpoints (${httpsAuth.slice(0, 3).join(", ")}) found but no pinning signal detected; pin to mitigate CA-compromise MITM.`,
        abcFile,
        undefined,
        httpsAuth.slice(0, 3),
      ),
    );
  }

  return out;
}

export const NETWORK_RULE_IDS = ["HMOS-NET-001", "HMOS-NET-002", "HMOS-NET-003"];
