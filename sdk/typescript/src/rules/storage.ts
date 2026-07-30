// HMOS-STOR-001..002: sensitive data at rest / in logs. Detects preferences or
// file storage of tokens/passwords/keys, and log statements that print
// sensitive field names.

import type { FindingCandidate, DecompileArtifacts } from "./types.js";

const SENSITIVE_FIELD = /\b(token|password|pwd|secret|apikey|api_key|access|refresh|credential|ssn|card)\b/i;
const LOG_CALL_RE = /\b(hilog|console\.log|print|debug|info|warn|error)\s*\(/i;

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

export function runStorageRules(artifacts: DecompileArtifacts): FindingCandidate[] {
  const out: FindingCandidate[] = [];
  const abcFile = artifacts.files.find((f) => f.kind === "abc")?.path ?? "<unknown.abc>";

  // 001: sensitive field stored via preferences/file APIs.
  for (const [cls, body] of Object.entries(artifacts.methodBodies)) {
    if (!/preferences|writeFileSync|openFile|fileio/i.test(body)) continue;
    if (SENSITIVE_FIELD.test(body)) {
      out.push(
        finding(
          "HMOS-STOR-001",
          "high",
          "Sensitive data stored without encryption",
          `Method ${cls} appears to persist a sensitive field (${matched(body, SENSITIVE_FIELD)}) via preferences/file; store encrypted or use secure keystore.`,
          abcFile,
          cls,
          [body.slice(0, 500)],
        ),
      );
    }
  }

  // 002: logging of sensitive fields.
  for (const [cls, body] of Object.entries(artifacts.methodBodies)) {
    if (!LOG_CALL_RE.test(body)) continue;
    if (SENSITIVE_FIELD.test(body)) {
      out.push(
        finding(
          "HMOS-STOR-002",
          "medium",
          "Sensitive data written to logs",
          `Method ${cls} logs a value matching a sensitive field (${matched(body, SENSITIVE_FIELD)}); avoid logging credentials.`,
          abcFile,
          cls,
          [body.slice(0, 500)],
        ),
      );
    }
  }

  return out;
}

function matched(body: string, re: RegExp): string {
  const m = body.match(re);
  return m ? m[0] : "sensitive";
}

export const STORAGE_RULE_IDS = ["HMOS-STOR-001", "HMOS-STOR-002"];
