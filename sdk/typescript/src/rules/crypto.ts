// HMOS-CRYPTO-001..005: cryptographic misuse. Detects hardcoded keys/IVs, weak
// algorithms (MD5/SHA1 for signing, ECB), missing HMAC, static salts. Crypto
// constants survive ArkTS obfuscation (they live in the constant pool), so
// string-sweep + method-name + pcode pattern is high signal.

import type { FindingCandidate } from "./types.js";
import type { DecompileArtifacts } from "./types.js";

const CRYPTO_KEY_RE = /\b([A-Za-z0-9_]*key|secret|iv|salt|nonce|token)\b/i;
const WEAK_HASH_RE = /\b(md5|sha1)\b/i;
const ECB_RE = /\becb\b/i;
const HARDCODED_HEX_RE = /\b[0-9a-fA-F]{16,}\b/;
const BASE64_KEY_RE = /\b[A-Za-z0-9+/]{24,}={0,2}/; // ≥24 chars → ≥128-bit

function finding(
  ruleId: string,
  severity: FindingCandidate["severity"],
  title: string,
  message: string,
  file: string,
  method: string | undefined,
  evidence: string[],
): FindingCandidate {
  return {
    ruleId,
    severity,
    confidence: "high",
    title,
    message,
    location: { file, method },
    evidence,
  };
}

export function runCryptoRules(artifacts: DecompileArtifacts): FindingCandidate[] {
  const out: FindingCandidate[] = [];
  const abcFile = artifacts.files.find((f) => f.kind === "abc")?.path ?? "<unknown.abc>";

  // 001: hardcoded key/IV/salt markers in crypto strings.
  for (const s of artifacts.strings.crypto) {
    const lower = s.toLowerCase();
    if (CRYPTO_KEY_RE.test(s) && (HARDCODED_HEX_RE.test(s) || BASE64_KEY_RE.test(s))) {
      out.push(
        finding(
          "HMOS-CRYPTO-001",
          "high",
          "Hardcoded cryptographic key/IV/salt",
          `Potential hardcoded crypto material in constant: "${redact(s)}".`,
          abcFile,
          undefined,
          [s],
        ),
      );
    }
    if (ECB_RE.test(lower)) {
      out.push(
        finding(
          "HMOS-CRYPTO-002",
          "high",
          "ECB mode usage",
          `ECB mode does not provide semantic security; use CBC/GCM with a random IV.`,
          abcFile,
          undefined,
          [s],
        ),
      );
    }
    if (WEAK_HASH_RE.test(lower) && /sign|mac|verify|digest/.test(lower)) {
      out.push(
        finding(
          "HMOS-CRYPTO-003",
          "medium",
          "Weak hash used for integrity/signing",
          `${lower} is not collision-resistant; use SHA-256+ for signing/MAC.`,
          abcFile,
          undefined,
          [s],
        ),
      );
    }
  }

  // 004: crypto-flavored method names whose bodies lack an IV/HMAC.
  for (const [cls, body] of Object.entries(artifacts.methodBodies)) {
    const b = body.toLowerCase();
    if (/\b(aes|encrypt|sign|hmac|cipher)\b/i.test(cls) && b.length > 0) {
      const hasIv = /iv|init\s*vector|0x10\b/.test(body);
      const hasHmac = /hmac|sha256|sha384|sha512/.test(body);
      if (/aes|encrypt|cipher/i.test(cls) && !hasIv) {
        out.push(
          finding(
            "HMOS-CRYPTO-004",
            "medium",
            "Encryption without visible IV handling",
            `Method ${cls} performs crypto but shows no IV setup; verify IV is random and unique.`,
            abcFile,
            cls,
            [body.slice(0, 500)],
          ),
        );
      }
      if (/sign|verify/i.test(cls) && !hasHmac) {
        out.push(
          finding(
            "HMOS-CRYPTO-005",
            "medium",
            "Signing without HMAC/strong hash",
            `Method ${cls} appears to sign but shows no HMAC/SHA-256 usage.`,
            abcFile,
            cls,
            [body.slice(0, 500)],
          ),
        );
      }
    }
  }

  return out;
}

function redact(s: string): string {
  if (s.length > 40) return s.slice(0, 8) + "…(" + s.length + " chars)";
  return s;
}

export const CRYPTO_RULE_IDS = [
  "HMOS-CRYPTO-001",
  "HMOS-CRYPTO-002",
  "HMOS-CRYPTO-003",
  "HMOS-CRYPTO-004",
  "HMOS-CRYPTO-005",
];
