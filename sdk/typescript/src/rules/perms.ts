// HMOS-PERMS-001..002: permission over-privilege. Compares requested
// ohos.permission.* against declared abilities to surface permissions not
// obviously needed by any ability (heuristic, lower confidence).

import type { FindingCandidate, DecompileArtifacts } from "./types.js";

// Permissions that almost no app should need — flag at high.
const DANGEROUS_PERMS = [
  "ohos.permission.INSTALL_BUNDLE",
  "ohos.permission.MANAGE_LOCAL_ACCOUNTS",
  "ohos.permission.SET_TELEPHONY_STATE",
  "ohos.permission.WRITE_MEDIA",
  "ohos.permission.READ_MEDIA",
];

// Map a permission stem to ability-intent keywords that justify it.
const PERM_JUSTIFICATION: Readonly<Record<string, readonly string[]>> = {
  INTERNET: ["network", "http", "url", "api", "websocket", "fetch"],
  CAMERA: ["camera", "capture", "scan", "barcode"],
  MICROPHONE: ["audio", "record", "voice"],
  LOCATION: ["location", "geo", "map", "gps"],
  READ_MEDIA: ["gallery", "image", "photo", "media"],
  WRITE_MEDIA: ["save", "export", "download", "gallery"],
};

function finding(
  ruleId: string,
  severity: FindingCandidate["severity"],
  title: string,
  message: string,
  file: string,
  evidence: string[],
): FindingCandidate {
  return { ruleId, severity, confidence: "medium", title, message, location: { file }, evidence };
}

export function runPermsRules(artifacts: DecompileArtifacts): FindingCandidate[] {
  const out: FindingCandidate[] = [];
  const moduleJson = artifacts.files.find((f) => f.kind === "hap-entry" || f.path.endsWith("module.json"))?.path ?? "<module.json>";

  // Flatten all textual signal we have for justification matching.
  const signalText = [
    ...artifacts.strings.urls,
    ...artifacts.strings.crypto,
    ...artifacts.strings.auth,
    ...artifacts.strings.jsonFields,
    ...Object.keys(artifacts.methods),
    ...artifacts.classes,
  ].join("\n").toLowerCase();

  // 001: dangerous permissions present — group all dangerous perms into one
  // finding so dedup-by-(ruleId,location) doesn't drop later entries.
  const dangerous = artifacts.permissions.filter((p) => DANGEROUS_PERMS.includes(p));
  if (dangerous.length > 0) {
    out.push(
      finding(
        "HMOS-PERMS-001",
        "high",
        "Dangerous permission requested",
        `App requests ${dangerous.length} dangerous permission(s): ${dangerous.join(", ")}. Confirm each is essential.`,
        moduleJson,
        dangerous,
      ),
    );
  }

  // 002: permissions without obvious justification in code/strings.
  for (const p of artifacts.permissions) {
    const stem = p.replace("ohos.permission.", "");
    const expected = PERM_JUSTIFICATION[stem];
    if (expected && expected.length > 0) {
      const justified = expected.some((kw) => signalText.includes(kw));
      if (!justified) {
        out.push(
          finding(
            "HMOS-PERMS-002",
            "medium",
            "Permission without evident justification",
            `Permission ${p} requested but no code/string signal (${expected.join(", ")}) justifies it.`,
            moduleJson,
            [p],
          ),
        );
      }
    }
  }

  return out;
}

export const PERMS_RULE_IDS = ["HMOS-PERMS-001", "HMOS-PERMS-002"];
