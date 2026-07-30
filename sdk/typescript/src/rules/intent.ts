// HMOS-INTENT-001..002: exported ability / intent exposure. Detects abilities
// that are visible AND exported without permission guard, and implicit intents
// carrying sensitive data.

import type { FindingCandidate, DecompileArtifacts } from "./types.js";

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

export function runIntentRules(artifacts: DecompileArtifacts): FindingCandidate[] {
  const out: FindingCandidate[] = [];
  const moduleJson =
    artifacts.files.find((f) => f.kind === "hap-entry" || f.path.endsWith("module.json"))?.path ?? "<module.json>";

  const perms = new Set(artifacts.permissions);

  // 001: visible ability without a permission guard.
  for (const ab of artifacts.abilities) {
    const visible = ab.visible === true;
    if (!visible) continue;
    // An exported ability should declare a requiredPermission or the bundle
    // should hold a custom permission. We can't see requiredPermission from
    // the slim artifacts, so flag visible+skills (exported) as needing review.
    if (ab.skills && ab.skills.length > 0) {
      const guarded = perms.size > 0 && perms.has("ohos.permission." + ab.name.toUpperCase().replace(/[^A-Z]/g, "_"));
      if (!guarded) {
        out.push(
          finding(
            "HMOS-INTENT-001",
            "medium",
            "Exported ability without evident permission guard",
            `Ability "${ab.name}" is visible with skills (exported) but no matching required permission detected; untrusted callers may invoke it.`,
            moduleJson,
            [`ability: ${ab.name}`, `visible: true`, `skills: ${ab.skills.join(", ")}`],
          ),
        );
      }
    }
  }

  // 002: implicit intent carrying sensitive data (heuristic via strings).
  for (const [cls, body] of Object.entries(artifacts.methodBodies)) {
    if (!/startability|startabilityforresult|implicitparam/i.test(body)) continue;
    if (/token|password|secret|apikey|ssn/i.test(body)) {
      out.push(
        finding(
          "HMOS-INTENT-002",
          "medium",
          "Implicit intent carries sensitive data",
          `Method ${cls} starts an ability with an implicit intent that appears to carry sensitive data; prefer explicit intents.`,
          artifacts.files.find((f) => f.kind === "abc")?.path ?? "<unknown.abc>",
          [cls, body.slice(0, 300)],
        ),
      );
    }
  }

  return out;
}

export const INTENT_RULE_IDS = ["HMOS-INTENT-001", "HMOS-INTENT-002"];
