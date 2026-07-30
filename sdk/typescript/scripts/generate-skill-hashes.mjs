// Generate the pinned SHA-256 manifest for the harmonyos-reverse-skill scripts.
// Run after the skill is updated: writes the manifest to a JSON file that the
// release process bakes into skill-integrity.ts (or reads at build time).
//
// Usage:
//   node scripts/generate-skill-hashes.mjs /path/to/harmonyos-reverse-skill
//   # → writes skill-script-hashes.json next to this script

import { computeScriptHashes, SKILL_SCRIPT_RELS } from "../dist/skill-integrity.js";
import { join } from "node:path";
import { writeFile } from "node:fs/promises";

const skillRoot = process.argv[2];
if (!skillRoot) {
  console.error("Usage: node scripts/generate-skill-hashes.mjs <skill-root>");
  process.exit(2);
}

const scriptsDir = join(
  skillRoot,
  "plugins/harmonyos-reverse/skills/harmonyos-reverse/scripts",
);

const hashes = await computeScriptHashes(scriptsDir, SKILL_SCRIPT_RELS);
const out = {
  generatedFor: skillRoot,
  scriptsDir,
  count: hashes.length,
  hashes,
};

const outPath = new URL("../skill-script-hashes.json", import.meta.url);
await writeFile(outPath, JSON.stringify(out, null, 2) + "\n");
console.log(`Wrote ${hashes.length} hashes to ${outPath.pathname}`);
console.log("To bake into the SDK, copy these into src/skill-integrity.ts SKILL_SCRIPT_HASHES on release.");
