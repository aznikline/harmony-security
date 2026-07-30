// Smoke test the built + packed package: npm pack, extract, and require the
// SDK entry to confirm it loads without a missing-module error. Run after
// prepack (build) + npm pack.

import { execSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const root = process.cwd();
const tmp = mkdtempSync(join(tmpdir(), "hmsmoke-"));

try {
  console.log("smoke-package: building...");
  execSync("node --run build", { cwd: root, stdio: "inherit" });

  console.log("smoke-package: npm pack...");
  execSync("npm pack", { cwd: root, stdio: "pipe" });
  // Find the produced tgz.
  const tgz = execSync("ls *.tgz", { cwd: root }).toString().trim().split("\n").pop();
  if (!tgz || !existsSync(join(root, tgz))) throw new Error("pack produced no tgz");
  console.log(`  packed: ${tgz}`);

  console.log("smoke-package: extracting + requiring...");
  execSync(`tar -xzf ${join(root, tgz)} -C ${tmp}`, { stdio: "pipe" });
  const pkgDir = join(tmp, "package");
  // Confirm the SDK entry resolves.
  const entry = join(pkgDir, "dist", "index.js");
  if (!existsSync(entry)) throw new Error(`entry missing: ${entry}`);
  const mod = await import(`file://${entry}`);
  if (typeof mod.HarmonySecurity !== "function") {
    throw new Error("HarmonySecurity is not exported");
  }
  if (typeof mod.VERSION !== "string") {
    throw new Error("VERSION not exported");
  }
  console.log(`  ✓ HarmonySecurity exported, VERSION=${mod.VERSION}`);
  console.log("smoke-package: OK");
} finally {
  rmSync(tmp, { recursive: true, force: true });
  // Clean up packed tgz.
  try {
    execSync("rm -f *.tgz", { cwd: root });
  } catch {}
}
