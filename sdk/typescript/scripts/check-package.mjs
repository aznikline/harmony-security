// Verify the published package shape after build. Checks that dist/ contains
// the expected entry points, the bin shim is executable, and the package.json
// exports resolve. Exits non-zero on any failure.

import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const root = process.cwd();
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
let failures = 0;

function check(cond, msg) {
  if (!cond) {
    console.error(`  ✗ ${msg}`);
    failures++;
  } else {
    console.log(`  ✓ ${msg}`);
  }
}

console.log("check-package: verifying dist + exports");

// dist exists + index entry.
check(existsSync(join(root, "dist")), "dist/ exists");
check(existsSync(join(root, "dist", "index.js")), "dist/index.js exists");
check(existsSync(join(root, "dist", "index.d.ts")), "dist/index.d.ts exists");
check(existsSync(join(root, "dist", "cli.js")), "dist/cli.js exists");

// bin shim.
const binPath = join(root, pkg.bin["harmony-security"]);
check(existsSync(binPath), `bin ${pkg.bin["harmony-security"]} exists`);
try {
  const st = statSync(binPath);
  check(Boolean(st.mode & 0o111), "bin shim is executable");
} catch {
  check(false, "bin shim stat");
}

// main/types/exports consistency.
check(pkg.main === "./dist/index.js", "main points to dist/index.js");
check(pkg.types === "./dist/index.d.ts", "types points to dist/index.d.ts");
check(pkg.exports["."].import === "./dist/index.js", "exports['.'].import correct");

// files allowlist only references existing top-level dirs.
for (const f of pkg.files) {
  if (f === "LICENSE" || f === "README.md") {
    check(existsSync(join(root, f)), `files entry ${f} exists`);
  } else {
    check(existsSync(join(root, f)), `files entry ${f}/ exists`);
  }
}

if (failures > 0) {
  console.error(`\ncheck-package: ${failures} failure(s)`);
  process.exit(1);
}
console.log("\ncheck-package: OK");
