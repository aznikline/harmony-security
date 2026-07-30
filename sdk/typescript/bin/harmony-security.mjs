#!/usr/bin/env node
// CLI entry. Defers to the compiled cli.ts so the bin shim stays tiny.
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { existsSync } from "node:fs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const cliPath = join(__dirname, "..", "dist", "cli.js");

// Allow running from source (dev) before build.
const devCliPath = join(__dirname, "..", "src", "cli.ts");
if (!existsSync(cliPath) && existsSync(devCliPath) && process.execArgv.includes("--import")) {
  // tsx-style fallback not wired here; require a build for the CLI.
  console.error("[harmony-security] CLI not built. Run: pnpm build");
  process.exit(1);
}

if (!existsSync(cliPath)) {
  console.error("[harmony-security] CLI not built. Run: pnpm build (from sdk/typescript).");
  process.exit(1);
}

await import(cliPath);
