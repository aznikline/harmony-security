// CLI dispatcher. Parses argv and routes to subcommands. Mirrors the codex-
// security command surface (scan / bulk-scan / scans / findings / validate /
// patch / login / logout / info / install-hook / completions) but slimmer —
// scan, preflight, validate, info, and completions first.

import { parseArgs } from "node:util";
import { HarmonySecurity } from "./api.js";
import { VERSION } from "./version.js";
import { resolveAuthentication } from "./auth.js";
import { resolveStateDir, ensureStateDir } from "./config.js";
import { loadContract, fingerprintFinding } from "./contract.js";
import { loadDismissals, saveDismissals, addDismissal, removeDismissal } from "./dismissals.js";
import { listScans, showScan, findFinding } from "./scan-history.js";
import { isHarmonySecurityError } from "./errors.js";

interface Parsed {
  command: string;
  values: Record<string, unknown>;
  positionals: string[];
}

function parse(argv: string[], options: Record<string, { type: "string" | "boolean"; short?: string; default?: string | boolean | string[] | boolean[] }>): Parsed {
  const { values, positionals } = parseArgs({
    args: argv,
    options,
    allowPositionals: true,
    tokens: true,
  });
  const command = positionals[0] ?? "help";
  return { command, values: values as Record<string, unknown>, positionals: positionals.slice(1) };
}

const HELP = `harmony-security v${VERSION} — HarmonyOS security CLI

Usage:
  harmony-security <command> [options]

Commands:
  scan <path>          Scan a .hap/.app/.abc or source directory.
  prelight <path>     Dry-run: validate target + auth without scanning.
  validate <scan-dir>  Re-run contract validation on an existing scan dir.
  scans list           List recent scans (from persistent state).
  scans show <id>      Show a scan summary by scan-id.
  findings show <id>   Show a finding by its fingerprint id.
  findings dismiss <id> [reason]  Persistently dismiss a finding (skips LLM).
  findings undismiss <id>         Undo a dismissal.
  findings list       List dismissed findings.
  info                 Show toolchain + version metadata.
  login / logout       Configure ambient LLM auth.
  completions <shell> Emit shell completions (bash/zsh).
  help                 Show this help.

Scan options:
  --model <id>         LLM model for verify + patch (default gpt-5).
  --effort <level>     Reasoning effort: low|medium|high.
  --auth <mode>        auto | api-key | none.
  --mode <scan-mode>   standard | deep.
  --no-llm             Rule-only mode (skip LLM verify/patch).
  --output-dir <path>  Override scan output directory.
  --max-cost-usd <n>   LLM cost ceiling.
  --failure-severity <s> Fail the scan at/below: critical|high|medium|low.
  --archive-existing   Archive existing output dir contents.

Environment:
  HARMONY_SECURITY_LLM_KEY / OPENAI_API_KEY / CODEX_API_KEY
  HARMONY_SECURITY_STATE_DIR
  HARMONYOS_TOOLCHAIN_ROOT
`;

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const parsed = parse(argv, {
    help: { type: "boolean", short: "h" },
    version: { type: "boolean", short: "V" },
    model: { type: "string" },
    effort: { type: "string" },
    auth: { type: "string" },
    mode: { type: "string" },
    "no-llm": { type: "boolean" },
    "output-dir": { type: "string" },
    "max-cost-usd": { type: "string" },
    "failure-severity": { type: "string" },
    "archive-existing": { type: "boolean" },
  });

  if (parsed.values.help || parsed.command === "help") {
    console.log(HELP);
    return;
  }
  if (parsed.values.version || parsed.command === "--version") {
    console.log(VERSION);
    return;
  }

  switch (parsed.command) {
    case "scan":
      return cmdScan(parsed);
    case "preflight":
      return cmdPreflight(parsed);
    case "validate":
      return cmdValidate(parsed);
    case "info":
      return cmdInfo();
    case "login":
      return cmdLogin(parsed);
    case "logout":
      return cmdLogout();
    case "completions":
      return cmdCompletions(parsed.positionals[0]);
    case "findings":
      return cmdFindings(parsed);
    case "scans":
      return cmdScans(parsed);
    default:
      console.error(`Unknown command: ${parsed.command}\n\n${HELP}`);
      process.exit(2);
  }
}

function buildOptions(parsed: Parsed) {
  const target = parsed.positionals[0];
  if (!target) {
    console.error("Error: missing target path");
    process.exit(2);
  }
  return {
    target,
    auth: parsed.values.auth as "auto" | "api-key" | "none" | undefined,
    mode: parsed.values.mode as "standard" | "deep" | undefined,
    "no-llm": parsed.values["no-llm"] as boolean | undefined,
    "output-dir": parsed.values["output-dir"] as string | undefined,
    "max-cost-usd": parsed.values["max-cost-usd"] ? Number(parsed.values["max-cost-usd"]) : undefined,
    "failure-severity": parsed.values["failure-severity"] as
      | "critical" | "high" | "medium" | "low" | undefined,
    "archive-existing": parsed.values["archive-existing"] as boolean | undefined,
    model: parsed.values.model as string | undefined,
    effort: parsed.values.effort as "low" | "medium" | "high" | undefined,
  };
}

async function cmdScan(parsed: Parsed): Promise<void> {
  const o = buildOptions(parsed);
  const security = new HarmonySecurity({
    model: o.model,
    reasoningEffort: o.effort,
    noLlm: o["no-llm"],
    maxCostUsd: o["max-cost-usd"],
    failureSeverity: o["failure-severity"],
  });
  const targetPath = o.target;
  // Treat the target as a single-path target (string) — normalizeTarget handles
  // archive vs dir routing.
  try {
    const result = await security.run(targetPath, {
      target: targetPath,
      auth: o.auth,
      mode: o.mode,
      outputDir: o["output-dir"],
      archiveExisting: o["archive-existing"],
      maxCostUsd: o["max-cost-usd"],
      failureSeverity: o["failure-severity"],
      onProgress: (phase, detail) => console.error(`[${phase}] ${detail}`),
      onWarning: (msg) => console.error(`[warn] ${msg}`),
    });
    console.log(JSON.stringify(result.toJSON(), null, 2));
  } catch (err) {
    if (isHarmonySecurityError(err)) {
      console.error(`Error [${err.code}]: ${err.message}`);
      process.exit(1);
    }
    throw err;
  } finally {
    await security.close();
  }
}

async function cmdPreflight(parsed: Parsed): Promise<void> {
  const o = buildOptions(parsed);
  const security = new HarmonySecurity({
    model: o.model,
    reasoningEffort: o.effort,
    noLlm: o["no-llm"],
    maxCostUsd: o["max-cost-usd"],
  });
  const pre = await security.preflight(o.target, {
    target: o.target,
    auth: o.auth,
    mode: o.mode,
    outputDir: o["output-dir"],
    maxCostUsd: o["max-cost-usd"],
    failureSeverity: o["failure-severity"],
  });
  console.log(JSON.stringify(pre, null, 2));
  await security.close();
}

async function cmdValidate(parsed: Parsed): Promise<void> {
  const scanDir = parsed.positionals[0];
  if (!scanDir) {
    console.error("Error: missing scan-dir");
    process.exit(2);
  }
  try {
    const contract = await loadContract(scanDir);
    console.log(JSON.stringify({
      valid: true,
      scanId: contract.manifest.scanId,
      target: contract.manifest.target,
      findings: contract.findings.findings.length,
    }, null, 2));
  } catch (err) {
    if (isHarmonySecurityError(err)) {
      console.error(`Contract validation failed [${err.code}]: ${err.message}`);
      process.exit(1);
    }
    throw err;
  }
}

async function cmdInfo(): Promise<void> {
  const security = new HarmonySecurity();
  const auth = resolveAuthentication("auto", process.env);
  const meta = security.metadata;
  console.log(JSON.stringify({
    version: meta.version,
    pluginVersion: meta.pluginVersion,
    home: meta.home,
    auth: { mode: auth.mode, source: auth.source },
    env: {
      llmKey: auth.apiKey ? "present" : "absent",
      stateDir: process.env.HARMONY_SECURITY_STATE_DIR ?? "(default ~/.harmony-security/state)",
      toolchainRoot: process.env.HARMONYOS_TOOLCHAIN_ROOT ?? "(default)",
    },
  }, null, 2));
  await security.close();
}

async function cmdLogin(parsed: Parsed): Promise<void> {
  const { logout: _ } = await import("./auth.js");
  // "login" = clear the logged-out marker so ambient env keys take effect.
  await (await import("./auth.js")).clearLogout(process.env);
  console.log("Logged in (ambient env keys now honored). Set HARMONY_SECURITY_LLM_KEY / OPENAI_API_KEY.");
}

async function cmdLogout(): Promise<void> {
  const { logout } = await import("./auth.js");
  await logout(process.env);
  console.log("Logged out. Ambient env keys will be ignored until 'login'.");
}

function cmdCompletions(shell: string | undefined): void {
  const s = shell ?? "bash";
  if (s === "bash") {
    console.log(`# harmony-security bash completion
_harmony_security() {
  local cmds="scan preflight validate info login logout completions help"
  COMPREPLY=( $(compgen -W "$cmds" -- "\${COMP_WORDS[1]}") )
}
complete -F _harmony_security harmony-security`);
  } else if (s === "zsh") {
    console.log(`#compdef harmony-security
local cmds=(scan preflight validate info login logout completions help)
_arguments "*::command:->command"
case $state in
  command) _describe 'command' cmds ;;
esac`);
  } else {
    console.error(`Unsupported shell: ${s} (try bash or zsh)`);
    process.exit(2);
  }
}

async function cmdScans(parsed: Parsed): Promise<void> {
  const sub = parsed.positionals[0] ?? "list";
  const stateDir = ensureStateDir(resolveStateDir(process.env));

  if (sub === "list") {
    const scans = await listScans(stateDir);
    if (scans.length === 0) {
      console.log("No scans found. Run 'harmony-security scan <path>' first.");
      return;
    }
    console.log(`${scans.length} scan(s):\n`);
    for (const s of scans) {
      const sev = Object.entries(s.severityBreakdown)
        .map(([k, v]) => `${k}:${v}`)
        .join(" ") || "none";
      console.log(`  ${s.scanId}  ${s.target}`);
      console.log(`    mode: ${s.mode ?? "?"}  findings: ${s.findingCount}  [${sev}]  ${s.completedAt ?? s.lastModified}`);
    }
    return;
  }

  if (sub === "show") {
    const scanId = parsed.positionals[1];
    if (!scanId) {
      console.error("Usage: harmony-security scans show <scan-id>");
      console.error("  Find scan ids with: harmony-security scans list");
      process.exit(2);
    }
    const result = await showScan(stateDir, scanId);
    if (!result) {
      console.error(`Scan '${scanId}' not found. Try: harmony-security scans list`);
      process.exit(1);
    }
    console.log(JSON.stringify({
      scanId,
      target: result.summary.target,
      scanDir: result.summary.scanDir,
      mode: result.summary.mode,
      completedAt: result.summary.completedAt,
      archiveSha256: result.summary.archiveSha256,
      findingCount: result.summary.findingCount,
      severityBreakdown: result.summary.severityBreakdown,
    }, null, 2));
    console.error("\nUse 'harmony-security findings show <id>' to inspect a finding.");
    return;
  }

  console.error(`Unknown scans subcommand: ${sub}. Try: list, show.`);
  process.exit(2);
}

async function cmdFindings(parsed: Parsed): Promise<void> {
  const sub = parsed.positionals[0] ?? "list";
  const stateDir = ensureStateDir(resolveStateDir(process.env));

  if (sub === "show") {
    const findingId = parsed.positionals[1];
    if (!findingId) {
      console.error("Usage: harmony-security findings show <finding-id>");
      console.error("  Find finding ids with: harmony-security scans show <scan-id>");
      process.exit(2);
    }
    const result = await findFinding(stateDir, findingId);
    if (!result) {
      console.error(`Finding '${findingId}' not found in any scan.`);
      console.error("  Find ids with: harmony-security scans show <scan-id>");
      process.exit(1);
    }
    const f = result.finding;
    console.log(JSON.stringify({
      id: f.id,
      scanId: result.scanId,
      target: result.target,
      ruleId: f.ruleId,
      severity: f.severity,
      confidence: f.confidence,
      status: f.status,
      source: f.source,
      title: f.title,
      location: f.location,
      message: f.message,
      evidence: f.evidence,
      remediation: f.remediation,
      patchPath: f.patchPath,
    }, null, 2));
    return;
  }

  if (sub === "dismiss" || sub === "undismiss") {
    const findingId = parsed.positionals[1];
    const reason = parsed.positionals.slice(2).join(" ") || (sub === "dismiss" ? "user-dismissed" : "");
    if (!findingId) {
      console.error(`Usage: harmony-security findings ${sub} <finding-id> [reason]`);
      console.error("  <finding-id> is the SHA-256 fingerprint from a scan's findings.json, or");
      console.error("  pass a scan-dir as --scan-dir to look up the id by ruleId/location.");
      process.exit(2);
    }
    const map = await loadDismissals(stateDir);
    if (sub === "dismiss") {
      const updated = addDismissal(map, findingId, reason || "user-dismissed", new Date().toISOString());
      await saveDismissals(stateDir, updated);
      console.log(`Dismissed finding ${findingId}: ${reason || "user-dismissed"}`);
    } else {
      const updated = removeDismissal(map, findingId);
      await saveDismissals(stateDir, updated);
      console.log(`Undismissed finding ${findingId}`);
    }
    return;
  }

  if (sub === "list" || sub === "show") {
    const map = await loadDismissals(stateDir);
    const entries = Object.entries(map);
    if (entries.length === 0) {
      console.log("No dismissed findings.");
      return;
    }
    console.log(`${entries.length} dismissed finding(s):`);
    for (const [fp, d] of entries) {
      console.log(`  ${fp}  (${d.dismissedAt})  ${d.reason}`);
    }
    return;
  }

  console.error(`Unknown findings subcommand: ${sub}. Try: dismiss, undismiss, list.`);
  process.exit(2);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
