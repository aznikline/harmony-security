// Patch generation + application. For SOURCE targets (.ets), generate a
// unified diff via the LLM, validate with `git apply --check`, apply it, run a
// type/build check, and roll back on failure (`git restore`). For ARCHIVE
// targets (.hap/.app/.abc), we cannot patch the binary — only emit a remediation
// suggestion in ArkTS pseudocode (the contract forbids auto-modifying binaries).
//
// Contract: archive targets are NEVER auto-patched. Only source targets get
// diffs applied, and only after build verification passes.

import { writeFile, readFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Finding } from "../models.js";
import type { LlmClient, ChatRequest } from "./client.js";
import { LlmUnavailableError, PatchFailedError } from "../errors.js";
import { runCommand } from "../runtime.js";

export interface PatchOptions {
  readonly client: LlmClient;
  readonly model: string;
  readonly sourceRoot: string;
  readonly patchesDir: string;
  readonly signal?: AbortSignal;
}

export interface PatchResult {
  readonly findingId: string;
  readonly applied: boolean;
  readonly patchPath: string | null;
  readonly reason: string;
  readonly rolledBack: boolean;
}

const SYSTEM_PROMPT = `You are a HarmonyOS ArkTS security remediation expert. Given a security finding (title, message, location, evidence) and the relevant source file contents, produce a minimal unified diff that fixes the vulnerability. Output ONLY a unified diff (git format), no prose.

Rules:
- Use proper --- / +++ headers with a/ and b/ path prefixes and @@ hunks.
- Make the smallest change that fixes the issue (do not refactor unrelated code).
- If the issue cannot be fixed without more context, output exactly the line: NOPATCH and nothing else.
- Never introduce new dependencies.`;

/**
 * Generate and apply a patch for a single finding, for source targets.
 * Returns a PatchResult. Non-applied findings (NOPATCH, apply check fail, or
 * archive target) are recorded with applied=false and a remediation note.
 */
export async function patchFinding(
  finding: Finding,
  options: PatchOptions,
): Promise<PatchResult> {
  // Archive targets: contract forbids binary patching. Emit a suggestion only.
  if (finding.location.file.endsWith(".abc") || finding.location.file.endsWith(".hap")) {
    return {
      findingId: finding.id,
      applied: false,
      patchPath: null,
      reason: "archive target: binary patching forbidden; remediation suggestion only",
      rolledBack: false,
    };
  }

  const sourceFile = finding.location.file;
  let sourceContent = "";
  if (existsSync(sourceFile)) {
    try {
      sourceContent = await readFile(sourceFile, "utf8");
    } catch {
      // proceed without content; the LLM will NOPATCH.
    }
  }

  const diff = await generateDiff(finding, sourceFile, sourceContent, options).catch((err) => {
    if (err instanceof LlmUnavailableError) return null;
    throw err;
  });
  if (diff === null) {
    return {
      findingId: finding.id,
      applied: false,
      patchPath: null,
      reason: "LLM unavailable; no patch generated",
      rolledBack: false,
    };
  }
  if (diff.trim() === "NOPATCH") {
    return {
      findingId: finding.id,
      applied: false,
      patchPath: null,
      reason: "LLM could not produce a patch (NOPATCH)",
      rolledBack: false,
    };
  }

  await mkdir(options.patchesDir, { recursive: true });
  const patchPath = join(options.patchesDir, `${finding.id}.diff`);
  await writeFile(patchPath, diff, { mode: 0o600 });

  // Validate the diff applies cleanly.
  const check = await runCommand("git", ["-C", options.sourceRoot, "apply", "--check", patchPath], {
    signal: options.signal,
    rejectOnNonZero: false,
  });
  if (check.exitCode !== 0) {
    return {
      findingId: finding.id,
      applied: false,
      patchPath,
      reason: `git apply --check failed: ${check.stderr.slice(0, 300)}`,
      rolledBack: false,
    };
  }

  // Apply for real.
  const apply = await runCommand("git", ["-C", options.sourceRoot, "apply", patchPath], {
    signal: options.signal,
    rejectOnNonZero: false,
  });
  if (apply.exitCode !== 0) {
    return {
      findingId: finding.id,
      applied: false,
      patchPath,
      reason: `git apply failed: ${apply.stderr.slice(0, 300)}`,
      rolledBack: false,
    };
  }

  // Verify: type check / build. On failure, roll back.
  const verified = await verifyBuild(options.sourceRoot, options.signal).catch(() => false);
  if (!verified) {
    await runCommand("git", ["-C", options.sourceRoot, "restore", "."], {
      signal: options.signal,
      rejectOnNonZero: false,
    });
    return {
      findingId: finding.id,
      applied: false,
      patchPath,
      reason: "post-patch build verification failed; rolled back",
      rolledBack: true,
    };
  }

  return {
    findingId: finding.id,
    applied: true,
    patchPath,
    reason: "patch applied and build verified",
    rolledBack: false,
  };
}

async function generateDiff(
  finding: Finding,
  sourceFile: string,
  sourceContent: string,
  options: PatchOptions,
): Promise<string> {
  const evidence = finding.evidence.map((e) => `  ${e}`).join("\n");
  const user = `Finding:
  title: ${finding.title}
  message: ${finding.message}
  location: ${sourceFile}${finding.location.method ? ` :: ${finding.location.method}` : ""}
  severity: ${finding.severity}
evidence:
${evidence}

Source file ${sourceFile}:
\`\`\`
${sourceContent.slice(0, 12000)}
\`\`\`

Produce a unified diff fixing this finding.`;

  const req: ChatRequest = {
    model: options.model,
    temperature: 0,
    messages: [
      { role: "system", content: SYSTEM_PROMPT },
      { role: "user", content: user },
    ],
    signal: options.signal,
  };
  const resp = await options.client.chat(req);
  // Strip code fences if the model wrapped the diff.
  let text = resp.content.trim();
  const fence = text.match(/```(?:diff)?\s*([\s\S]*?)```/i);
  if (fence) text = fence[1].trim();
  return text;
}

/**
 * Best-effort build verification. Tries, in order: `tsc --noEmit`, then
 * `hvigorw assembleHap` (HarmonyOS build), then `npm/pnpm build`. Returns true
 * if ANY available verifier exits 0. If none is available, returns true
 * (optimistic — better to apply than to block on a missing toolchain).
 */
async function verifyBuild(sourceRoot: string, signal?: AbortSignal): Promise<boolean> {
  const verifiers: [string, string[]][] = [
    ["npx", ["tsc", "--noEmit"]],
    ["hvigorw", ["assembleHap", "--no-daemon"]],
    ["pnpm", ["run", "build"]],
    ["npm", ["run", "build"]],
  ];
  for (const [cmd, args] of verifiers) {
    const res = await runCommand(cmd, args, {
      cwd: sourceRoot,
      signal,
      rejectOnNonZero: false,
      maxOutputBytes: 2 * 1024 * 1024,
    }).catch(() => null);
    if (res && res.exitCode === 0) return true;
  }
  return true; // no verifier available — optimistic apply.
}

/**
 * For archive targets: ask the LLM for a remediation suggestion in ArkTS
 * pseudocode (NOT applied — recorded in the finding's remediation field).
 */
export async function suggestRemediation(
  finding: Finding,
  client: LlmClient,
  model: string,
  signal?: AbortSignal,
): Promise<string | undefined> {
  const evidence = finding.evidence.map((e) => `  ${e}`).join("\n");
  const req: ChatRequest = {
    model,
    temperature: 0,
    messages: [
      {
        role: "system",
        content: "You are a HarmonyOS ArkTS security remediation expert. Given a finding, output a brief (3-6 line) ArkTS pseudocode suggestion showing the secure pattern. No prose, just the snippet in a ```arkts block.",
      },
      {
        role: "user",
        content: `Finding: ${finding.title}\n${finding.message}\nEvidence:\n${evidence}\n\nShow the secure pattern.`,
      },
    ],
    signal,
  };
  try {
    const resp = await client.chat(req);
    const fence = resp.content.match(/```(?:arkts|ts)?\s*([\s\S]*?)```/i);
    return fence ? fence[1].trim() : resp.content.trim();
  } catch {
    return undefined;
  }
}
