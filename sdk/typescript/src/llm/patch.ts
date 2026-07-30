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
import {
  checkpointTree,
  applyWithCascade,
  rollbackPatch,
  verifyBuild as safeVerifyBuild,
  patchCommitId,
} from "./patch-safety.js";
import type { Checkpoint } from "./patch-safety.js";

export interface PatchOptions {
  readonly client: LlmClient;
  readonly model: string;
  readonly sourceRoot: string;
  readonly patchesDir: string;
  readonly signal?: AbortSignal;
  /** Optional re-run for the FAIL_TO_PASS gate (source targets with a build
   *  pipeline that produces fresh .abc). When absent, the gate is skipped with
   *  a documented reason — never silently accepted. */
  readonly reRun?: () => Promise<readonly import("../rules/types.js").FindingCandidate[]>;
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

  // ── Checkpoint the tree BEFORE touching it. ───────────────────────────
  // If the tree is dirty, snapshot uncommitted work so a failed patch never
  // discards the user's changes. Refuses to proceed if it cannot snapshot.
  let checkpoint: Checkpoint;
  try {
    checkpoint = await checkpointTree(options.sourceRoot, options.signal);
  } catch (err) {
    return {
      findingId: finding.id,
      applied: false,
      patchPath,
      reason: `pre-patch checkpoint failed: ${(err as Error).message}`,
      rolledBack: false,
    };
  }

  // ── Apply with a drift cascade. ───────────────────────────────────────
  const outcome = await applyWithCascade(options.sourceRoot, patchPath, options.signal);
  if (!outcome.applied) {
    return {
      findingId: finding.id,
      applied: false,
      patchPath,
      reason: `apply failed (${outcome.method}): ${outcome.reason}`,
      rolledBack: false,
    };
  }

  // Track which files the patch touched, for precise rollback.
  const touchedFiles = diffTouchedFiles(diff);

  // ── Verify build. Refuses (applied=false) when no verifier is available ─
  // rather than optimistically accepting — a security tool must not ship an
  // unverified patch labeled "build verified".
  const verified = await safeVerifyBuild({
    sourceRoot: options.sourceRoot,
    signal: options.signal,
  }).catch(() => false);
  if (!verified) {
    await rollbackPatch(options.sourceRoot, checkpoint, touchedFiles, options.signal);
    const { anyVerifierPresent } = await import("./patch-safety.js");
    const present = anyVerifierPresent(options.sourceRoot);
    const reason = present
      ? "post-patch build verification failed; rolled back"
      : "no build verifier available (tsc/hvigorw/pnpm/npm); patch rejected, rolled back";
    return {
      findingId: finding.id,
      applied: false,
      patchPath,
      reason,
      rolledBack: true,
    };
  }

  // ── FAIL_TO_PASS gate: re-run the rule, confirm the finding is gone. ────
  // Skipped (with reason) when no re-run is available — a security tool must
  // not label an unverifiable patch as verified. Only runs for source targets
  // where a re-run producing fresh .abc can be injected.
  const { failToPassGate } = await import("./fail-to-pass.js");
  const gate = await failToPassGate({
    finding,
    reRun: options.reRun,
    signal: options.signal,
  });
  if (!gate.passed) {
    await rollbackPatch(options.sourceRoot, checkpoint, touchedFiles, options.signal);
    return {
      findingId: finding.id,
      applied: false,
      patchPath,
      reason: `FAIL_TO_PASS ${gate.outcome}: ${gate.reason}`,
      rolledBack: true,
    };
  }

  // ── Commit the patch so rollback can be per-patch, not bare-restore. ────
  await runCommand(
    "git",
    ["-C", options.sourceRoot, "add", "--", ...touchedFiles],
    { signal: options.signal, rejectOnNonZero: false },
  ).catch(() => {});
  await runCommand(
    "git",
    ["-C", options.sourceRoot, "commit", "-m", patchCommitId(finding.id), "--", ...touchedFiles],
    { signal: options.signal, rejectOnNonZero: false },
  ).catch(() => {});

  return {
    findingId: finding.id,
    applied: true,
    patchPath,
    reason: `patch applied (${outcome.method}), build verified, ${gate.outcome}`,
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
 * Parse a unified diff and return the set of files it touches (b/ paths,
 * normalized to forward-slash, relative to repo root).
 */
function diffTouchedFiles(diff: string): string[] {
  const files = new Set<string>();
  for (const line of diff.split("\n")) {
    // +++ b/path/to/file
    const m = line.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
    if (m && m[1] !== "/dev/null") {
      files.add(m[1].replace(/\\/g, "/"));
    }
  }
  return [...files];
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
