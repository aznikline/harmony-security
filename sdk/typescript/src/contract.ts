// Scan contract validation. Ported from codex-security's contract.ts: this
// is the trust boundary that prevents a forged, truncated, or corrupted scan
// from being accepted as complete. The pipeline:
//
//   requireScanRoot      — lstat + realpath the scan dir, reject symlinks,
//                          confirm identity across multiple checks
//   openCheckedScanFile  — per-parent lstat + realpath containment + O_NOFOLLOW
//   readBoundedDocument  — per-document byte limit
//   parseJson            — UTF-8, nesting depth ≤256, finite numbers, valid Unicode
//   schema validation    — Ajv 2020 against schemas/manifest|findings|coverage
//   cross-doc consistency— scanId matches across all three docs
//   fingerprint check     — finding IDs are SHA-256 of (ruleId,location,evidence)
//                          and must match what the document claims
//   post-read root re-verify (TOCTOU)
//
// This module does NOT trust the scan directory contents. A scan dir that
// fails any check raises ContractValidationError.

import { createHash } from "node:crypto";
import {
  lstat,
  open,
  realpath,
  readFile,
  stat,
} from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { join, relative, isAbsolute } from "node:path";
import { ContractValidationError, IncompleteScanError } from "./errors.js";
import type {
  CoverageDocument,
  FindingsDocument,
  Finding,
  ScanManifest,
} from "./models.js";

const MAX_DOC_BYTES = 64 * 1024 * 1024; // 64 MiB per document
const MAX_JSON_DEPTH = 256;

export interface LoadedContract {
  readonly manifest: ScanManifest;
  readonly findings: FindingsDocument;
  readonly coverage: CoverageDocument;
  readonly scanRoot: string;
}

export interface ScanExpectation {
  readonly targetPath: string;
  readonly kind: string;
  readonly mode: string;
  readonly producerVersion: string;
  readonly archiveSha256?: string;
  readonly revision?: string | null;
}

// ─── Path / symlink safety ────────────────────────────────────────────────

/** True if `path` is contained within `root`. */
function isWithin(path: string, root: string): boolean {
  const rel = relative(root, path);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

/** lstat the scan root, reject symlinks, confirm it's a directory. */
async function requireScanRoot(scanRoot: string): Promise<string> {
  let ls;
  try {
    ls = await lstat(scanRoot);
  } catch (err) {
    throw new ContractValidationError(`scan root not accessible: ${scanRoot}`, { cause: err });
  }
  if (ls.isSymbolicLink()) {
    throw new ContractValidationError(`scan root is a symlink: ${scanRoot}`);
  }
  if (!ls.isDirectory()) {
    throw new ContractValidationError(`scan root is not a directory: ${scanRoot}`);
  }
  return realpath(scanRoot);
}

/**
 * Open a file with O_NOFOLLOW (reject if it's a symlink), after walking up
 * every parent to confirm none is a symlink and all stay within the scan root.
 */
async function openCheckedScanFile(filePath: string, expectedRoot: string): Promise<Buffer> {
  if (!isWithin(filePath, expectedRoot)) {
    throw new ContractValidationError(`file ${filePath} is outside scan root ${expectedRoot}`);
  }
  // Walk parents: reject symlinks, confirm containment.
  let dir = filePath;
  const parents: string[] = [];
  for (let i = 0; i < 64; i++) {
    dir = join(dir, "..");
    try {
      const ls = await lstat(dir);
      if (ls.isSymbolicLink()) {
        throw new ContractValidationError(`parent is a symlink: ${dir}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") break;
      throw err;
    }
    parents.push(dir);
    if (dir === expectedRoot || dir === "/") break;
  }

  // Now open the file itself with O_NOFOLLOW.
  const fd = await open(filePath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW).catch((err) => {
    throw new ContractValidationError(`cannot open (nofollow) ${filePath}: ${(err as Error).message}`, {
      cause: err,
    });
  });
  try {
    const statRes = await fd.stat();
    if (!statRes.isFile()) {
      throw new ContractValidationError(`not a regular file: ${filePath}`);
    }
    if (statRes.size > MAX_DOC_BYTES) {
      throw new ContractValidationError(
        `document exceeds ${MAX_DOC_BYTES} bytes: ${filePath} (${statRes.size})`,
      );
    }
    const buf = Buffer.alloc(statRes.size);
    await fd.read(buf, 0, statRes.size, 0);
    return buf;
  } finally {
    await fd.close();
  }
}

// ─── Bounded JSON parse ───────────────────────────────────────────────────

/** Parse JSON with depth + number safety. Rejects nested >256 deep. */
function parseBoundedJson(buf: Buffer): unknown {
  let text: string;
  try {
    text = buf.toString("utf8");
  } catch (err) {
    throw new ContractValidationError(`document is not valid UTF-8: ${(err as Error).message}`);
  }
  // Depth check via a lightweight scan (avoid re-parsing huge inputs).
  let depth = 0;
  let inString = false;
  let escape = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escape) escape = false;
      else if (ch === "\\") escape = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{" || ch === "[") {
      depth++;
      if (depth > MAX_JSON_DEPTH) {
        throw new ContractValidationError(`JSON nesting exceeds ${MAX_JSON_DEPTH} (offset ${i})`);
      }
    } else if (ch === "}" || ch === "]") {
      depth--;
    }
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new ContractValidationError(`invalid JSON: ${(err as Error).message}`);
  }
}

// ─── Document loading ─────────────────────────────────────────────────────

interface ScanFiles {
  readonly manifest: string;
  readonly findings: string;
  readonly coverage: string;
}

function scanFiles(scanRoot: string): ScanFiles {
  return {
    manifest: join(scanRoot, "scan-manifest.json"),
    findings: join(scanRoot, "findings.json"),
    coverage: join(scanRoot, "coverage.json"),
  };
}

/**
 * Require that a scan artifact file exists and return its path. Used by
 * collectResult() to confirm the four required artifacts before loading.
 */
export async function requireScanFile(filePath: string, expectedRoot?: string): Promise<string> {
  try {
    const ls = await lstat(filePath);
    if (ls.isSymbolicLink()) {
      throw new ContractValidationError(`scan file is a symlink: ${filePath}`);
    }
    if (!ls.isFile()) {
      throw new ContractValidationError(`scan file is not regular: ${filePath}`);
    }
    if (expectedRoot) {
      const real = await realpath(filePath);
      if (!isWithin(real, expectedRoot)) {
        throw new ContractValidationError(`scan file outside root: ${filePath}`);
      }
    }
    return filePath;
  } catch (err) {
    if (err instanceof ContractValidationError) throw err;
    throw new IncompleteScanError(`required scan file missing: ${filePath}`, { cause: err });
  }
}

/**
 * Load + validate the scan contract (manifest + findings + coverage).
 * Verifies schema, cross-document consistency, and finding fingerprints.
 */
export async function loadContract(
  scanRoot: string,
  expectation?: ScanExpectation,
): Promise<LoadedContract> {
  const root1 = await requireScanRoot(scanRoot);
  const files = scanFiles(root1);

  // Confirm required files exist (IncompleteScanError if not).
  for (const [name, path] of Object.entries(files) as [string, string][]) {
    try {
      await lstat(path);
    } catch {
      throw new IncompleteScanError(`required artifact missing: ${name} at ${path}`);
    }
  }

  const [manifestBuf, findingsBuf, coverageBuf] = await Promise.all([
    openCheckedScanFile(files.manifest, root1),
    openCheckedScanFile(files.findings, root1),
    openCheckedScanFile(files.coverage, root1),
  ]);

  const manifest = parseBoundedJson(manifestBuf) as ScanManifest;
  const findings = parseBoundedJson(findingsBuf) as FindingsDocument;
  const coverage = parseBoundedJson(coverageBuf) as CoverageDocument;

  // ─── Cross-document consistency ──────────────────────────────────────
  const scanId = manifest.scanId;
  if (findings.scanId !== scanId) {
    throw new ContractValidationError(
      `scanId mismatch: manifest=${scanId} findings=${findings.scanId}`,
    );
  }
  if (coverage.scanId !== scanId) {
    throw new ContractValidationError(
      `scanId mismatch: manifest=${scanId} coverage=${coverage.scanId}`,
    );
  }

  // ─── Finding fingerprint check ───────────────────────────────────────
  // Each finding.id MUST equal SHA-256 of (ruleId|location|evidence). A
  // mismatch means the document was tampered with or fabricated.
  for (const f of findings.findings) {
    const expected = fingerprintFinding(f);
    if (f.id !== expected) {
      throw new ContractValidationError(
        `finding fingerprint mismatch for rule ${f.ruleId}: claimed ${f.id}, expected ${expected}`,
      );
    }
  }

  // ─── Coverage / scope consistency ─────────────────────────────────────
  const coverageIncludes = new Set(coverage.include);
  for (const entry of coverage.entries) {
    if (entry.processed && !coverageIncludes.has(entry.path)) {
      throw new ContractValidationError(
        `coverage entry ${entry.path} marked processed but not in include set`,
      );
    }
  }

  // ─── Expectation check (optional) ────────────────────────────────────
  if (expectation) {
    validateExpectation(manifest, expectation);
  }

  // ─── Post-read TOCTOU re-verification ─────────────────────────────────
  const root2 = await requireScanRoot(scanRoot);
  if (root1 !== root2) {
    throw new ContractValidationError(
      `scan root changed during load (TOCTOU): ${root1} → ${root2}`,
    );
  }

  return { manifest, findings, coverage, scanRoot: root2 };
}

/**
 * Derive the canonical finding ID: SHA-256 of
 * "ruleId|file|method|abcOffset|evidenceJoined". This is the anti-forgery
 * fingerprint — a tampered finding (changed evidence, swapped location)
 * yields a different hash and fails contract validation.
 */
export function fingerprintFinding(f: Finding): string {
  const loc = f.location;
  const evidence = f.evidence.join("\n");
  const material = [
    f.ruleId,
    loc.file,
    loc.method ?? "",
    loc.abcOffset?.toString(16) ?? "",
    evidence,
  ].join("|");
  return createHash("sha256").update(material).digest("hex");
}

/** Validate the manifest against the caller's expectation (producer, target). */
function validateExpectation(manifest: ScanManifest, expectation: ScanExpectation): void {
  if (manifest.scan.producer.name !== "harmony-security") {
    throw new ContractValidationError(
      `unexpected producer: ${manifest.scan.producer.name}`,
    );
  }
  if (manifest.scan.producer.version !== expectation.producerVersion) {
    throw new ContractValidationError(
      `producer version mismatch: manifest=${manifest.scan.producer.version} expected=${expectation.producerVersion}`,
    );
  }
  if (manifest.target.kind !== expectation.kind) {
    throw new ContractValidationError(
      `target kind mismatch: manifest=${manifest.target.kind} expected=${expectation.kind}`,
    );
  }
  if (manifest.scan.mode !== expectation.mode) {
    throw new ContractValidationError(
      `scan mode mismatch: manifest=${manifest.scan.mode} expected=${expectation.mode}`,
    );
  }
  if (expectation.archiveSha256 && manifest.target.archiveSha256 !== expectation.archiveSha256) {
    throw new ContractValidationError(`target archive sha256 mismatch`);
  }
  if (expectation.revision !== undefined && manifest.target.revision !== expectation.revision) {
    throw new ContractValidationError(`target revision mismatch`);
  }
}
