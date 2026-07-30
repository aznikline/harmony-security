# Security Policy

## Reporting a vulnerability

Report security vulnerabilities **privately** — do **not** open a public GitHub issue for unpatched vulnerabilities, exploits, credentials, sensitive scan results, or proofs of concept.

Open an issue only for ordinary bugs, documentation, and feature requests.

## Threat model & boundaries

`harmony-security` runs under your local operating-system account and scans HarmonyOS packages (`.hap`/`.app`/`.abc`) and ArkTS source directories. It is an **orchestrator**: it drives the abcde/dayu decompile toolchain, runs a deterministic rule engine, optionally calls an LLM to verify candidates and generate patches, and validates a scan contract.

**It does not isolate users, tasks, repositories, or scan jobs sharing the same OS account.** A valid security issue must cross a boundary the product actually provides.

### In scope

- Unauthorized exfiltration of credentials, private source, or scan results.
- Model/remote input bypassing effective permissions or enforced restrictions.
- Unauthorized scans, file writes, patches, or network requests.
- **Path traversal, symlink, archive, or file-replacement races writing outside approved paths.**
- Forged or incorrectly scoped scans accepted as complete (contract validation bypass).
- Compromised packages, dependencies, or release processes.
- Resource exhaustion hitting a supported service or CI process.

### Typically out of scope

- Normal Git operations (hooks, filters, credential helpers, executables on `PATH`).
- Attacks requiring prior compromise of your trusted repo, OS account, or harmony-security state.
- Issues from intentionally selecting malicious plugins, skill overrides, or toolchain roots.
- Inter-process access between processes sharing the same OS account.
- **Prompt injection or LLM output issues that don't cross a real boundary.** The LLM is advisory; rules and contract validation gate every finding.
- Dependency advisories or theoretical attacks without reproducible impact.
- Vulnerabilities in third-party packages being scanned (report to that project's policy).

### What to include in a report

- Affected component and version (`harmony-security --version`, commit).
- Platform, auth mode, scan mode, and target type.
- The attacker's starting permissions and the boundary crossed.
- Minimal reproduction steps.
- Expected vs. actual behavior and impact.
- Sanitized logs — remove all live credentials and private data unless explicitly authorized to share.

## Trusted executable

Toolchain binaries (abcde, dayu, git, python) are resolved via `trusted-executable.ts`. Trust is **filesystem-location-based**: an executable is trusted only if its symlink-resolved real path lies outside the scan target's "protected root". There is **no cryptographic verification** (no signatures, no hashes). This guards against PATH injection from within a scanned tree (e.g. a malicious `.hap` shipping a `python3`) but does not protect against a hostile writable trusted directory.

## LLM credentials

LLM API keys are read from the environment at scan time and held in-memory only. They are **never** persisted to disk, **never** passed on the command line (argv is visible in process listings), and **never** logged (the `redactKey` helper masks them). "Logging out" drops a marker file that disables ambient env-key import on shared machines.

## Scan contract integrity

Every scan's `findings.json` entries are SHA-256 fingerprinted over `(ruleId, location, evidence)`. The contract validator (`contract.ts`) refuses any scan whose fingerprints don't match, whose manifest/findings/coverage `scanId`s disagree, or whose files contain symlinks, path traversal, or control characters. A tampered, truncated, or fabricated scan cannot be accepted as complete.
