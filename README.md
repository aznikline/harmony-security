# harmony-security

A CLI and TypeScript SDK for **finding, validating, and fixing security vulnerabilities** in [HarmonyOS NEXT](https://www.harmonyos.com/) applications (ArkTS / ArkBytecode `.abc`).

`harmony-security` is an **orchestrator**, not a static analyzer. It drives the [harmonyos-reverse-skill](https://github.com/aznikline/harmonyos-reverse-skill) decompile pipeline, runs a deterministic rule engine over the artifacts, and uses an LLM to verify candidates and generate/apply patches — mirroring the architecture of OpenAI's `codex-security` but specialized for HarmonyOS.

## What it does

```
scan <hap|app|abc|ets-dir>
  │
  ├─ decompile pipeline (abcde + dayu)   → structured artifacts
  ├─ rule engine (6 rule families)        → candidate findings w/ evidence
  ├─ LLM verify (optional)               → confirm / false-positive / needs-runtime
  ├─ LLM patch (source targets)          → unified diff → git apply → build check → rollback
  └─ contract validation                  → manifest / findings / coverage / SARIF
```

| Rule family | Examples |
|---|---|
| `HMOS-CRYPTO-*` | hardcoded keys/IVs, ECB, weak hashes for signing, missing HMAC |
| `HMOS-WEBVIEW-*` | `runJavaScript` with untrusted input, sensitive jsBridge methods |
| `HMOS-PERMS-*` | dangerous permissions, over-privilege vs. declared abilities |
| `HMOS-STOR-*` | sensitive data in preferences/files, secrets in logs |
| `HMOS-NET-*` | plaintext HTTP, TLS verification disabled, missing pinning |
| `HMOS-INTENT-*` | exported abilities without permission guards, implicit intents w/ secrets |

## Quick start

### Prerequisites

- Node.js ≥ 22.13 (24.x / 26.x supported)
- The harmonyos toolchain: [abcde](https://github.com/Yricky/abcde) + [dayu](https://github.com/hx1997/dayu), built under one root (default `/Users/wizout/op/reverse`)
- (Optional, for LLM verify/patch) an OpenAI-compatible API key

### Install + scan

```bash
npm install @wizout/harmony-security

# rule-only mode (no LLM, no patches) — fastest
npx harmony-security scan app.hap --no-llm

# full mode: rule engine + LLM verify + patch (source targets)
export HARMONY_SECURITY_LLM_KEY=...
npx harmony-security scan app.hap --model gpt-5 --effort high

# scan a source directory (white-box; patches applied to the tree)
npx harmony-security scan ./my-arkts-project --failure-severity high
```

### SDK

```ts
import { HarmonySecurity } from "@wizout/harmony-security";

const security = new HarmonySecurity({ model: "gpt-5" });
const result = await security.run("app.hap", {
  target: "app.hap",
  mode: "standard",
  auth: "auto",
  onProgress: (phase, detail) => console.log(`[${phase}] ${detail}`),
});

console.log(result.reportPath);   // .../report.md
console.log(result.sarifPath);    // .../exports/results.sarif
await security.close();
```

## Commands

```
scan <path>          Scan a .hap/.app/.abc or source directory.
preflight <path>    Dry-run: validate target + auth without scanning.
validate <scan-dir> Re-run contract validation on an existing scan dir.
info                Show toolchain + version metadata.
login / logout      Configure ambient LLM auth.
completions <shell> Emit shell completions (bash/zsh).
```

## Environment

| Variable | Purpose |
|---|---|
| `HARMONY_SECURITY_LLM_KEY` / `OPENAI_API_KEY` / `CODEX_API_KEY` | LLM API key (held in-memory only, never persisted) |
| `HARMONY_SECURITY_STATE_DIR` | Override the scan state directory |
| `HARMONYOS_TOOLCHAIN_ROOT` | Override the abcde/dayu toolchain root |
| `HARMONYOS_SKILL_ROOT` | Override the harmonyos-reverse-skill repo root |

## Output contract

Each scan writes to a private scan directory:

```
<scan-dir>/
├── scan-manifest.json   # target, mode, producer, toolchain
├── findings.json         # confirmed + false-positive findings (SHA-256 fingerprinted)
├── coverage.json         # which files were processed
├── report.md             # human-readable report
├── exports/results.sarif # SARIF 2.1.0 (CI/IDE consumable)
├── decompile/            # pipeline artifacts
└── patches/*.diff        # applied patches (source targets)
```

Findings are SHA-256 fingerprinted over `(ruleId, location, evidence)`. The contract validator refuses any scan whose fingerprints don't match — a tampered or fabricated scan cannot be accepted as complete.

## Security model

Read [`SECURITY.md`](./SECURITY.md). In short:

- The tool runs under your local OS account. Scan **trusted** packages/repositories only.
- It does **not** provide OS-level isolation between tasks/repos sharing an account. Use the container runtime or separate accounts for isolation.
- `trusted-executable` resolves toolchain binaries by **filesystem location**, not cryptographic signatures — it guards against PATH injection from within a scanned tree, not against a hostile writable trusted directory.
- LLM output is treated as advisory; it never crosses a trust boundary unverified (rules + contract validation gate every finding).

## Honest limitations

- **No mature jadx-equivalent for ArkBytecode.** dayu is a partial decompiler; pcode may contain `goto`/pseudo-functions. Verify decompile output against abcde disassembly.
- **`ark_disasm` not bundled.** dayu pcode decompile needs a Panda Assembly (`.pa`) file from `ark_disasm`; without it, the pipeline falls back to abcde disassembly + string-sweep (still high-signal for crypto/endpoints).
- **Phase 5 (dynamic) is manual.** `hdc`/`hilog` confirmation is out of scope for automated scans.
- **Patches are applied to source targets only.** Binary (`.hap`/`.abc`) targets receive remediation **suggestions**, never auto-modification.

## License

Apache-2.0. This package only invokes (via CLI) [abcde](https://github.com/Yricky/abcde) (Apache-2.0) and [dayu](https://github.com/hx1997/dayu) (AGPL-3.0) — those are not bundled or redistributed. Build them per the [harmonyos-reverse-skill setup guide](https://github.com/aznikline/harmonyos-reverse-skill) and respect their licenses.
