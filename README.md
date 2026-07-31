# harmony-security

> A security scanner for HarmonyOS NEXT — finds, validates, and fixes vulnerabilities in ArkTS / ArkBytecode apps.

[![CI](https://github.com/aznikline/harmony-security/actions/workflows/ci.yml/badge.svg)](https://github.com/aznikline/harmony-security/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@wizout/harmony-security.svg)](https://www.npmjs.com/package/@wizout/harmony-security)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

English | [简体中文](./README.zh-CN.md)

A CLI and TypeScript SDK for **finding, validating, and fixing security vulnerabilities** in [HarmonyOS NEXT](https://www.harmonyos.com/) applications (ArkTS / ArkBytecode `.abc`).

`harmony-security` is an **orchestrator**: it drives the [harmonyos-reverse-skill](https://github.com/aznikline/harmonyos-reverse-skill) decompile pipeline, runs a deterministic rule engine over the artifacts, optionally uses an LLM to verify candidates and generate/apply patches, and validates a scan contract — producing SARIF for CI/IDE consumption. It specializes the orchestrator pattern for HarmonyOS, where no mature jadx-equivalent exists and general LLMs have weak ArkBytecode knowledge — so deterministic rules carry the high-confidence findings and the LLM only suppresses false positives and writes patches.

> For **old AOSP-based HarmonyOS** (Java/Kotlin → DEX, API < 10), use an Android tool (jadx) instead — the ArkBytecode tooling here doesn't apply.

---

## How it works

```
scan <hap|app|abc|ets-dir>
  │
  ├─ decompile pipeline (abcde + dayu)        → structured artifacts
  │   ├─ fingerprint        — abc vs dex routing, encrypted-ABC gate
  │   ├─ unpack             — module.json, ets/*.abc, libs/*.so
  │   ├─ string-sweep       — URLs / crypto / auth / JSON markers
  │   ├─ dump-classes       — class enumeration
  │   ├─ xref (v0.2)        — sink caller cross-reference (source→sink evidence)
  │   └─ abc-inspect (v0.2) — PANDA magic + version + structural validity
  ├─ rule engine (6 families)                → candidate findings w/ evidence
  ├─ LLM verify (optional)                  → confirm / false-positive / needs-runtime
  ├─ LLM patch (source targets)             → diff → git apply → build check → FAIL_TO_PASS → rollback
  └─ contract validation                     → manifest / findings / coverage / SARIF
```

### Rule families

| Family | Detects |
|---|---|
| `HMOS-CRYPTO-*` | hardcoded keys/IVs, ECB, weak hashes for signing, missing HMAC |
| `HMOS-WEBVIEW-*` | `runJavaScript` with untrusted input, sensitive jsBridge methods |
| `HMOS-PERMS-*` | dangerous permissions, over-privilege vs. declared abilities |
| `HMOS-STOR-*` | sensitive data in preferences/files, secrets in logs |
| `HMOS-NET-*` | plaintext HTTP, TLS verification disabled, missing pinning |
| `HMOS-INTENT-*` | exported abilities without permission guards, implicit intents w/ secrets |

Rules are deterministic and operate over the decompile artifacts (classes, method pcode, string hits, xref callers). The webview rule is **flow-aware**: it uses xref to confirm a sink has a real caller (`callarg*`/`callthis*`), downgrading to medium confidence when only a `definefunc` reference is found — a lightweight source→sink check without a full taint layer.

---

## Quick start

### Prerequisites

- **Node.js** ≥ 22.13 (24.x / 26.x supported)
- **Python** ≥ 3.10 (for dayu)
- **JDK 17** (for abcde)
- The harmonyos toolchain: [abcde](https://github.com/Yricky/abcde) + [dayu](https://github.com/hx1997/dayu), built under one root
- (Optional) `ark_disasm` from the OpenHarmony SDK — enables dayu pcode decompile and xref over Panda Assembly
- (Optional, for LLM verify/patch) an API key for any OpenAI-compatible Chat Completions endpoint

#### Build the toolchain once

```bash
export TOOLCHAIN_ROOT=~/harmonyos-tools
mkdir -p "$TOOLCHAIN_ROOT" && cd "$TOOLCHAIN_ROOT"

# JDK 17 (abcde requires 17+)
brew install openjdk@17
export JAVA_HOME=/opt/homebrew/opt/openjdk@17   # adjust for your platform

# abcde — ArkBytecode disassembler/decompiler + HAP browser (Kotlin/JVM)
git clone --depth 1 https://github.com/Yricky/abcde.git
cd abcde && ./gradlew :abcdecoder:packageReleaseUberJarForCurrentOS --no-daemon && cd ..

# dayu — ArkBytecode parser/decompiler (Python)
git clone --depth 1 https://github.com/hx1997/dayu.git
python3 -m venv .venv && .venv/bin/pip install -r dayu/requirements.txt
```

See the [harmonyos-reverse-skill setup guide](https://github.com/aznikline/harmonyos-reverse-skill) for `ark_disasm`, `hdc`, and platform notes.

### Install + scan

```bash
npm install @wizout/harmony-security

# rule-only mode (no LLM, no patches) — fastest, fully offline
npx harmony-security scan app.hap --no-llm

# full mode: rule engine + LLM verify + patch (source targets)
export HARMONY_SECURITY_LLM_KEY=...        # your provider's API key
export HARMONY_SECURITY_LLM_BASE=https://your-provider.example.com/v1
npx harmony-security scan app.hap --model your-model --effort high

# scan a source directory (white-box; patches applied to the tree)
npx harmony-security scan ./my-arkts-project --failure-severity high
```

Point the SDK at your toolchain (auto-detected if under the default root):

```bash
export HARMONYOS_TOOLCHAIN_ROOT=~/harmonyos-tools
```

### TypeScript SDK

```ts
import { HarmonySecurity } from "@wizout/harmony-security";

const security = new HarmonySecurity({
  model: "your-model",          // empty/omitted + no key → rule-only mode
});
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

---

## Commands

```
scan <path>                     Scan a .hap/.app/.abc or source directory.
preflight <path>                Dry-run: validate target + auth without scanning.
validate <scan-dir>             Re-run contract validation on an existing scan dir.
scans list                      List recent scans (from persistent state).
scans show <scan-id>            Show a scan summary by scan-id.
findings show <id>              Show a finding by its fingerprint id.
findings dismiss <id> [reason]  Persistently dismiss a finding (skips LLM on re-scan).
findings undismiss <id>         Undo a dismissal.
findings list                   List dismissed findings.
info                            Show toolchain + version metadata.
login / logout                  Configure ambient LLM auth.
completions <shell>             Emit shell completions (bash/zsh).
```

### Triaging false positives

The dismiss flow is persistent and cross-scan: a dismissed finding (by its
SHA-256 fingerprint) is skipped on every subsequent scan — no LLM cost, no
re-reporting in CI. User dismissals surface in SARIF with suppression status
`accepted` (human-confirmed), distinct from LLM-judged false-positives which
are `underReview` (model-derived, must not auto-dismiss a real vuln).

```
harmony-security scan app.hap --no-llm
harmony-security scans list                         # find the scan-id
harmony-security scans show <scan-id>               # see severity breakdown
harmony-security findings show <finding-id>         # inspect before dismissing
harmony-security findings dismiss <finding-id> "doc URL, not a real key"
# next scan: this finding is auto-suppressed, no LLM call
```

### Scan options

| Flag | Purpose |
|---|---|
| `--model <id>` | LLM model for verify + patch (set to your provider's model) |
| `--effort <level>` | Reasoning effort: low \| medium \| high |
| `--auth <mode>` | auto \| api-key \| none |
| `--mode <scan-mode>` | standard \| deep |
| `--no-llm` | Rule-only mode (skip LLM verify/patch) |
| `--output-dir <path>` | Override scan output directory (default: `~/.harmony-security/state/scans/…`, persistent) |
| `--max-cost-usd <n>` | LLM cost ceiling |
| `--failure-severity <s>` | Fail the scan at/below: critical \| high \| medium \| low |
| `--archive-existing` | Archive existing output dir contents |

### Environment

| Variable | Purpose |
|---|---|
| `HARMONY_SECURITY_LLM_KEY` (preferred) — or `OPENAI_API_KEY` (compat) | LLM API key (held in-memory only, never persisted) |
| `HARMONY_SECURITY_LLM_BASE` | LLM base URL (your provider's OpenAI-compatible endpoint) |
| `HARMONY_SECURITY_STATE_DIR` | Override the scan state directory |
| `HARMONYOS_TOOLCHAIN_ROOT` | Override the abcde/dayu toolchain root |
| `HARMONYOS_SKILL_ROOT` | Override the harmonyos-reverse-skill repo root |
| `HARMONY_SECURITY_TRUST_SKILL_DEV` | Skip skill-script integrity checks (local dev only) |

---

## Output contract

Each scan writes to a private scan directory:

```
<scan-dir>/
├── scan-manifest.json   # target, mode, producer, toolchain
├── findings.json        # confirmed + false-positive findings (SHA-256 fingerprinted)
├── coverage.json        # which files were processed
├── report.md            # human-readable report
├── exports/results.sarif # SARIF 2.1.0 (CI/IDE consumable)
├── decompile/           # pipeline artifacts
├── triage/triage-cache.json # LLM verdict cache (fingerprint-keyed)
└── patches/*.diff       # applied patches (source targets)
```

**Findings are SHA-256 fingerprinted** over `(ruleId, location, evidence)`. The contract validator refuses any scan whose fingerprints don't match, whose `scanId`s disagree across documents, or whose files contain symlinks/path-traversal — a tampered, truncated, or fabricated scan cannot be accepted as complete.

SARIF output carries stable `primaryLocationLineHash` fingerprints (so GitHub Code Scanning dedups across runs), populated `fixes` (from applied patches), rule `properties` (security-severity, precision, tags), and `suppressions` for LLM false-positive verdicts (marked `underReview`, **not** `accepted` — an LLM verdict is not a human dismissal).

---

## Patch safety

Patches are applied to **source targets only** (`.ets`). The apply pipeline is defense-in-depth:

1. **Checkpoint** the working tree before touching it (`git stash create+store`) — a failed patch never discards your uncommitted work.
2. **Drift cascade** apply: clean → `--3way --recount` → already-applied no-op → `old_str` uniqueness guard.
3. **Build verification** — rejects the patch when no project verifier (tsc/hvigorw/pnpm/npm) is available, rather than optimistically accepting.
4. **FAIL_TO_PASS gate** — re-runs the originating rule to confirm the finding is gone and no new same-rule finding was introduced. Skips honestly (with a reason) when a source→bytecode re-run isn't available.
5. **Per-patch rollback** — touches only the patched files, never bare `git restore .`.

Binary (`.hap`/`.abc`) targets receive **remediation suggestions** in ArkTS pseudocode — never auto-modification (the contract forbids patching binaries).

---

## Security model

Read [`SECURITY.md`](./SECURITY.md). In short:

- The tool runs under your local OS account. Scan **trusted** packages/repositories only.
- It does **not** provide OS-level isolation between tasks/repos sharing an account. Use the [container runtime](./docker/) or separate accounts for isolation.
- `trusted-executable` resolves toolchain binaries by **filesystem location**, not cryptographic signatures — it guards against PATH injection from within a scanned tree, not against a hostile writable trusted directory.
- **Skill-script integrity**: the harmonyos-reverse-skill scripts are pinned by a SHA-256 manifest and verified before each spawn, so a tampered script cannot forge decompile output that feeds the rules. (`HARMONY_SECURITY_TRUST_SKILL_DEV=1` skips this for local development.)
- LLM credentials are held in-memory only — never persisted to disk, never passed on argv, never logged.
- LLM output is advisory; rules + contract validation gate every finding.

---

## Honest limitations

- **No mature jadx-equivalent for ArkBytecode.** dayu is a partial decompiler; pcode may contain `goto`/pseudo-functions. Verify decompile output against abcde disassembly.
- **`ark_disasm` not bundled.** dayu pcode decompile and xref need a Panda Assembly (`.pa`) file from `ark_disasm`; without it, the pipeline falls back to abcde disassembly + string-sweep (still high-signal for crypto/endpoints).
- **Encrypted ABC.** AppGallery code-protected `.abc` (PANDA magic mismatch) is detected at Phase 0 and blocked — abcde/dayu cannot parse it. Obtain a non-AppGallery / OpenHarmony build, or dump from device memory. **AppGallery review does NOT check for the vulnerabilities this tool finds** — encrypted distribution and code security are separate concerns.
- **Rule engine reads strings, not execution paths.** A constant like `"aes-128-ecb"` in a capabilities JSON triggers `HMOS-CRYPTO-002`, but the app may never actually construct that cipher. The engine reports what the code *references*, not necessarily what it *executes*. Cross-validate with .pa + xref.
- **Mixed-architecture blind spots.** Apps using Cangjie, React Native, or Flutter place business logic in native `.so` files, invisible to ABC analysis. The tool only sees the ArkTS / ArkBytecode layer — and some large apps (e.g. Ctrip) have <10% of their security-relevant code in ABC.
- **xref is textual grep, not dataflow.** The cross-reference pass is `grep` on Panda Assembly — it finds call sites but does not track taint propagation. Source→sink chains are approximate, not proven.
- **Dynamic analysis is manual.** `hdc`/`hilog` confirmation is out of scope for automated scans.

---

## Real-world case study: Ctrip (携程) HAP

To demonstrate what the tool can and cannot do, we analyzed **Ctrip V8.94.4** — a 215 MB travel app HAP with hybrid architecture (ArkTS + Cangjie + React Native + Flutter).

### Target profile

| Property | Value |
|----------|-------|
| Bundle | `com.ctrip.harmonynext` |
| Build mode | `debug` (code protection **disabled**) |
| ABC size | 50 MB (1 file: `ets/modules.abc`) |
| Native code | 183 `.so` files (arm64-v8a) |
| Frameworks | Cangjie std libs, React Native (`librnoh_*.so`), Flutter (`libflutter.so`) |
| Source map | 9 MB `ets/sourceMaps.map` (debug build) |
| ARC version | `ark12.0.6.0` |

### What was found

#### With string-sweep only (no `.pa`)

| Rule | Finding | Verdict |
|------|---------|---------|
| `HMOS-CRYPTO-001` | Hardcoded sensitive params in miniProgram URL | ⚠️ Partial — `token=null` suggests values are empty placeholders |
| `HMOS-CRYPTO-002` | ECB cipher mode string in constant pool | ⚠️ False-positive likely — it's a capabilities dictionary, not a construction site |
| `HMOS-CRYPTO-003` | Weak hash algorithm listing | ⚠️ Same — algorithm enumeration, not actual usage |

#### With `.pa` + xref (after `ark_disasm` decompile)

| Sink category | Call sites | What it means |
|---------------|-----------|---------------|
| `runJavaScript` | 10 | WebView JS injection surface — some calls pass dynamic strings |
| `loadUrl` | 189 | URL loading — most are legitimate page loads; risk if any accept untrusted input |
| `httpRequest` / `fetch` | 32,302 | Network calls — vast majority are normal business traffic, not vulnerabilities |
| `.encrypt` / `.decrypt` / `.sign` | 762 | Cryptographic operations — candidates for key-management review |
| `writeFileSync` / `openFile` | 254 | File I/O — check for sensitive data in world-readable paths |
| `startAbility` / `want` | 222 | Intent launches — validate exported abilities and implicit intent handling |

### Architecture breakdown

```
Total HAP size:  215 MB
  ├─ Native .so (Cangjie/RN/Flutter):  ~160 MB  ← invisible to ABC analysis
  ├─ ets/modules.abc:                   50 MB   ← what this tool can analyze
  ├─ resources/assets:                  ~4 MB
  └─ module.json + metadata:           ~1 MB
```

**Estimated business logic distribution:**

| Layer | Share | Analyzable? |
|-------|-------|------------|
| ArkTS (ABC) | ~5–10% | ✅ — string-sweep, dump-classes, xref |
| Cangjie (native .so) | ~20% | ❌ — closed native code |
| React Native (JS bundle in .so) | ~40% | ❌ — compiled into Hermes bytecode in `.so` |
| Flutter (Dart AOT in .so) | ~30% | ❌ — Dart AOT in `.so` |

### Key takeaways

1. **The tool works end-to-end.** It unpacks, decompiles, runs rules, and produces SARIF. The 3 findings from string-sweep are real strings in the constant pool — whether they are vulnerabilities depends on how the code uses them.

2. **Without `ark_disasm`, sensitivity is low.** String-sweep alone misses all cross-reference data. With `.pa`, the tool finds hundreds of sink call sites that point to *where* to look — but they need human triage.

3. **Pure ArkTS apps are the sweet spot.** A Hello World or mid-size ArkTS-only app will produce much higher signal-to-noise. The tool's full potential is realized when the target is **OpenHarmony / third-party HAP with ArkTS-only code and debug symbols**.

4. **AppGallery code-protected builds are invisible.** This is a platform constraint, not a tool limitation. If the `.abc` is encrypted at the kernel level, no user-space tool can read it — including this one.

5. **Passing AppGallery review ≠ secure.** AppGallery checks for malware and privacy compliance, not for hardcoded keys, weak crypto, WebView injection surfaces, or insecure intent handling. Those are exactly what this tool detects.

---

## Containerized scans

A non-root, non-interactive container is provided for CI/isolation:

```bash
# mount your .hap at /input (read-only), read results from ./output
HARMONY_SECURITY_LLM_KEY=... docker compose run --rm scan scan /input/app.hap --no-llm
```

See [`docker/compose.yaml`](./docker/compose.yaml). The image runs as uid 10001, disables git credential prompts, and scopes writes to `/output`.

---

## Development

```bash
cd sdk/typescript
pnpm install
pnpm lint          # tsc --noEmit
pnpm build
pnpm test         # bun test, 69 tests
pnpm test:package # build + npm pack + import smoke

# regenerate the skill-script hash manifest after updating the skill
node scripts/generate-skill-hashes.mjs /path/to/harmonyos-reverse-skill
```

The real-skill integration tests run only when `HARMONYOS_SKILL_ROOT` points at a local skill checkout; on CI they are skipped (the pinned manifest is developer-local).

---

## Roadmap

**Done**
- Orchestrator core: targets, runtime, contract, SARIF, 6 rule families
- Patch safety: checkpoint, drift cascade, build verify, FAIL_TO_PASS
- LLM verify: triage cache, 4-bucket verdicts, structured output
- v0.2 skill integration: encrypted-ABC gate, xref, abc-inspect
- Release provenance: npm provenance, SBOM, build attestation
- Cross-scan triage persistence (`<stateDir>/triage-cache.json`) + user dismissals
- Scan history: `scans list/show`, `findings show` over the persistent store
- `--output-dir` honored; scanId collisions fixed (repeated scans don't clobber)

**Planned (Tier 2)**
- Rule-as-data DSL (rules as loadable YAML, not compiled TS)
- Lightweight intra-method dataflow + SARIF codeFlows
- Iterative LLM context-gathering verify loop
- Declarative ArkTS source/sink/sanitizer catalog
- MASVS/MASTG category expansion (AUTH/RESILIENCE/CODE/PRIVACY)
- Benchmark corpus (DroidBench-style labeled `.abc`)

---

## License

Apache-2.0. See [`LICENSE`](./LICENSE).

This package only **invokes** (via CLI) the external tools [abcde](https://github.com/Yricky/abcde) (Apache-2.0) and [dayu](https://github.com/hx1997/dayu) (AGPL-3.0) — those are not bundled or redistributed. Build them per the setup guide and respect their licenses. The harmonyos-reverse-skill scripts are invoked by path and pinned by SHA-256; they are not bundled either.
