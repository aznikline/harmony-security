# @wizout/harmony-security

A CLI and TypeScript SDK for **finding, validating, and fixing security vulnerabilities** in HarmonyOS NEXT applications (ArkTS / ArkBytecode `.abc`).

`harmony-security` is an orchestrator: it drives the harmonyos-reverse-skill decompile pipeline, runs a deterministic rule engine over the artifacts, optionally uses an LLM to verify candidates and generate/apply patches, and validates a scan contract — producing SARIF for CI/IDE consumption.

## Install

```bash
npm install @wizout/harmony-security
```

Requires Node.js ≥ 22.13, plus the [harmonyos toolchain](https://github.com/aznikline/harmonyos-reverse-skill) (abcde + dayu) built locally.

## Quick start

```bash
# rule-only mode (no LLM, fully offline)
npx harmony-security scan app.hap --no-llm

# full mode (LLM verify + patch)
export HARMONY_SECURITY_LLM_KEY=...
export HARMONY_SECURITY_LLM_BASE=https://your-provider.example.com/v1
npx harmony-security scan app.hap --model your-model --effort high
```

## SDK

```ts
import { HarmonySecurity } from "@wizout/harmony-security";

const security = new HarmonySecurity({ model: "your-model" });
const result = await security.run("app.hap", {
  target: "app.hap",
  onProgress: (phase, detail) => console.log(`[${phase}] ${detail}`),
});

console.log(result.reportPath);
console.log(result.sarifPath);
await security.close();
```

## Documentation

Full documentation — prerequisites, toolchain setup, commands, scan options, environment, output contract, patch safety, security model, limitations, containerized scans, and roadmap — lives in the [repository README](https://github.com/aznikline/harmony-security).

## License

Apache-2.0. This package invokes (via CLI, not bundled) abcde (Apache-2.0) and dayu (AGPL-3.0); respect their licenses.
