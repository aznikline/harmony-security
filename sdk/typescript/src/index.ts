// Public SDK barrel. Re-exports the stable API surface. Implementation modules
// are under src/* and consumed by the CLI (cli.ts) and the SDK class (api.ts).

export { VERSION, BUNDLED_PLUGIN_VERSION, DEFAULT_TOOLCHAIN_ROOT } from "./version.js";

export {
  HarmonySecurityError,
  AuthenticationRequiredError,
  ConfigurationError,
  ContractValidationError,
  IncompleteScanError,
  InvalidTargetError,
  OutputDirectoryError,
  OutputInsideProtectedRootError,
  PluginBootstrapError,
  PluginPythonUnavailableError,
  ScanCostLimitExceededError,
  ScanInterruptedError,
  DecompileFailedError,
  LlmUnavailableError,
  PatchFailedError,
  isHarmonySecurityError,
  unwrapHarmonySecurityError,
} from "./errors.js";
export type { ErrorCode } from "./errors.js";

export type {
  HarmonySecurityConfig,
  SeverityLevel,
  JsonObject,
  JsonValue,
} from "./config.js";
export {
  DEFAULT_CONFIG,
  SEVERITY_RANK,
  severityMeetsThreshold,
  mergedConfig,
  resolveStateDir,
  ensureStateDir,
  configToJsonObject,
} from "./config.js";

export type {
  ScanMode,
  TargetKind,
  AppModel,
  NormalizedTarget,
  ScanManifest,
  ScanManifestTarget,
  ScanManifestScan,
  ScanProducer,
  Finding,
  FindingLocation,
  FindingStatus,
  Confidence,
  FindingsDocument,
  CoverageDocument,
  CoverageEntry,
  ScanCost,
  TurnResultMetadata,
} from "./models.js";

export { ScanResult } from "./result.js";
export type { ScanResultOptions } from "./result.js";

export {
  normalizeRepository,
  normalizeTarget,
  validateMode,
  repositoryRevision,
  isHarmonyArchive,
  looksLikeEtsDir,
  archiveSha256,
  targetLabel,
} from "./targets.js";
export type { ScanTarget } from "./targets.js";

export {
  resolveToolchain,
  prepareOutputDir,
  preparePersistentScanRoot,
  validateOutputDir,
  requireModelSafePath,
  safePrefix,
  cleanupDirectory,
  runCommand,
  runTrusted,
  sanitizeEnvironmentForSpawn,
  HOME,
  expandHome,
  isInside,
} from "./runtime.js";
export type { HarmonyToolchain, RunResult, SpawnOptions } from "./runtime.js";
export type { ProcessEnvironment } from "./trusted-executable.js";

export {
  resolveTrustedExecutable,
  sanitizePathEnvironment,
} from "./trusted-executable.js";
export type { TrustedExecutable } from "./trusted-executable.js";

export {
  resolveApiKey,
  resolveAuthentication,
  readKeyFile,
  accountStatus,
  logout,
  clearLogout,
  redactKey,
} from "./auth.js";
export type { ScanAuthMode, ScanAuthentication, AccountStatus } from "./auth.js";

export {
  estimateScanCost,
  estimateTokens,
  enforceCostLimit,
  addCost,
} from "./cost.js";

export { loadContract, fingerprintFinding, requireScanFile } from "./contract.js";
export type { LoadedContract, ScanExpectation } from "./contract.js";

export { buildSarif, serializeSarif } from "./sarif.js";
export type { SarifLog } from "./sarif.js";

// HarmonySecurity (the main SDK class) is exported from api.ts. Re-exported
// here lazily-free; consumers do `import { HarmonySecurity } from "@wizout/harmony-security"`.
export { HarmonySecurity } from "./api.js";
export type {
  ScanOptions,
  ScanPreflight,
  ScanReconnectDetails,
  HarmonySecurityMetadata,
  ClientDependencies,
} from "./api.js";

// Rules engine (public so external rules can be registered).
export { RuleRunner } from "./rules/index.js";
export type { Rule, RuleContext, FindingCandidate } from "./rules/types.js";
