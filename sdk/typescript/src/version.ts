// Package version + bundled plugin/toolchain references.
// Keep version in sync with package.json on release.

export const VERSION = "0.1.0";

/**
 * The harmonyos-reverse-skill plugin version this SDK expects.
 * The skill scripts are invoked by path (not bundled), so this is informational —
 * used to surface a mismatch warning, not to block a scan.
 */
export const BUNDLED_PLUGIN_VERSION = "0.1.0";

/**
 * Default harmonyos toolchain root. Resolved at runtime by runtime.ts; this is
 * the override hook. When set, scripts use it instead of walking up the tree.
 */
export const DEFAULT_TOOLCHAIN_ROOT = "/Users/wizout/op/reverse";
