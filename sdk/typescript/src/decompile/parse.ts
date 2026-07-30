// Parse the stdout of the harmonyos-reverse-skill shell scripts into the
// structured DecompileArtifacts shape that rules consume. The scripts print
// sectioned plain text (=== headers, --- sub-headers); this module turns that
// into typed fields. Tolerant: unknown sections are ignored, never fatal.

import type { DecompileArtifacts } from "../rules/types.js";

interface Ability {
  readonly name: string;
  readonly visible?: boolean;
  readonly skills?: readonly string[];
}

interface Section {
  readonly header: string;
  readonly sub: string | null;
  readonly lines: readonly string[];
}

function parseSections(raw: string): Section[] {
  const sections: Section[] = [];
  let current: { header: string; sub: string | null; lines: string[] } | null = null;
  for (const line of raw.split("\n")) {
    if (/^={2,}/.test(line.trim())) {
      // Header line like "=== String sweep: modules.abc ==="
      const m = line.match(/=+\s*(.*?)\s*=+/);
      const header = m ? m[1] : line;
      current = { header, sub: null, lines: [] };
      sections.push(current);
      continue;
    }
    // Sub-header lines (--- ... ---) are KEPT in .lines so subLines() can
    // partition the section by sub-header. We do not strip them here.
    if (current) current.lines.push(line);
  }
  return sections;
}

function sectionByHeader(sections: readonly Section[], needle: string): Section | null {
  return sections.find((s) => s.header.toLowerCase().includes(needle.toLowerCase())) ?? null;
}

function subLines(section: Section | null, subNeedle: string): readonly string[] {
  if (!section) return [];
  // Collect lines under the matching sub-header until the next sub-header.
  const out: string[] = [];
  let inSub = false;
  for (const line of section.lines) {
    if (/^-{2,}/.test(line.trim())) {
      inSub = line.toLowerCase().includes(subNeedle.toLowerCase());
      continue;
    }
    if (inSub && line.trim() !== "") out.push(line.trim());
  }
  return out;
}

/** Parse a module.json summary block (from unpack-hap.sh) into identity/perms. */
function parseModuleJson(section: Section | null): {
  bundleName?: string;
  moduleName?: string;
  permissions: string[];
  abilities: Ability[];
} {
  const permissions: string[] = [];
  const abilities: Ability[] = [];
  let bundleName: string | undefined;
  let moduleName: string | undefined;
  if (!section) return { bundleName, moduleName, permissions, abilities };
  for (const line of section.lines) {
    const bundle = line.match(/bundleName:\s*(\S+)/);
    if (bundle) bundleName = bundle[1];
    const mod = line.match(/module:\s*(\S+)?\s+type:\s*(\S+)?/);
    if (mod) moduleName = mod[1] ?? undefined;
    const perm = line.match(/requestPermissions|\[.*ohos\.permission\.\S+.*\]/);
    if (perm && line.includes("ohos.permission.")) {
      const all = line.match(/ohos\.permission\.[A-Z_]+/g);
      if (all) permissions.push(...all);
    }
    const ab = line.match(/abilities:\s*\[(.*?)\]/);
    if (ab && ab[1]) {
      for (const name of ab[1].split(",").map((s) => s.trim().replace(/['"]/g, "")).filter(Boolean)) {
        abilities.push({ name });
      }
    }
  }
  return { bundleName, moduleName, permissions: [...new Set(permissions)], abilities };
}

/** Parse dump-classes output: one class per line (Lpkg/Cls; or dotted). */
function parseClasses(section: Section | null): string[] {
  if (!section) return [];
  const out: string[] = [];
  for (const line of section.lines) {
    const t = line.trim();
    if (!t || t.startsWith("=") || t.startsWith("-")) continue;
    // abcde prints classes as "Lcom/example/...;" or "com.example...."
    out.push(t.replace(/^L|;$/g, "").replace(/\//g, "."));
  }
  return out;
}

/** Parse list-methods output: "Class.method" lines. */
function parseMethods(section: Section | null): { methods: Record<string, string[]>; bodies: Record<string, string> } {
  const methods: Record<string, string[]> = {};
  const bodies: Record<string, string> = {};
  if (!section) return { methods, bodies };
  let currentClass: string | null = null;
  for (const line of section.lines) {
    const t = line.trim();
    if (!t) continue;
    // Lines like "  Index.foo / rotWord / subWord / message / getEntryName"
    const methodLine = t.match(/^\s*([\w.]+)\s*\/\s*(.+)$/);
    if (methodLine) {
      currentClass = methodLine[1];
      const ms = methodLine[2].split("/").map((s) => s.trim()).filter(Boolean);
      methods[currentClass] = (methods[currentClass] ?? []).concat(ms);
    } else if (currentClass && /goto|let|return|while|ldobjbyvalue|stobjbyvalue|ldai|stai|jne|jeqz/i.test(t)) {
      // Accumulate pcode lines into the body of the last-decompiled method.
      // decompile-method.sh targets a single method, so this is simple.
      const key = currentClass;
      bodies[key] = (bodies[key] ?? "") + t + "\n";
    }
  }
  return { methods, bodies };
}

/**
 * Parse the combined stdout of the full pipeline into DecompileArtifacts.
 * `pipelineStdout` is the concatenation of fingerprint/unpack/string-sweep/
 * dump-classes/list-methods/decompile-method outputs, in phase order.
 */
export function parsePipelineOutput(pipelineStdout: string, files: { path: string; kind: string }[]): DecompileArtifacts {
  const sections = parseSections(pipelineStdout);

  // Prefer a "module.json" section (where bundleName/perms live); fall back to
  // the "unpack" section (which sometimes summarizes the same fields).
  const unpack =
    sectionByHeader(sections, "module.json") ??
    sectionByHeader(sections, "unpack") ??
    null;
  const id = parseModuleJson(unpack);

  const sweep = sectionByHeader(sections, "string sweep") ?? sectionByHeader(sections, "sweep");
  const classes = sectionByHeader(sections, "dump-classes") ?? sectionByHeader(sections, "classes");
  const methodsSection = sectionByHeader(sections, "list-methods") ?? sectionByHeader(sections, "methods");
  const { methods, bodies } = parseMethods(methodsSection);
  const classList = parseClasses(classes);

  return {
    identity: { bundleName: id.bundleName, moduleName: id.moduleName },
    appModel: undefined,
    permissions: id.permissions,
    abilities: id.abilities,
    classes: classList,
    methods,
    methodBodies: bodies,
    strings: {
      urls: subLines(sweep, "url"),
      crypto: subLines(sweep, "crypto"),
      auth: subLines(sweep, "auth"),
      jsonFields: subLines(sweep, "json"),
      base64Blobs: subLines(sweep, "base64"),
    },
    nativeLibs: [],
    files,
    rawSweepOutput: sweep?.lines.join("\n"),
    xrefs: parseXrefSections(sections),
    abcInspect: parseAbcInspect(sectionByHeader(sections, "abc-inspect") ?? sectionByHeader(sections, "abc inspect")),
    encryptedAbc: parseEncryptedAbc(sectionByHeader(sections, "fingerprint")),
  };
}

/**
 * Parse xref output. Each xref run produces a "=== xref: '<sym>' in <pa> ==="
 * section. Within it, caller lines look like:
 *   "  com.example...func_main_0 @ line 938"
 *   "    definefunc 0x2, com.example...rotWord:(...), 0x1"
 * We pair the caller header with the following instruction line.
 */
function parseXrefSections(sections: readonly Section[]): Record<string, { caller: string; line: number; instruction: string; isCall: boolean }[]> {
  const out: Record<string, { caller: string; line: number; instruction: string; isCall: boolean }[]> = {};
  for (const s of sections) {
    // Header: "=== xref: 'Index.rotWord' in modules.abc.txt ==="
    const m = s.header.match(/xref:\s*'([^']+)'/i);
    if (!m) continue;
    const symbol = m[1];
    const hits: { caller: string; line: number; instruction: string; isCall: boolean }[] = [];
    let pendingCaller: { caller: string; line: number } | null = null;
    for (const line of s.lines) {
      // "  com.example...func_main_0 @ line 938"
      const callerM = line.match(/^\s*([\w.$#]+)\s+@\s+line\s+(\d+)\s*$/);
      if (callerM) {
        pendingCaller = { caller: callerM[1], line: parseInt(callerM[2], 10) };
        continue;
      }
      if (pendingCaller && line.trim()) {
        const instr = line.trim();
        // callarg*/callthis* = real invocation; definefunc = reference load.
        const isCall = /^call(arg|this|ranges|runtime)/i.test(instr);
        hits.push({ ...pendingCaller, instruction: instr, isCall });
        pendingCaller = null;
      }
    }
    if (hits.length > 0) out[symbol] = hits;
  }
  return out;
}

/**
 * Parse abc-inspect output: magic, version, validity.
 * Looks for "magic: ... [OK]", "version : ...", "[VALID]" / "[INVALID]".
 */
function parseAbcInspect(section: Section | null): { valid: boolean; magic?: string; version?: string; fileSizeMatch?: boolean; detail?: string } | undefined {
  if (!section) return undefined;
  let valid = false;
  let magic: string | undefined;
  let version: string | undefined;
  let fileSizeMatch: boolean | undefined;
  let detail: string | undefined;
  for (const line of section.lines) {
    const t = line.trim();
    const magicM = t.match(/magic:.*?\[OK\]/i);
    if (magicM) magic = "PANDA";
    if (/magic.*ENCRYPTED/i.test(t) || /magic.*expected/i.test(t)) {
      magic = "INVALID";
      detail = t;
    }
    const verM = t.match(/version\s*:.*?(0x[0-9a-f]+)/i);
    if (verM) version = verM[1];
    if (/header file_size matches/i.test(t)) fileSizeMatch = true;
    if (/\[VALID\]/i.test(t)) valid = true;
    if (/\[INVALID\]/i.test(t)) { valid = false; detail = detail ?? t; }
  }
  return { valid, magic, version, fileSizeMatch, detail };
}

/** Detect the encrypted-ABC gate from fingerprint.sh output. */
function parseEncryptedAbc(section: Section | null): boolean {
  if (!section) return false;
  return section.lines.some((l) => /ABC encrypted|BLOCKED.*encrypted|ENCRYPTED/i.test(l));
}
