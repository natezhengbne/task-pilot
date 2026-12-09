import { parse as parseSemver } from "semver";
import {
  classifySemverUpgrade,
  type LockfileStrategy,
  type LockfileVersionSatisfaction,
  type UpgradeKind,
} from "../npm/lockfile.ts";

export interface GoModRequirement {
  module: string;
  version: string;
  indirect: boolean;
}

export interface GoModDocument {
  modulePath: string;
  goVersion: string | null;
  requires: Map<string, GoModRequirement>;
}

export interface GoModAnalysisResult {
  consumerRepo: string;
  component: string;
  currentVersion: string;
  fixVersion: string;
  upgradeKind: UpgradeKind;
  direct: boolean;
  paths: string[][];
  strategy: LockfileStrategy;
}

function stripQuotes(token: string): string {
  const trimmed = token.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("`") && trimmed.endsWith("`"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Parses a Go `go.mod` file into its module path, Go version, and `require` entries.
 * Returns `null` if the file does not appear to be a valid `go.mod` (missing `module` directive).
 */
export function parseGoMod(goModText: string): GoModDocument | null {
  let modulePath: string | null = null;
  let goVersion: string | null = null;
  const requires = new Map<string, GoModRequirement>();

  const lines = goModText.replace(/\r\n/g, "\n").split("\n");
  let inRequireBlock = false;
  let inReplaceBlock = false;

  for (const rawLine of lines) {
    const commentIdx = rawLine.indexOf("//");
    const comment = commentIdx >= 0 ? rawLine.slice(commentIdx + 2).trim() : "";
    const code = (commentIdx >= 0 ? rawLine.slice(0, commentIdx) : rawLine).trim();
    const isIndirect = /\bindirect\b/i.test(comment);

    if (!code) continue;

    if (inRequireBlock) {
      if (code === ")") {
        inRequireBlock = false;
        continue;
      }
      const tokens = code.split(/\s+/);
      if (tokens.length >= 2) {
        const mod = stripQuotes(tokens[0]!);
        const version = stripQuotes(tokens[1]!);
        if (mod && version) {
          requires.set(mod, { module: mod, version, indirect: isIndirect });
        }
      }
      continue;
    }

    if (inReplaceBlock) {
      if (code === ")") {
        inReplaceBlock = false;
      }
      continue;
    }

    if (/^module\s+/.test(code)) {
      const rest = code.replace(/^module\s+/, "").trim();
      const firstToken = rest.split(/\s+/)[0];
      if (firstToken) {
        modulePath = stripQuotes(firstToken);
      }
      continue;
    }

    if (/^go\s+/.test(code)) {
      const rest = code.replace(/^go\s+/, "").trim();
      const firstToken = rest.split(/\s+/)[0];
      if (firstToken) {
        goVersion = firstToken;
      }
      continue;
    }

    if (/^require\s*\($/.test(code)) {
      inRequireBlock = true;
      continue;
    }

    if (/^replace\s*\($/.test(code)) {
      inReplaceBlock = true;
      continue;
    }

    if (/^require\s+/.test(code)) {
      const rest = code.replace(/^require\s+/, "").trim();
      const tokens = rest.split(/\s+/);
      if (tokens.length >= 2) {
        const mod = stripQuotes(tokens[0]!);
        const version = stripQuotes(tokens[1]!);
        if (mod && version) {
          requires.set(mod, { module: mod, version, indirect: isIndirect });
        }
      }
      continue;
    }
  }

  if (!modulePath) {
    return null;
  }

  return {
    modulePath,
    goVersion,
    requires,
  };
}

/**
 * Analyzes a `go.mod` file for a vulnerable Go module to determine whether it is
 * a direct or indirect requirement and select an appropriate remediation strategy.
 */
export function analyzeGoMod(
  goModText: string,
  consumerRepo: string,
  component: string,
  currentVersion: string,
  fixVersion: string,
): GoModAnalysisResult {
  const doc = parseGoMod(goModText);
  if (!doc) {
    throw new Error("Failed to parse go.mod: missing `module` directive");
  }

  const req = doc.requires.get(component);
  const effectiveCurrent = req?.version || currentVersion;
  const upgradeKind = classifySemverUpgrade(effectiveCurrent, fixVersion);

  if (!req) {
    return {
      consumerRepo,
      component,
      currentVersion: effectiveCurrent,
      fixVersion,
      upgradeKind,
      direct: false,
      paths: [],
      strategy: "not_found",
    };
  }

  const direct = !req.indirect;
  const paths = [[doc.modulePath, component]];
  let strategy: LockfileStrategy = "needs_review";
  if (upgradeKind === "major") {
    strategy = "major_upgrade_requires_approval";
  } else if (upgradeKind === "minor" || upgradeKind === "patch" || upgradeKind === "same") {
    strategy = "upgrade_direct";
  }

  return {
    consumerRepo,
    component,
    currentVersion: effectiveCurrent,
    fixVersion,
    upgradeKind,
    direct,
    paths,
    strategy,
  };
}

/**
 * Checks whether a Go module in `go.mod` is either absent or resolved to `>= expectedFixVersion`.
 * Mirrors `checkPackageSatisfiedInLockfile` so Stage 3 pre-checks and workspace verification
 * share the exact same verification contract.
 */
export function checkPackageSatisfiedInGoMod(
  doc: GoModDocument,
  moduleName: string,
  expectedFixVersion: string | null,
): LockfileVersionSatisfaction {
  const req = doc.requires.get(moduleName);
  if (!req) {
    return {
      resolvedVersions: [],
      status: "passed",
      satisfied: true,
      note: "Module is no longer present in go.mod.",
    };
  }

  const resolvedVersions = [req.version];

  if (!expectedFixVersion) {
    return {
      resolvedVersions,
      status: "unverifiable",
      satisfied: false,
      note: `No expected fixVersion was provided; go.mod still requires ${req.version}.`,
    };
  }

  const target = parseSemver(expectedFixVersion);
  if (!target) {
    return {
      resolvedVersions,
      status: "unverifiable",
      satisfied: false,
      note: `Cannot compare target fixVersion "${expectedFixVersion}" against go.mod version ${req.version}.`,
    };
  }

  const parsed = parseSemver(req.version);
  if (!parsed) {
    return {
      resolvedVersions,
      status: "unverifiable",
      satisfied: false,
      note: `Cannot compare go.mod version ${req.version} against >= ${expectedFixVersion}.`,
    };
  }

  if (parsed.compare(target) < 0) {
    return {
      resolvedVersions,
      status: "failed",
      satisfied: false,
      note: `go.mod still requires vulnerable version ${req.version} (< ${expectedFixVersion}).`,
    };
  }

  return {
    resolvedVersions,
    status: "passed",
    satisfied: true,
    note: `go.mod requires ${req.version} (>= ${expectedFixVersion}).`,
  };
}
