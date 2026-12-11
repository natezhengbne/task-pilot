export type SupportedEcosystem = "npm" | "go";
export type ManifestEcosystem = SupportedEcosystem | "unsupported";

export interface ResolvedManifest {
  ecosystem: ManifestEcosystem;
  /** Normalized manifest path with leading slash, e.g. "/package-lock.json" or "/services/mock-api/go.mod". */
  filePath: string;
  /** Relative directory inside the repository (no leading/trailing slash; "" for repo root). */
  manifestDir: string;
}

export function normalizeManifestPath(rawPath?: string | null): string {
  if (!rawPath) return "";
  const cleaned = rawPath
    .trim()
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/\/+$/, "");
  if (!cleaned || cleaned === "/") return "";
  return cleaned.startsWith("/") ? cleaned : `/${cleaned}`;
}

export function extractManifestDir(normalizedPath: string): string {
  if (!normalizedPath) return "";
  const withoutLeading = normalizedPath.replace(/^\/+/, "");
  const lastSlash = withoutLeading.lastIndexOf("/");
  if (lastSlash <= 0) return "";
  return withoutLeading.slice(0, lastSlash);
}

function extractBasename(normalizedPath: string): string {
  if (!normalizedPath) return "";
  const lastSlash = normalizedPath.lastIndexOf("/");
  return (lastSlash >= 0 ? normalizedPath.slice(lastSlash + 1) : normalizedPath).toLowerCase();
}

function joinManifestPath(dir: string, filename: string): string {
  return dir ? `/${dir}/${filename}` : `/${filename}`;
}

/**
 * Resolves the ecosystem and canonical manifest path from a finding's `locationPath`
 * (primary signal) and optional `ecosystemHint` (e.g. Wiz `artifactType.codeLibraryLanguage`).
 *
 * Currently supported ecosystems:
 * - `npm` (`package-lock.json`, or `package.json` -> sibling `package-lock.json`)
 * - `go` (`go.mod`, or `go.sum` -> sibling `go.mod`)
 *
 * When neither `locationPath` nor `ecosystemHint` is provided (legacy Wiz queries),
 * defaults to root `/package-lock.json` (`npm`) for backward compatibility.
 */
export function resolveManifest(
  manifestPath?: string | null,
  ecosystemHint?: string | null,
): ResolvedManifest {
  const normalized = normalizeManifestPath(manifestPath);
  if (normalized) {
    const dir = extractManifestDir(normalized);
    const base = extractBasename(normalized);

    if (base === "package-lock.json") {
      return { ecosystem: "npm", filePath: normalized, manifestDir: dir };
    }
    if (base === "package.json") {
      return {
        ecosystem: "npm",
        filePath: joinManifestPath(dir, "package-lock.json"),
        manifestDir: dir,
      };
    }
    if (base === "go.mod") {
      return { ecosystem: "go", filePath: normalized, manifestDir: dir };
    }
    if (base === "go.sum") {
      return {
        ecosystem: "go",
        filePath: joinManifestPath(dir, "go.mod"),
        manifestDir: dir,
      };
    }

    return { ecosystem: "unsupported", filePath: normalized, manifestDir: dir };
  }

  const hint = ecosystemHint?.trim().toUpperCase() || "";
  if (!hint || hint === "JAVASCRIPT" || hint === "TYPESCRIPT" || hint === "NODE" || hint === "NODEJS" || hint === "NPM") {
    return { ecosystem: "npm", filePath: "/package-lock.json", manifestDir: "" };
  }
  if (hint === "GO" || hint === "GOLANG") {
    return { ecosystem: "go", filePath: "/go.mod", manifestDir: "" };
  }

  return { ecosystem: "unsupported", filePath: "", manifestDir: "" };
}

/**
 * Infers ecosystem and manifest directory from a `RemediationPlan`-like object,
 * preserving backward compatibility when `ecosystem` / `manifestDir` are omitted.
 */
export function resolvePlanManifest(plan: {
  ecosystem?: ManifestEcosystem;
  manifestDir?: string;
  packages?: Array<{ filePath?: string | null }>;
}): ResolvedManifest {
  const firstFilePath = plan.packages?.find((p) => p.filePath?.trim())?.filePath ?? null;
  const fromPath = resolveManifest(firstFilePath, null);

  const ecosystem: ManifestEcosystem = plan.ecosystem ?? fromPath.ecosystem;
  const manifestDir =
    plan.manifestDir !== undefined
      ? plan.manifestDir.trim().replace(/\\/g, "/").replace(/^\/+|\/+$/g, "")
      : fromPath.manifestDir;

  let filePath = fromPath.filePath;
  if (!filePath) {
    if (ecosystem === "go") {
      filePath = joinManifestPath(manifestDir, "go.mod");
    } else if (ecosystem === "npm") {
      filePath = joinManifestPath(manifestDir, "package-lock.json");
    }
  }

  return { ecosystem, filePath, manifestDir };
}

/**
 * Returns a unique, human-readable tracking key for a remediation plan in
 * `RunsStore` / Dashboard:
 * - Root-level manifests keep `"org/repo"` unchanged.
 * - Subdirectory manifests become `"org/repo (services/mock-api)"` so multiple
 *   sub-projects within the same monorepo do not overwrite each other's status.
 */
export function formatPlanTrackingKey(plan: {
  targetRepo: string;
  ecosystem?: ManifestEcosystem;
  manifestDir?: string;
  packages?: Array<{ filePath?: string | null }>;
}): string {
  const repo = plan.targetRepo.trim().replace(/^\/+|\/+$/g, "");
  const { manifestDir } = resolvePlanManifest(plan);
  return manifestDir ? `${repo} (${manifestDir})` : repo;
}

/**
 * Returns a filesystem-safe artifact slug for a remediation plan.
 * Consumer fallback plans receive a `-fallback` suffix so their logs and
 * verification/PR artifacts never overwrite a direct plan for the same repo.
 */
export function formatPlanArtifactSlug(plan: {
  targetRepo: string;
  isFallback?: boolean;
}): string {
  const base = plan.targetRepo.replace(/[^a-zA-Z0-9._-]+/g, "_");
  return plan.isFallback ? `${base}-fallback` : base;
}
