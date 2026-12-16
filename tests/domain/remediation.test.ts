import { describe, expect, test } from "bun:test";
import type { RemediationPlan } from "../../src/domain/remediation-plan.ts";
import {
  buildCopilotRemediationPrompt,
  buildDraftPrBody,
  buildDraftPrTitle,
  buildRemediationBranchName,
  extractCopilotSummaryForPr,
  extractDirectParentInsight,
  loadRemediationSkill,
  loadVersioningSkill,
  parseStructuredRemediationOutput,
} from "../../src/domain/remediation.ts";
import { parseCreditsFromOutput } from "../../src/services/remediation/copilot.ts";
import {
  evaluateOwnedLibraryPackageJsonChange,
  verifyLockfileContent,
} from "../../src/services/remediation/verify.ts";

const samplePlan: RemediationPlan = {
  dedupKey: "remediate:acme-org/shared-utils:shell-quote@1.8.4",
  targetRepo: "acme-org/shared-utils",
  branch: "main",
  ownership: "owned-library",
  maxSeverity: "CRITICAL",
  packageCount: 1,
  cveCount: 2,
  findingCount: 2,
  consumers: ["acme-org/web-app"],
  rootComponents: ["@acme-org/shared-utils"],
  packages: [
    {
      component: "shell-quote",
      version: "1.8.4",
      fixVersion: "1.11.0",
      filePath: "/package-lock.json",
      severity: "CRITICAL",
      upgradeKind: "minor",
      strategy: "upgrade_upstream",
      attributionSource: "lockfile",
      paths: [["web-app", "@acme-org/shared-utils", "shell-quote"]],
      consumers: ["acme-org/web-app"],
      rootComponents: ["@acme-org/shared-utils"],
      cves: ["CVE-2026-102422", "CVE-2026-1331"],
      cveDetails: [
        { name: "CVE-2026-102422", severity: "CRITICAL" },
        { name: "CVE-2026-1331", severity: "HIGH" },
      ],
      findingIds: ["f-1", "f-2"],
    },
  ],
  cves: ["CVE-2026-102422", "CVE-2026-1331"],
  cveDetails: [
    { name: "CVE-2026-102422", severity: "CRITICAL" },
    { name: "CVE-2026-1331", severity: "HIGH" },
  ],
  findingIds: ["f-1", "f-2"],
};

describe("domain/remediation", () => {
  test("generates deterministic git-safe remediation branch names", () => {
    const b1 = buildRemediationBranchName(samplePlan);
    const b2 = buildRemediationBranchName(samplePlan);
    expect(b1).toBe(b2);
    expect(b1).toMatch(/^fix\/vuln-shell-quote-1-11-0-[a-f0-9]{8}$/);
  });

  test("loads skills/npm-remediation/SKILL.md with frontmatter stripped", () => {
    const skill = loadRemediationSkill();
    expect(skill.startsWith("# NPM Vulnerability Remediation Skill")).toBe(true);
    expect(skill).not.toContain("name: npm-remediation");
    expect(skill).toContain("## Task Brief Input Contract");
    expect(skill).toContain("## Impact Scope Rules");
    expect(skill).toContain("## Owned-Library (`PUBLISHED_RUNTIME`) Hard Rules & Enforcement");
    expect(skill).toContain("## Prove It Works");
    expect(skill).toContain("RANGE_ALREADY_SATISFIED");
    expect(skill).toContain("`owned-library` (`BUILD_OR_DEV`)");
    expect(skill).toContain("not_configured");
    expect(skill).toContain("REGISTRY_BLOCKED_UNRELATED");
    expect(skill).toContain("ENVIRONMENT_BLOCKED");
    expect(skill).toContain("MANUAL_REVIEW_REQUIRED");
    expect(skill).toContain("VALIDATION_FAILED");
  });

  test("loads skills/release-versioning/SKILL.md and embeds it into remediation prompt", () => {
    const versioningSkill = loadVersioningSkill();
    expect(versioningSkill.startsWith("# Release Versioning & Changelog Skill")).toBe(true);
    expect(versioningSkill).not.toContain("name: release-versioning");
    expect(versioningSkill).toContain("2026.11.1.1");
    expect(versioningSkill).toContain("2026.11.2.1");
    expect(versioningSkill).toContain("CHANGELOG.md");
    expect(versioningSkill).toContain("semantic-release");

    const prompt = buildCopilotRemediationPrompt(samplePlan);
    expect(prompt).toContain("# Release Versioning & Changelog Skill");

    const withoutVersioning = buildCopilotRemediationPrompt(samplePlan, {
      versioningSkillPath: null,
    });
    expect(withoutVersioning).not.toContain("# Release Versioning & Changelog Skill");
  });

  test("builds Copilot prompt with CVEs, dependency paths, shared SKILL.md, and retry error context", () => {
    const prompt = buildCopilotRemediationPrompt(samplePlan, {
      attempt: 2,
      maxRetries: 3,
      detectedScripts: ["typecheck", "test"],
      previousError: "FAIL tests/quote.test.ts: expected 1 to be 2",
    });

    expect(prompt).toContain("acme-org/shared-utils");
    expect(prompt).toContain("shell-quote");
    expect(prompt).toContain(">= 1.11.0");
    expect(prompt).toContain("CVE-2026-102422");
    expect(prompt).toContain("Previous Verification Failure (Attempt 1 of 3)");
    expect(prompt).toContain("FAIL tests/quote.test.ts");
    expect(prompt).toContain("`npm run typecheck`");
    expect(prompt).toContain("**Impact Scope**: `PUBLISHED_RUNTIME`");
    expect(prompt).toContain("**Install Mode**: `deferred`");
    expect(prompt).not.toContain("**Unrelated 403 Scope Expansion**");
    expect(prompt).toContain("npm install --package-lock-only --no-audit --no-fund");
    expect(prompt).toContain("minimal registry-compliant version");
    expect(prompt).toContain("Introduced by an owned library");
    expect(prompt).toContain("scoped `overrides`");
    expect(prompt).toContain("Additional Registry-Blocked Dependencies Upgraded");
    expect(prompt).toContain("Upgrade the upstream/direct parent dependency");
    expect(prompt).toContain("Refresh the lockfile");
    expect(prompt).toContain("NO_UPSTREAM_FIX_AVAILABLE");
    expect(prompt).toContain('"prReady": true');
  });

  test("extracts direct parent dependency from lockfile paths and spotlights it in prompt", () => {
    const transitivePlan: RemediationPlan = {
      ...samplePlan,
      targetRepo: "acme-org/shared-core",
      rootComponents: ["@acme-org/shared-core"],
      consumers: ["acme-org/web-app-bar"],
      packages: [
        {
          ...samplePlan.packages[0]!,
          paths: [
            [
              "web-app-bar",
              "@acme-org/shared-core",
              "webpack-dev-server",
              "launch-editor",
              "shell-quote",
            ],
          ],
        },
      ],
    };

    const insight = extractDirectParentInsight(
      transitivePlan,
      transitivePlan.packages[0]!,
    );
    expect(insight.isDirectDependency).toBe(false);
    expect(insight.directParents).toEqual(["webpack-dev-server"]);
    expect(insight.localChains).toEqual([
      "webpack-dev-server -> launch-editor -> shell-quote",
    ]);

    const prompt = buildCopilotRemediationPrompt(transitivePlan);
    expect(prompt).toContain("**Direct parent to inspect first**: `webpack-dev-server`");
    expect(prompt).toContain(
      "(local chain: `webpack-dev-server -> launch-editor -> shell-quote`)",
    );
  });

  test("builds consumer-repo prompt with consumer-repo ownership role", () => {
    const consumerPlan: RemediationPlan = {
      ...samplePlan,
      ownership: "consumer-repo",
      consumers: [],
    };
    const consumerPrompt = buildCopilotRemediationPrompt(consumerPlan);

    expect(consumerPrompt).toContain("**Ownership Role**: `consumer-repo`");
    expect(consumerPrompt).toContain("**Impact Scope**: `UNKNOWN`");
    expect(consumerPrompt).toContain("Upgrade the upstream/direct parent dependency");
    expect(consumerPrompt).toContain("RANGE_ALREADY_SATISFIED");
  });

  test("extracts final Copilot summary by stripping shell traces and CLI telemetry footer", () => {
    const raw = [
      "$ Shell Inspect package files 10 lines...",
      "   cat package.json",
      "",
      " $ Shell Verify build and lint 5 lines...",
      "   npm run build",
      "   npm run lint",
      "",
      "`shell-quote` is now 1.12.0. Checked webpack-dev-server@5.2.7.",
      "",
      "### Additional Registry-Blocked Dependencies Upgraded",
      "- `undici`: 7.29.0 -> 7.30.1",
      "",
      "Changes    +0 -0",
      "AI Credits 12.42 (2m 58s)",
      "Tokens     ↑ 252.3k • ↓ 1.8k",
      "Resume     copilot --resume=abc",
    ].join("\n");

    const extracted = extractCopilotSummaryForPr(raw);
    expect(extracted).toContain("`shell-quote` is now 1.12.0.");
    expect(extracted).toContain("- `undici`: 7.29.0 -> 7.30.1");
    expect(extracted).not.toContain("$ Shell");
    expect(extracted).not.toContain("AI Credits");
    expect(extracted).not.toContain("copilot --resume");
  });

  test("builds Copilot prompt with pre-installed guidance when depsInstalled is true", () => {
    const prompt = buildCopilotRemediationPrompt(samplePlan, {
      depsInstalled: true,
    });

    expect(prompt).toContain("**Install Mode**: `pre-installed`");
    expect(prompt).not.toContain("**Install Mode**: `deferred`");
  });

  test("notes target base branch resolution in Draft PR body when it differs from reportedBranch", () => {
    const ghDefaultBody = buildDraftPrBody({
      plan: {
        ...samplePlan,
        branch: "develop",
        reportedBranch: "main",
        branchSource: "github-default",
      },
      baseBranch: "develop",
      remediationBranch: "fix/vuln-shell-quote-1-11-0-deadbeef",
    });

    expect(ghDefaultBody).toContain(
      "- **Base Branch**: `develop` (resolved from GitHub `default_branch`; vulnerability reported on `main`)",
    );

    const configBody = buildDraftPrBody({
      plan: {
        ...samplePlan,
        branch: "release/2.x",
        reportedBranch: "main",
        branchSource: "config",
      },
      baseBranch: "release/2.x",
      remediationBranch: "fix/vuln-shell-quote-1-11-0-deadbeef",
    });

    expect(configBody).toContain(
      "- **Base Branch**: `release/2.x` (configured via `repoBaseBranches`; vulnerability reported on `main`)",
    );
  });

  test("builds Draft PR title and Markdown body with verification details", () => {
    const title = buildDraftPrTitle(samplePlan);
    expect(title).toBe(
      "fix(security): bump shell-quote from 1.8.4 to 1.11.0 (2 CVEs)",
    );

    const body = buildDraftPrBody({
      plan: samplePlan,
      baseBranch: "main",
      remediationBranch: "fix/vuln-shell-quote-1-11-0-12345678",
      copilotSummary: "Upgraded shell-quote to 1.11.0 and refreshed lockfile.",
      verification: {
        passed: true,
        hasGitChanges: true,
        changedFiles: ["package.json", "package-lock.json"],
        lockfileStatus: "passed",
        lockfilePassed: true,
        lockfileChecks: [
          {
            component: "shell-quote",
            expectedFixVersion: "1.11.0",
            resolvedVersions: ["1.11.0"],
            status: "passed",
            satisfied: true,
            note: "All resolved versions (1.11.0) satisfy >= 1.11.0.",
          },
        ],
        commands: [
          {
            command: "npm test",
            cwd: "/tmp/ws",
            exitCode: 0,
            passed: true,
            timedOut: false,
            durationMs: 420,
            stdoutTail: "ok",
            stderrTail: "",
          },
        ],
        downstreamChecks: [
          {
            consumerRepo: "acme-org/web-app",
            branch: "main",
            workspacePath: "/tmp/downstream",
            passed: true,
            commands: [],
          },
        ],
        failureSummary: null,
      },
    });

    expect(body).toContain("## Security Vulnerability Remediation (Draft PR)");
    expect(body).toContain("| `shell-quote` | `1.8.4` | `1.11.0` | `minor` | `CRITICAL` |");
    expect(body).toContain("`web-app -> @acme-org/shared-utils -> shell-quote`");
    expect(body).toContain("Upgraded shell-quote to 1.11.0");
    expect(body).toContain("**Overall Status**: PASSED");
    expect(body).toContain("**`acme-org/web-app`** (`main`): PASSED");
  });

  test("verifies lockfile upgrades satisfy >= fixVersion or eliminate package", () => {
    const fixedLock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "@acme-org/shared-utils", version: "1.0.0" },
        "node_modules/shell-quote": { version: "1.11.2" },
      },
    });
    const okChecks = verifyLockfileContent(fixedLock, samplePlan);
    expect(okChecks).toHaveLength(1);
    expect(okChecks[0]?.satisfied).toBe(true);

    const vulnLock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "@acme-org/shared-utils", version: "1.0.0" },
        "node_modules/shell-quote": { version: "1.11.0" },
        "node_modules/other/node_modules/shell-quote": { version: "1.8.4" },
      },
    });
    const badChecks = verifyLockfileContent(vulnLock, samplePlan);
    expect(badChecks[0]?.satisfied).toBe(false);
    expect(badChecks[0]?.note).toContain("1.8.4 < 1.11.0");
  });

  test("only a supported lockfile can prove a package was removed", () => {
    const legacy = { lockfileVersion: 1, dependencies: { "shell-quote": { version: "1.8.4" } } };
    for (const text of [JSON.stringify(legacy), "{", '{"lockfileVersion":3,"packages":{}}']) {
      expect(verifyLockfileContent(text, samplePlan)[0]).toMatchObject({
        status: "unverifiable", satisfied: false,
      });
    }
    const removed = JSON.stringify({ lockfileVersion: 2, packages: { "": {} } });
    expect(verifyLockfileContent(removed, samplePlan)[0]).toMatchObject({
      status: "passed", satisfied: true, resolvedVersions: [],
    });
  });

  test("distinguishes known vulnerable copies from versions that cannot be compared", () => {
    const check = (installed: string | null, fixVersion: string | null) => {
      const lock = JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": {},
          "node_modules/shell-quote": { version: "1.11.0" },
          "node_modules/parent/node_modules/shell-quote": installed ? { version: installed } : {},
        },
      });
      return verifyLockfileContent(lock, {
        ...samplePlan, packages: [{ ...samplePlan.packages[0]!, fixVersion }],
      })[0];
    };
    expect(check("1.11.0-rc.1", "1.11.0")).toMatchObject({ status: "failed", satisfied: false });
    expect(check("1.11.0+build.2", "1.11.0")).toMatchObject({ status: "passed", satisfied: true });
    for (const installed of [null, "unknown"]) {
      expect(check(installed, "1.11.0")).toMatchObject({ status: "unverifiable", satisfied: false });
    }
    for (const minimum of [null, "^1.11.0"]) {
      expect(check("1.11.0", minimum)).toMatchObject({ status: "unverifiable", satisfied: false });
    }
  });

  test("parses credit usage from Copilot output or falls back to default", () => {
    expect(parseCreditsFromOutput("Done. Premium requests used: 3", 1)).toBe(3);
    expect(parseCreditsFromOutput("Done. Credits: 5", 1)).toBe(5);
    expect(parseCreditsFromOutput("AI Credits 12.66 (5m 13s)", 1)).toBe(12.66);
    expect(parseCreditsFromOutput("AI Credits 0.77 (1m 48s)", 1)).toBe(0.77);
    expect(parseCreditsFromOutput("Done without credit footer", 2)).toBe(2);
  });

  test("flags owned-library overrides-only, phantom direct dep, or no-runtime-dep changes as downstream-ineffective", () => {
    const basePkg = JSON.stringify({
      name: "@acme-org/shared-utils",
      dependencies: { "webpack-dev-server": "^5.2.5" },
      overrides: { koa: "^3.0.1" },
    });
    const overridesOnlyPkg = JSON.stringify({
      name: "@acme-org/shared-utils",
      dependencies: { "webpack-dev-server": "^5.2.5" },
      overrides: { koa: "^3.0.1", "shell-quote": "^1.11.0" },
    });
    const phantomDirectDepPkg = JSON.stringify({
      name: "@acme-org/shared-utils",
      dependencies: {
        "webpack-dev-server": "^5.2.5",
        "shell-quote": "^1.11.0",
      },
      overrides: { koa: "^3.0.1" },
    });
    const unrelatedOverrideOnlyPkg = JSON.stringify({
      name: "@acme-org/shared-utils",
      dependencies: { "webpack-dev-server": "^5.2.5" },
      overrides: { koa: "^3.0.1", undici: "7.30.1" },
    });
    const depUpgradedPkg = JSON.stringify({
      name: "@acme-org/shared-utils",
      dependencies: { "webpack-dev-server": "^5.2.7" },
      overrides: { koa: "^3.0.1" },
    });

    const badOverride = evaluateOwnedLibraryPackageJsonChange(
      basePkg,
      overridesOnlyPkg,
      samplePlan,
    );
    expect(badOverride.downstreamEffective).toBe(false);
    expect(badOverride.reason).toContain("shell-quote");

    const badPhantom = evaluateOwnedLibraryPackageJsonChange(
      basePkg,
      phantomDirectDepPkg,
      samplePlan,
    );
    expect(badPhantom.downstreamEffective).toBe(false);
    expect(badPhantom.reason).toContain("transitive vulnerable package(s)");
    expect(badPhantom.reason).toContain("shell-quote");

    const badUnrelatedOverride = evaluateOwnedLibraryPackageJsonChange(
      basePkg,
      unrelatedOverrideOnlyPkg,
      samplePlan,
    );
    expect(badUnrelatedOverride.downstreamEffective).toBe(false);
    expect(badUnrelatedOverride.reason).toContain("did not modify `dependencies`");

    const good = evaluateOwnedLibraryPackageJsonChange(
      basePkg,
      depUpgradedPkg,
      samplePlan,
    );
    expect(good.downstreamEffective).toBe(true);
    expect(good.reason).toBeNull();

    const devOnlyPkg = JSON.stringify({
      name: "@acme-org/shared-utils",
      dependencies: { "webpack-dev-server": "^5.2.5" },
      devDependencies: { eslint: "^9.1.0" },
      overrides: { koa: "^3.0.1" },
    });
    const movedToDevDepsPkg = JSON.stringify({
      name: "@acme-org/shared-utils",
      dependencies: {},
      devDependencies: { "webpack-dev-server": "^5.2.5" },
      overrides: { koa: "^3.0.1" },
    });
    const allowedMovedToDev = evaluateOwnedLibraryPackageJsonChange(
      basePkg,
      movedToDevDepsPkg,
      samplePlan,
      "PUBLISHED_RUNTIME",
    );
    expect(allowedMovedToDev.downstreamEffective).toBe(true);
    expect(allowedMovedToDev.reason).toBeNull();

    const allowedDevFix = evaluateOwnedLibraryPackageJsonChange(
      basePkg,
      devOnlyPkg,
      samplePlan,
      "BUILD_OR_DEV",
    );
    expect(allowedDevFix.downstreamEffective).toBe(true);
    expect(allowedDevFix.reason).toBeNull();
  });

  test("parses trailing machine-readable JSON remediation output for n8n branching", () => {
    const raw = [
      "Upgraded webpack-dev-server from 5.2.5 to 5.2.7.",
      "```json",
      JSON.stringify({ unrelated: true }),
      "```",
      "Final structured result:",
      "```json",
      JSON.stringify(
        {
          status: "UPSTREAM_PARENT_UPGRADED",
          impactScope: "PUBLISHED_RUNTIME",
          repository: "acme-org/shared-core",
          vulnerablePackage: "js-cookie",
          advisories: ["CVE-AAAA", "CVE-BBBB"],
          changedFiles: ["package.json", "package-lock.json"],
          validation: {
            build: "passed",
            lint: "passed",
            tests: "not_configured",
            dependencyCheck: "passed",
          },
          downstreamUpdateRequired: true,
          prReady: true,
          reason: "Upgraded direct parent cleanly.",
        },
        null,
        2,
      ),
      "```",
    ].join("\n");

    const parsed = parseStructuredRemediationOutput(raw);
    expect(parsed).not.toBeNull();
    expect(parsed?.status).toBe("UPSTREAM_PARENT_UPGRADED");
    expect(parsed?.impactScope).toBe("PUBLISHED_RUNTIME");
    expect(parsed?.repository).toBe("acme-org/shared-core");
    expect(parsed?.vulnerablePackage).toBe("js-cookie");
    expect(parsed?.advisories).toEqual(["CVE-AAAA", "CVE-BBBB"]);
    expect(parsed?.changedFiles).toEqual(["package.json", "package-lock.json"]);
    expect(parsed?.validation).toEqual({
      build: "passed",
      lint: "passed",
      tests: "not_configured",
      dependencyCheck: "passed",
    });
    expect(parsed?.downstreamUpdateRequired).toBe(true);
    expect(parsed?.prReady).toBe(true);
    expect(parsed?.reason).toBe("Upgraded direct parent cleanly.");

    // A configured check marked not_run must force prReady to false even if AI claimed true
    const skippedTestsRaw = `\`\`\`json\n${JSON.stringify({
      status: "UPSTREAM_PARENT_UPGRADED",
      impactScope: "PUBLISHED_RUNTIME",
      repository: "acme-org/shared-core",
      vulnerablePackage: "js-cookie",
      changedFiles: ["package.json"],
      validation: {
        build: "passed",
        tests: "not_run",
        dependencyCheck: "passed",
      },
      downstreamUpdateRequired: true,
      prReady: true,
    })}\n\`\`\``;
    const blocked = parseStructuredRemediationOutput(skippedTestsRaw);
    expect(blocked?.prReady).toBe(false);

    const registryBlockedRaw = `\`\`\`json\n${JSON.stringify({
      status: "REGISTRY_BLOCKED_UNRELATED",
      impactScope: "BUILD_OR_DEV",
      repository: "acme-org/web-app-bar",
      vulnerablePackage: "shell-quote",
      changedFiles: [],
      validation: {
        build: "not_run",
        tests: "not_run",
        dependencyCheck: "not_run",
      },
      downstreamUpdateRequired: false,
      prReady: false,
      blockedPackages: [
        "websocket-driver@0.7.5 -> 0.8.0",
        "i18next-http-backend@2.7.3 -> 3.0.5",
      ],
      reason: "Installation blocked by JFrog 403 on unrelated packages.",
    })}\n\`\`\``;
    const registryBlocked = parseStructuredRemediationOutput(registryBlockedRaw);
    expect(registryBlocked?.status).toBe("REGISTRY_BLOCKED_UNRELATED");
    expect(registryBlocked?.blockedPackages).toEqual([
      "websocket-driver@0.7.5 -> 0.8.0",
      "i18next-http-backend@2.7.3 -> 3.0.5",
    ]);

    expect(parseStructuredRemediationOutput("Plain text without JSON")).toBeNull();
  });

  test("builds Go remediation prompt with go-remediation skill and subdirectory workingDirectory", () => {
    const goPlan: RemediationPlan = {
      dedupKey:
        "remediate:acme-org/demo-monorepo:services/mock-api:golang.org/x/net@0.23.0",
      targetRepo: "acme-org/demo-monorepo",
      branch: "main",
      ecosystem: "go",
      manifestDir: "services/mock-api",
      ownership: "consumer-repo",
      maxSeverity: "HIGH",
      packageCount: 1,
      cveCount: 1,
      findingCount: 1,
      consumers: ["acme-org/demo-monorepo"],
      rootComponents: [],
      cves: ["CVE-2024-45338"],
      cveDetails: [{ name: "CVE-2024-45338", severity: "HIGH" }],
      findingIds: ["f-go-1"],
      packages: [
        {
          component: "golang.org/x/net",
          version: "0.23.0",
          fixVersion: "0.33.0",
          filePath: "/services/mock-api/go.mod",
          ecosystem: "go",
          severity: "HIGH",
          upgradeKind: "minor",
          strategy: "upgrade_direct",
          attributionSource: "lockfile",
          paths: [
            [
              "github.com/acme-org/demo-monorepo/services/mock-api",
              "golang.org/x/net",
            ],
          ],
          consumers: ["acme-org/demo-monorepo"],
          rootComponents: [],
          cves: ["CVE-2024-45338"],
          cveDetails: [{ name: "CVE-2024-45338", severity: "HIGH" }],
          findingIds: ["f-go-1"],
          portalUrls: [
            "https://app.wiz.io/explorer/vulnerability-findings#~(entity~(~'f-go-1))",
          ],
        },
      ],
    };

    const prompt = buildCopilotRemediationPrompt(goPlan);
    expect(prompt).toContain("- **Package Manager**: `go`");
    expect(prompt).toContain("- **Manifest Path**: `/services/mock-api/go.mod`");
    expect(prompt).toContain("- **Working Directory**: `services/mock-api`");
    expect(prompt).toContain("# Go Module Vulnerability Remediation Skill");
    expect(prompt).toContain("go get golang.org/x/net@v0.33.0");
    expect(prompt).not.toContain("# NPM Vulnerability Remediation Skill");
    expect(prompt).not.toContain("npm install --package-lock-only");

    const prBody = buildDraftPrBody({
      plan: goPlan,
      baseBranch: "main",
      remediationBranch: "fix/vuln-golang-org-x-net",
    });
    expect(prBody).toContain("- **Ecosystem / Manifest**: `go` (`/services/mock-api/go.mod`)");
    expect(prBody).toContain("## Wiz References");
    expect(prBody).toContain(
      "[View finding in Wiz](https://app.wiz.io/explorer/vulnerability-findings#~(entity~(~'f-go-1)))",
    );
  });

  test("verifyGoModContent validates go.mod upgrades and flags stale or missing go.mod", async () => {
    const { verifyGoModContent } = await import("../../src/services/remediation/verify.ts");
    const goPlan: RemediationPlan = {
      dedupKey:
        "remediate:acme-org/demo-monorepo:services/mock-api:golang.org/x/net@0.23.0",
      targetRepo: "acme-org/demo-monorepo",
      branch: "main",
      ecosystem: "go",
      manifestDir: "services/mock-api",
      ownership: "consumer-repo",
      maxSeverity: "HIGH",
      packageCount: 1,
      cveCount: 1,
      findingCount: 1,
      consumers: ["acme-org/demo-monorepo"],
      rootComponents: [],
      cves: ["CVE-2024-45338"],
      cveDetails: [{ name: "CVE-2024-45338", severity: "HIGH" }],
      findingIds: ["f-go-1"],
      packages: [
        {
          component: "golang.org/x/net",
          version: "0.23.0",
          fixVersion: "0.33.0",
          filePath: "/services/mock-api/go.mod",
          ecosystem: "go",
          severity: "HIGH",
          upgradeKind: "minor",
          strategy: "upgrade_direct",
          attributionSource: "lockfile",
          paths: [],
          consumers: ["acme-org/demo-monorepo"],
          rootComponents: [],
          cves: ["CVE-2024-45338"],
          cveDetails: [{ name: "CVE-2024-45338", severity: "HIGH" }],
          findingIds: ["f-go-1"],
        },
      ],
    };

    const fixedGoMod =
      "module example.com/mock\n\ngo 1.22\n\nrequire golang.org/x/net v0.33.0\n";
    expect(verifyGoModContent(fixedGoMod, goPlan)[0]?.satisfied).toBe(true);

    const staleGoMod =
      "module example.com/mock\n\ngo 1.22\n\nrequire golang.org/x/net v0.23.0\n";
    expect(verifyGoModContent(staleGoMod, goPlan)[0]?.status).toBe("failed");

    expect(verifyGoModContent(null, goPlan)[0]?.status).toBe("unverifiable");
  });

  test("buildWorkspaceCacheDirName keeps root repos unchanged and flattens subdirectory manifests", async () => {
    const { buildWorkspaceCacheDirName } = await import(
      "../../src/services/remediation/workspace.ts"
    );
    expect(buildWorkspaceCacheDirName("acme-org/demo-monorepo", "")).toBe(
      "acme-org__demo-monorepo",
    );
    expect(buildWorkspaceCacheDirName("acme-org/demo-monorepo")).toBe(
      "acme-org__demo-monorepo",
    );
    expect(
      buildWorkspaceCacheDirName(
        "acme-org/demo-monorepo",
        "services/mock-api",
      ),
    ).toBe("acme-org__demo-monorepo__services__mock-api");
  });

  test("extractCopilotSummaryForPr returns empty string for timed-out/cancelled CLI traces", () => {
    const cancelledOutput = [
      " $ Shell Generate a clean dependency resolution in a temporary directory 1 line… 2m 8s",
      "   mkdir -p .domutils-resolution && npm install --prefix .domutils-resolution --package-lock-only",
      "",
      " ✗ Read shell output Waiting up to 120 seconds for command output Operation aborted by user   1m 14s",
      "",
      " ● Operation cancelled by user",
      "",
      "Exiting…",
      "",
      "Changes    +18 -2",
      "AI Credits 7.82 (10m 51s)",
    ].join("\n");

    expect(extractCopilotSummaryForPr(cancelledOutput)).toBe("");
  });

  test("buildDraftPrBody renders multiple deduplicated upstreamContexts cleanly", () => {
    const body = buildDraftPrBody({
      plan: samplePlan,
      baseBranch: "develop",
      remediationBranch: "fix/vuln-batch-2pkgs-12345678",
      upstreamContexts: [
        {
          repository: "acme-org/ux-core",
          status: "NO_UPSTREAM_FIX_AVAILABLE",
          reason: "No upstream parent release fixes domutils.",
        },
        {
          repository: "acme-org/ux-shell",
          status: "NO_UPSTREAM_FIX_AVAILABLE",
          reason: "Published ux-core tooling still requires domutils 2.x/3.x.",
        },
        {
          repository: "acme-org/ux-core",
          status: "NO_UPSTREAM_FIX_AVAILABLE",
          reason: "Duplicate entry should be ignored.",
        },
      ],
    });

    expect(body).toContain(
      "combines fallbacks from 2 upstream owned libraries (`acme-org/ux-core`, `acme-org/ux-shell`)",
    );
    expect(body).toContain("### `acme-org/ux-core`");
    expect(body).toContain("### `acme-org/ux-shell`");
    expect(body).not.toContain("Duplicate entry should be ignored.");
  });
});
