import { describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { RemediationStore } from "../../src/db/remediation-store.ts";
import { RunsStore } from "../../src/db/runs-store.ts";
import {
  mergeRemediationPlans,
  planRemediations,
  type RemediationPlan,
} from "../../src/domain/remediation-plan.ts";
import { createApp } from "../../src/http/app.ts";
import {
  ensureCleanWorkspaceBranch,
  inspectPackageScripts,
  type CommandRunner,
} from "../../src/services/remediation/workspace.ts";
import { saveRunArtifact } from "../../src/shared/runs.ts";
import { runCommand } from "../../src/shared/exec.ts";

const samplePlan: RemediationPlan = {
  dedupKey: "remediate:acme-org/shared-utils:shell-quote@1.8.4",
  targetRepo: "acme-org/shared-utils",
  branch: "main",
  ownership: "owned-library",
  maxSeverity: "CRITICAL",
  packageCount: 1,
  cveCount: 1,
  findingCount: 1,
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
      cves: ["CVE-2026-102422"],
      cveDetails: [{ name: "CVE-2026-102422", severity: "CRITICAL" }],
      findingIds: ["f-1"],
    },
  ],
  cves: ["CVE-2026-102422"],
  cveDetails: [{ name: "CVE-2026-102422", severity: "CRITICAL" }],
  findingIds: ["f-1"],
};

describe("http/remediation", () => {
  test("POST /api/remediation/patch enforces credit and retry budgets", async () => {
    const mockExec: CommandRunner = async () => ({
      exitCode: 0,
      stdout: "",
      stderr: "",
      timedOut: false,
    });
    const app = createApp({ exec: mockExec, enableLogging: false });

    const budgetRes = await app.request("/api/remediation/patch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        runId: "test-budget",
        workspacePath: "C:\\fake",
        plan: samplePlan,
        attempt: 2,
        maxRetries: 3,
        creditBudget: 10,
        creditsUsed: 10,
        dryRun: true,
        persist: false,
      }),
    });
    expect(budgetRes.status).toBe(429);
    const budgetBody = (await budgetRes.json()) as {
      ok: boolean;
      code: string;
      budgetExceeded: boolean;
      creditsRemaining: number;
    };
    expect(budgetBody.ok).toBe(false);
    expect(budgetBody.code).toBe("BUDGET_EXCEEDED");
    expect(budgetBody.budgetExceeded).toBe(true);
    expect(budgetBody.creditsRemaining).toBe(0);

    const retryRes = await app.request("/api/remediation/patch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        runId: "test-retry",
        workspacePath: "C:\\fake",
        plan: samplePlan,
        attempt: 4,
        maxRetries: 3,
        creditBudget: 30,
        creditsUsed: 3,
        dryRun: true,
        persist: false,
      }),
    });
    expect(retryRes.status).toBe(429);
    const retryBody = (await retryRes.json()) as {
      ok: boolean;
      code: string;
      retryLimitReached: boolean;
    };
    expect(retryBody.ok).toBe(false);
    expect(retryBody.code).toBe("RETRY_LIMIT_REACHED");
    expect(retryBody.retryLimitReached).toBe(true);
  });

  test("POST /api/remediation/patch returns 503 when Copilot CLI is unavailable (ENOENT or exit 127)", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-copilot-missing-"));
    try {
      const enoentExec: CommandRunner = async (cmd) => {
        if (cmd[0] === "copilot") {
          throw new Error("spawn copilot ENOENT");
        }
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };
      const app1 = createApp({ exec: enoentExec, enableLogging: false });
      const res1 = await app1.request("/api/remediation/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-missing-enoent",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(res1.status).toBe(503);
      const body1 = (await res1.json()) as {
        ok: boolean;
        code: string;
        creditsSpentThisAttempt: number;
        error: string;
        hint: string;
      };
      expect(body1.ok).toBe(false);
      expect(body1.code).toBe("COPILOT_CLI_UNAVAILABLE");
      expect(body1.creditsSpentThisAttempt).toBe(0);
      expect(body1.error).toContain("Failed to launch Copilot CLI");
      expect(body1.hint).toContain("WSL");

      const exit127Exec: CommandRunner = async (cmd) => {
        if (cmd[0] === "copilot") {
          return {
            exitCode: 127,
            stdout: "",
            stderr: "sh: 1: copilot: command not found\n",
            timedOut: false,
          };
        }
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };
      const app2 = createApp({ exec: exit127Exec, enableLogging: false });
      const res2 = await app2.request("/api/remediation/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-missing-127",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(res2.status).toBe(503);
      const body2 = (await res2.json()) as {
        ok: boolean;
        code: string;
        creditsSpentThisAttempt: number;
      };
      expect(body2.ok).toBe(false);
      expect(body2.code).toBe("COPILOT_CLI_UNAVAILABLE");
      expect(body2.creditsSpentThisAttempt).toBe(0);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/patch returns 401/504/502 on auth, timeout, and CLI failures", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-copilot-err-"));
    try {
      const makeApp = (copilotResult: {
        exitCode: number;
        stdout: string;
        stderr: string;
        timedOut: boolean;
      }) =>
        createApp({
          exec: async (cmd) =>
            cmd[0] === "copilot"
              ? copilotResult
              : { exitCode: 0, stdout: "", stderr: "", timedOut: false },
          enableLogging: false,
        });

      const authRes = await makeApp({
        exitCode: 1,
        stdout: "",
        stderr: "Error: not logged in to GitHub Copilot",
        timedOut: false,
      }).request("/api/remediation/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-auth",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(authRes.status).toBe(401);
      expect(((await authRes.json()) as { code: string }).code).toBe(
        "COPILOT_NOT_AUTHENTICATED",
      );

      const timeoutRes = await makeApp({
        exitCode: 1,
        stdout: "",
        stderr: "",
        timedOut: true,
      }).request("/api/remediation/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-timeout",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(timeoutRes.status).toBe(504);
      expect(((await timeoutRes.json()) as { code: string }).code).toBe(
        "COPILOT_CLI_TIMEOUT",
      );

      const failRes = await makeApp({
        exitCode: 1,
        stdout: "",
        stderr: "Unexpected Copilot model error",
        timedOut: false,
      }).request("/api/remediation/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-fail",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(failRes.status).toBe(502);
      expect(((await failRes.json()) as { code: string }).code).toBe(
        "COPILOT_CLI_FAILED",
      );
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/verify checks lockfile and runs commands via mocked exec", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-verify-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "@acme-org/shared-utils",
          scripts: { test: "echo ok" },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "@acme-org/shared-utils" },
            "node_modules/shell-quote": { version: "1.11.0" },
          },
        }),
      );

      const calls: string[][] = [];
      const mockExec: CommandRunner = async (cmd) => {
        calls.push(cmd);
        if (cmd[0] === "git" && cmd[1] === "status") {
          return {
            exitCode: 0,
            stdout: " M package.json\n M package-lock.json\n",
            stderr: "",
            timedOut: false,
          };
        }
        return {
          exitCode: 0,
          stdout: "all tests passed\n",
          stderr: "",
          timedOut: false,
        };
      };

      const app = createApp({ exec: mockExec, enableLogging: false });
      const res = await app.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-verify",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        passed: boolean;
        lockfilePassed: boolean;
        changedFiles: string[];
        commands: Array<{ command: string; passed: boolean }>;
      };
      expect(body.ok).toBe(true);
      expect(body.passed).toBe(true);
      expect(body.lockfilePassed).toBe(true);
      expect(body.changedFiles).toEqual(["package.json", "package-lock.json"]);
      expect(body.commands).toHaveLength(1);
      expect(body.commands[0]?.command).toBe("npm test");
      expect(body.commands[0]?.passed).toBe(true);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/verify does not recommend a PR when the lockfile was deleted", async () => {
    const workspacePath = await mkdtemp(join(tmpdir(), "task-pilot-missing-lock-"));
    try {
      const app = createApp({
        exec: async (cmd) => ({
          exitCode: 0, stdout: cmd[1] === "status" ? " D package-lock.json\n" : "", stderr: "", timedOut: false,
        }),
        enableLogging: false,
      });
      const res = await app.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          workspacePath, plan: { ...samplePlan, ownership: "consumer-repo" }, persist: false,
        }),
      });
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({
        hasGitChanges: true, passed: false, nextAction: "retry_patch",
        lockfilePassed: false, lockfileStatus: "unverifiable",
        failureSummary: expect.stringContaining("Missing package-lock.json"),
      });
    } finally {
      await rm(workspacePath, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/verify signals fallback_to_consumers when owned-library has no changes or only overrides target", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-verify-fallback-"));
    try {
      const basePkg = JSON.stringify({
        name: "@acme-org/shared-utils",
        dependencies: { "webpack-dev-server": "^5.2.5" },
        scripts: { test: "echo ok" },
      });
      await Bun.write(join(tempDir, "package.json"), basePkg);
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "@acme-org/shared-utils" },
            "node_modules/shell-quote": { version: "1.8.4" },
          },
        }),
      );

      // Case 1: Copilot made no edits because upstream parent cannot fix the CVE
      const noChangesApp = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "git" && cmd[1] === "status") {
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
          }
          return { exitCode: 0, stdout: "ok\n", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res1 = await noChangesApp.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-fallback-nochange",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(res1.status).toBe(200);
      const body1 = (await res1.json()) as {
        passed: boolean;
        hasGitChanges: boolean;
        fallbackToConsumers: boolean;
        fallbackReason: string | null;
        fallbackPlans: Array<{
          targetRepo: string;
          ownership: string;
          packages: Array<{ attributionSource: string; strategy: string }>;
        }>;
        nextAction: string;
      };
      expect(body1.passed).toBe(false);
      expect(body1.hasGitChanges).toBe(false);
      expect(body1.fallbackToConsumers).toBe(true);
      expect(body1.nextAction).toBe("fallback_to_consumers");
      expect(body1.fallbackReason).toContain("No upstream dependency changes");
      expect(body1.fallbackPlans).toHaveLength(1);
      expect(body1.fallbackPlans[0]?.targetRepo).toBe("acme-org/web-app");
      expect(body1.fallbackPlans[0]?.ownership).toBe("consumer-repo");
      expect(body1.fallbackPlans[0]?.packages[0]?.attributionSource).toBe(
        "consumer-fallback",
      );
      expect(body1.fallbackPlans[0]?.packages[0]?.strategy).toBe("upgrade_direct");

      // Case 1b: Copilot explicitly reports RANGE_ALREADY_SATISFIED with no edits
      const res1b = await noChangesApp.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-fallback-range-satisfied",
          workspacePath: tempDir,
          plan: samplePlan,
          copilotStructuredOutput: {
            status: "RANGE_ALREADY_SATISFIED",
            impactScope: "PUBLISHED_RUNTIME",
            repository: samplePlan.targetRepo,
            vulnerablePackage: "shell-quote",
            changedFiles: [],
            validation: {
              build: "passed",
              tests: "passed",
              dependencyCheck: "failed",
            },
            downstreamUpdateRequired: true,
            prReady: false,
            reason:
              "Declared transitive ranges already permit patched shell-quote 1.11.0; refresh downstream consumer lockfile.",
          },
          persist: false,
        }),
      });
      expect(res1b.status).toBe(200);
      const body1b = (await res1b.json()) as {
        passed: boolean;
        copilotStatus: string | null;
        fallbackToConsumers: boolean;
        fallbackReason: string | null;
        fallbackPlans: Array<{ targetRepo: string }>;
        nextAction: string;
      };
      expect(body1b.passed).toBe(false);
      expect(body1b.copilotStatus).toBe("RANGE_ALREADY_SATISFIED");
      expect(body1b.fallbackToConsumers).toBe(true);
      expect(body1b.nextAction).toBe("fallback_to_consumers");
      expect(body1b.fallbackReason).toContain(
        "Declared transitive ranges already permit patched shell-quote 1.11.0",
      );
      expect(body1b.fallbackPlans.map((p) => p.targetRepo)).toEqual([
        "acme-org/web-app",
      ]);

      // Case 2: Copilot added overrides-only patch for target package without changing dependencies
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "@acme-org/shared-utils",
          dependencies: { "webpack-dev-server": "^5.2.5" },
          overrides: { "shell-quote": "^1.11.0" },
          scripts: { test: "echo ok" },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "@acme-org/shared-utils" },
            "node_modules/shell-quote": { version: "1.12.0" },
          },
        }),
      );

      const overridesOnlyApp = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "git" && cmd[1] === "status") {
            return {
              exitCode: 0,
              stdout: " M package.json\n M package-lock.json\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "show" && cmd[2] === "HEAD:package.json") {
            return { exitCode: 0, stdout: basePkg, stderr: "", timedOut: false };
          }
          return { exitCode: 0, stdout: "ok\n", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res2 = await overridesOnlyApp.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-fallback-override",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(res2.status).toBe(200);
      const body2 = (await res2.json()) as {
        passed: boolean;
        downstreamEffective: boolean;
        fallbackToConsumers: boolean;
        fallbackReason: string | null;
        nextAction: string;
      };
      expect(body2.passed).toBe(false);
      expect(body2.downstreamEffective).toBe(false);
      expect(body2.fallbackToConsumers).toBe(true);
      expect(body2.nextAction).toBe("fallback_to_consumers");
      expect(body2.fallbackReason).toContain("overrides");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/verify returns 500 when git status fails instead of silently succeeding", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-verify-giterr-"));
    try {
      const mockExec: CommandRunner = async () => ({
        exitCode: 128,
        stdout: "",
        stderr: "fatal: not a git repository",
        timedOut: false,
      });
      const app = createApp({ exec: mockExec, enableLogging: false });
      const res = await app.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-verify-giterr",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(res.status).toBe(500);
      const body = (await res.json()) as { ok: boolean; error: string };
      expect(body.ok).toBe(false);
      expect(body.error).toContain("git status failed");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/pr supports dryRun report generation without pushing", async () => {
    const app = createApp({ enableLogging: false });
    const res = await app.request("/api/remediation/pr", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        runId: "test-pr-dryrun",
        workspacePath: "",
        plan: samplePlan,
        remediationBranch: "fix/vuln-shell-quote-1-11-0-deadbeef",
        dryRun: true,
        persist: false,
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      dryRun: boolean;
      title: string;
      body: string;
      prUrl: string | null;
    };
    expect(body.ok).toBe(true);
    expect(body.dryRun).toBe(true);
    expect(body.prUrl).toBeNull();
    expect(body.title).toContain("shell-quote");
    expect(body.body).toContain("CVE-2026-102422");
  });

  test("POST /api/remediation/pr embeds upstreamContext triage rationale into consumer PR body", async () => {
    const app = createApp({ enableLogging: false });
    const res = await app.request("/api/remediation/pr", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        runId: "test-pr-upstream-ctx",
        workspacePath: "",
        plan: {
          ...samplePlan,
          targetRepo: "acme-org/web-app",
          ownership: "consumer-repo",
          consumers: ["acme-org/web-app"],
        },
        remediationBranch: "fix/vuln-shell-quote-1-11-0-consumer",
        copilotSummary: "Refreshed package-lock.json so shell-quote resolves to 1.12.0.",
        upstreamContext: {
          repository: "acme-org/shared-utils",
          status: "RANGE_ALREADY_SATISFIED",
          reason:
            "webpack-dev-server@6.0.0 -> launch-editor@2.14.1 already allows shell-quote@^1.8.4; no library release needed.",
          copilotSummary:
            "$ Shell git status\n\n`RANGE_ALREADY_SATISFIED`: webpack-dev-server@6.0.0 -> launch-editor@2.14.1 allows shell-quote@^1.8.4 and 1.11.0 is published.\n\nChanges +0 -0",
        },
        dryRun: true,
        persist: false,
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; body: string };
    expect(body.ok).toBe(true);
    expect(body.body).toContain("## Upstream Triage Context");
    expect(body.body).toContain("`acme-org/shared-utils`");
    expect(body.body).toContain("`RANGE_ALREADY_SATISFIED`");
    expect(body.body).toContain("no library release needed");
    expect(body.body).toContain("### Upstream Analysis");
    expect(body.body).toContain("1.11.0 is published");
    expect(body.body).toContain("## Upgrade Rationale & Copilot Summary");
    expect(body.body).toContain("Refreshed package-lock.json");
  });

  test("POST /api/remediation/workspaces/prepare defers npm install by default and reuses cached workspace", async () => {
    const cacheRoot = await mkdtemp(join(tmpdir(), "task-pilot-ws-cache-"));
    try {
      const commands: string[][] = [];
      const mockExec: CommandRunner = async (cmd) => {
        commands.push(cmd);
        // Simulate `gh repo clone <repo> <dir>` creating .git and package.json
        if (cmd[0] === "gh" && cmd[1] === "repo" && cmd[2] === "clone") {
          const targetDir = cmd[4]!;
          await mkdir(join(targetDir, ".git"), { recursive: true });
          await Bun.write(
            join(targetDir, "package.json"),
            JSON.stringify({ name: "@acme-org/shared-utils", scripts: { test: "echo ok" } }),
          );
        }
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };

      const app = createApp({ exec: mockExec, enableLogging: false });

      // 1st run: cold clone, defers npm install by default (avoids JFrog 403 on unpatched critical CVEs)
      const firstRes = await app.request("/api/remediation/workspaces/prepare", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "run-1",
          plans: [samplePlan],
          workspacesRoot: cacheRoot,
        }),
      });
      expect(firstRes.status).toBe(200);
      const firstBody = (await firstRes.json()) as {
        ok: boolean;
        preparedCount: number;
        cacheHits: number;
        workspaces: Array<{
          targetRepo: string;
          cacheHit: boolean;
          depsInstalled: boolean;
          workspacePath: string;
        }>;
      };
      expect(firstBody.ok).toBe(true);
      expect(firstBody.preparedCount).toBe(1);
      expect(firstBody.cacheHits).toBe(0);
      expect(firstBody.workspaces[0]?.cacheHit).toBe(false);
      expect(firstBody.workspaces[0]?.depsInstalled).toBe(false);
      expect(commands.some((c) => c[0] === "gh" && c[1] === "repo" && c[2] === "clone")).toBe(true);
      expect(commands.some((c) => c[0] === "npm" && c[1] === "install")).toBe(false);

      // 2nd run: cache hit (no gh repo clone, clears cached node_modules, still defers npm install by default)
      const cachedNodeModules = join(firstBody.workspaces[0]!.workspacePath, "node_modules");
      await mkdir(cachedNodeModules, { recursive: true });
      await Bun.write(join(cachedNodeModules, ".package-lock.json"), "{}");
      commands.length = 0;
      const secondRes = await app.request("/api/remediation/workspaces/prepare", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "run-2",
          plans: [samplePlan],
          workspacesRoot: cacheRoot,
        }),
      });
      expect(secondRes.status).toBe(200);
      const secondBody = (await secondRes.json()) as typeof firstBody;
      expect(secondBody.ok).toBe(true);
      expect(secondBody.cacheHits).toBe(1);
      expect(secondBody.workspaces[0]?.cacheHit).toBe(true);
      expect(secondBody.workspaces[0]?.depsInstalled).toBe(false);
      expect(secondBody.workspaces[0]?.workspacePath).toBe(firstBody.workspaces[0]?.workspacePath);
      expect(commands.some((c) => c[0] === "gh" && c[1] === "repo" && c[2] === "clone")).toBe(false);
      expect(commands.some((c) => c[0] === "git" && c[1] === "clean" && c[2] === "-fd")).toBe(true);
      expect(await Bun.file(join(cachedNodeModules, ".package-lock.json")).exists()).toBe(false);
      expect(commands.some((c) => c[0] === "git" && c[1] === "fetch")).toBe(true);
      expect(commands.some((c) => c[0] === "npm" && c[1] === "install")).toBe(false);

      // 3rd run: explicit opt-in installDeps: true runs npm install
      commands.length = 0;
      const thirdRes = await app.request("/api/remediation/workspaces/prepare", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "run-3",
          plans: [samplePlan],
          workspacesRoot: cacheRoot,
          installDeps: true,
        }),
      });
      expect(thirdRes.status).toBe(200);
      const thirdBody = (await thirdRes.json()) as typeof firstBody;
      expect(thirdBody.ok).toBe(true);
      expect(thirdBody.workspaces[0]?.depsInstalled).toBe(true);
      expect(commands.some((c) => c[0] === "npm" && c[1] === "install")).toBe(true);
    } finally {
      await rm(cacheRoot, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/patch defaults Copilot --model to fusion and respects env/request overrides", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-copilot-model-"));
    const prevEnvModel = process.env.TASKPILOT_COPILOT_MODEL;
    try {
      const copilotCalls: string[][] = [];
      const mockExec: CommandRunner = async (cmd) => {
        if (cmd[0] === "copilot") {
          copilotCalls.push(cmd);
        }
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };
      const app = createApp({ exec: mockExec, enableLogging: false });

      // 1. Default: no env var, no request model -> --model fusion
      delete process.env.TASKPILOT_COPILOT_MODEL;
      const resDefault = await app.request("/api/remediation/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-model-default",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(resDefault.status).toBe(200);
      expect(copilotCalls[0]?.slice(-2)).toEqual(["--model", "fusion"]);

      // 2. Env var override -> --model claude-sonnet-4.5
      process.env.TASKPILOT_COPILOT_MODEL = "claude-sonnet-4.5";
      const resEnv = await app.request("/api/remediation/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-model-env",
          workspacePath: tempDir,
          plan: samplePlan,
          persist: false,
        }),
      });
      expect(resEnv.status).toBe(200);
      expect(copilotCalls[1]?.slice(-2)).toEqual(["--model", "claude-sonnet-4.5"]);

      // 3. Explicit request model overrides env var -> --model gpt-5
      const resInput = await app.request("/api/remediation/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-model-input",
          workspacePath: tempDir,
          plan: samplePlan,
          model: "gpt-5",
          persist: false,
        }),
      });
      expect(resInput.status).toBe(200);
      expect(copilotCalls[2]?.slice(-2)).toEqual(["--model", "gpt-5"]);
    } finally {
      if (prevEnvModel === undefined) {
        delete process.env.TASKPILOT_COPILOT_MODEL;
      } else {
        process.env.TASKPILOT_COPILOT_MODEL = prevEnvModel;
      }
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/verify fails on silent webpack compilation errors even with exitCode 0", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-silent-build-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "web-app-bar",
          scripts: { build: "webpack", test: "jest" },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "web-app-bar" },
            "node_modules/shell-quote": { version: "1.12.0" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        targetRepo: "acme-org/web-app",
        ownership: "consumer-repo",
      };

      const mockExec: CommandRunner = async (cmd) => {
        if (cmd[0] === "git" && cmd[1] === "status") {
          return {
            exitCode: 0,
            stdout: " M package-lock.json\n",
            stderr: "",
            timedOut: false,
          };
        }
        if (cmd.join(" ").includes("npm run build")) {
          return {
            exitCode: 0,
            stdout:
              "ERROR in ./src/index.ts:1:1\nModule not found: Error: Can't resolve 'missing-dep'\n\u001b[1muxEmbeddedOperationbar\u001b[39m (webpack 5.105.4) compiled with \u001b[1m\u001b[31m61 errors\u001b[39m\u001b[22m in 17741 ms\n",
            stderr: "(node:123) [DEP0187] DeprecationWarning: fs.existsSync\n",
            timedOut: false,
          };
        }
        return { exitCode: 0, stdout: "ok\n", stderr: "", timedOut: false };
      };

      const app = createApp({ exec: mockExec, enableLogging: false });
      const res = await app.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-silent-build",
          workspacePath: tempDir,
          plan: consumerPlan,
          persist: false,
        }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        passed: boolean;
        commands: Array<{ command: string; exitCode: number; passed: boolean; stderrTail: string }>;
        failureSummary: string | null;
      };
      expect(body.passed).toBe(false);
      expect(body.commands[0]?.command).toBe("npm run build");
      expect(body.commands[0]?.exitCode).toBe(0);
      expect(body.commands[0]?.passed).toBe(false);
      expect(body.commands[0]?.stderrTail).toContain("61 compilation error(s)");
      expect(body.failureSummary).toContain("silent build/compilation error");
      expect(body.failureSummary).toContain("Module not found: Error: Can't resolve 'missing-dep'");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/verify short-circuits build commands and returns stop_blocked on REGISTRY_BLOCKED_UNRELATED with no changes", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-verify-blocked-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "web-app-bar",
          scripts: { build: "mmscore build", test: "jest" },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "web-app-bar" },
            "node_modules/shell-quote": { version: "1.8.4" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        targetRepo: "acme-org/web-app-bar",
        ownership: "consumer-repo",
        consumers: ["acme-org/web-app-bar"],
      };

      const executedCommands: string[][] = [];
      const mockExec: CommandRunner = async (cmd) => {
        executedCommands.push(cmd);
        if (cmd[0] === "git" && cmd[1] === "status") {
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        }
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };

      const app = createApp({ exec: mockExec, enableLogging: false });
      const res = await app.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-verify-blocked",
          workspacePath: tempDir,
          plan: consumerPlan,
          copilotStructuredOutput: {
            status: "REGISTRY_BLOCKED_UNRELATED",
            impactScope: "BUILD_OR_DEV",
            repository: consumerPlan.targetRepo,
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
            reason:
              "Lockfile refresh selected shell-quote 1.12.0, but npm install was blocked by JFrog 403.",
          },
          persist: false,
        }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        passed: boolean;
        copilotStatus: string | null;
        nextAction: string;
        commands: unknown[];
        failureSummary: string | null;
      };
      expect(body.passed).toBe(false);
      expect(body.copilotStatus).toBe("REGISTRY_BLOCKED_UNRELATED");
      expect(body.nextAction).toBe("stop_blocked");
      expect(body.commands).toEqual([]);
      expect(
        executedCommands.some((c) => c.join(" ").includes("npm run build")),
      ).toBe(false);
      expect(body.failureSummary).toContain("[REGISTRY_BLOCKED_UNRELATED]");
      expect(body.failureSummary).toContain("websocket-driver@0.7.5 -> 0.8.0");
      expect(body.failureSummary).not.toContain("mmscore");
      expect(body.failureSummary).not.toContain("No git file changes");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  const copilotTrailer = "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>";
  const otherTrailer = "Co-authored-by: Contributor <contributor@example.test>";
  const customMessage = "Update dependencies\n\nKeep this explanation.";
  test.each([
    { name: "default message", commitMessage: undefined, expected: `Fix dependency\n\n${copilotTrailer}` },
    { name: "custom message", commitMessage: `${customMessage}\n\n${otherTrailer}`, expected: `${customMessage}\n\n${otherTrailer}\n${copilotTrailer}` },
    { name: "existing Copilot credit", commitMessage: `${customMessage}\n\n${copilotTrailer}\n${otherTrailer}`, expected: `${customMessage}\n\n${copilotTrailer}\n${otherTrailer}` },
  ])("POST /api/remediation/pr credits Copilot once: $name", async ({ commitMessage, expected }) => {
    const workspacePath = await mkdtemp(join(tmpdir(), "task-pilot-pr-credit-"));
    const runId = `test-pr-credit-${crypto.randomUUID()}`;
    try {
      const git = (...args: string[]) => runCommand([
        "git", "-c", "user.name=Test", "-c", "user.email=test@example.test",
        "-c", "commit.gpgSign=false", ...args,
      ], { cwd: workspacePath });
      expect((await git("init", "--template=")).exitCode).toBe(0);
      await Bun.write(join(workspacePath, "patch.txt"), "verified change\n");
      const exec: CommandRunner = async ([bin, ...args]) => {
        if (bin === "git" && args[0] !== "push") return git(...args);
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };
      const app = createApp({ exec, enableLogging: false });
      const res = await app.request("/api/remediation/pr", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId, workspacePath, plan: samplePlan, remediationBranch: "fix/credit",
          title: "Fix dependency", commitMessage, persist: false,
        }),
      });
      expect(res.status).toBe(200);
      const message = await git("log", "-1", "--format=%B");
      expect(message.exitCode).toBe(0);
      expect(message.stdout.trimEnd()).toBe(expected);
    } finally {
      await rm(workspacePath, { recursive: true, force: true });
      await rm(join(process.cwd(), ".runs", runId), { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/pr force-pushes, updates existing open PR in-place, and persists pr-result artifact", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-pr-update-"));
    const runId = `test-pr-update-${Date.now()}`;
    try {
      const commands: string[][] = [];
      const mockExec: CommandRunner = async (cmd) => {
        commands.push(cmd);
        if (cmd[0] === "git" && cmd[1] === "status") {
          return { exitCode: 0, stdout: " M package-lock.json\n", stderr: "", timedOut: false };
        }
        if (cmd[0] === "git" && cmd[1] === "rev-parse") {
          return { exitCode: 0, stdout: "deadbeef1234\n", stderr: "", timedOut: false };
        }
        if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
          return {
            exitCode: 0,
            stdout: JSON.stringify([{ url: "https://github.com/acme-org/shared-utils/pull/42", number: 42 }]),
            stderr: "",
            timedOut: false,
          };
        }
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };

      const app = createApp({ exec: mockExec, enableLogging: false });
      const res = await app.request("/api/remediation/pr", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId,
          workspacePath: tempDir,
          plan: samplePlan,
          remediationBranch: "fix/vuln-shell-quote-1-11-0-2ed78cc0",
          persist: true,
        }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        prUrl: string | null;
        prUpdated: boolean;
        artifacts?: { prReportPath: string; prResultPath?: string };
      };
      expect(body.ok).toBe(true);
      expect(body.prUpdated).toBe(true);
      expect(body.prUrl).toBe("https://github.com/acme-org/shared-utils/pull/42");
      expect(commands.some((c) => c[0] === "git" && c[1] === "push" && c.includes("--force"))).toBe(true);
      expect(commands.some((c) => c[0] === "gh" && c[1] === "pr" && c[2] === "edit")).toBe(true);
      expect(commands.some((c) => c[0] === "gh" && c[1] === "pr" && c[2] === "create")).toBe(false);
      expect(body.artifacts?.prResultPath).toBeTruthy();

      const savedResult = JSON.parse(await Bun.file(body.artifacts!.prResultPath!).text()) as {
        ok: boolean;
        prUpdated: boolean;
        prUrl: string;
      };
      expect(savedResult.ok).toBe(true);
      expect(savedResult.prUpdated).toBe(true);
      expect(savedResult.prUrl).toBe("https://github.com/acme-org/shared-utils/pull/42");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
      await rm(join(process.cwd(), ".runs", runId), { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/pr persists error into pr-result artifact when git push fails", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-pr-fail-"));
    const runId = `test-pr-fail-${Date.now()}`;
    try {
      const mockExec: CommandRunner = async (cmd) => {
        if (cmd[0] === "git" && cmd[1] === "status") {
          return { exitCode: 0, stdout: " M package-lock.json\n", stderr: "", timedOut: false };
        }
        if (cmd[0] === "git" && cmd[1] === "push") {
          return {
            exitCode: 1,
            stdout: "",
            stderr: "! [rejected] fix/vuln -> fix/vuln (non-fast-forward)\n",
            timedOut: false,
          };
        }
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };

      const app = createApp({ exec: mockExec, enableLogging: false });
      const res = await app.request("/api/remediation/pr", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId,
          workspacePath: tempDir,
          plan: samplePlan,
          remediationBranch: "fix/vuln-shell-quote-1-11-0-2ed78cc0",
          persist: true,
        }),
      });
      expect(res.status).toBe(500);

      const prResultPath = join(
        process.cwd(),
        ".runs",
        runId,
        "pr-result-acme-org_shared-utils.json",
      );
      const savedError = JSON.parse(await Bun.file(prResultPath).text()) as {
        ok: boolean;
        error: string;
      };
      expect(savedError.ok).toBe(false);
      expect(savedError.error).toContain("non-fast-forward");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
      await rm(join(process.cwd(), ".runs", runId), { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/run-repo stops early on stop_blocked (forbidden) and escalates on escalate_on_retry", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-run-repo-403-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "web-app-bar",
          scripts: { build: "mmscore build" },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "web-app-bar" },
            "node_modules/shell-quote": { version: "1.8.4" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        targetRepo: "acme-org/web-app-bar",
        ownership: "consumer-repo",
        consumers: ["acme-org/web-app-bar"],
      };

      const workspace = {
        runId: "test-run-repo",
        targetRepo: consumerPlan.targetRepo,
        baseBranch: "develop",
        remediationBranch: "fix/vuln-shell-quote-1-11-0-test",
        workspacePath: tempDir,
        cacheHit: true,
        depsInstalled: false,
        installDurationMs: 0,
        packageName: "web-app-bar",
        detectedScripts: ["build"],
        recommendedVerifyCommands: ["npm run build"],
        plan: consumerPlan,
      };

      const blockedOutput = `\`\`\`json\n${JSON.stringify({
        status: "REGISTRY_BLOCKED_UNRELATED",
        impactScope: "BUILD_OR_DEV",
        repository: consumerPlan.targetRepo,
        vulnerablePackage: "shell-quote",
        changedFiles: [],
        validation: {
          build: "not_run",
          tests: "not_run",
          dependencyCheck: "not_run",
        },
        downstreamUpdateRequired: false,
        prReady: false,
        blockedPackages: ["websocket-driver@0.7.5 -> 0.8.0"],
        reason: "Blocked by JFrog 403 on websocket-driver@0.7.5.",
      })}\n\`\`\`\nAI Credits 2.5`;

      // Case 1: forbidden -> stops after 1 attempt even with maxRetries=3
      const promptsForbidden: string[] = [];
      const app1 = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "copilot") {
            const pIdx = cmd.indexOf("-p");
            promptsForbidden.push(pIdx >= 0 ? (cmd[pIdx + 1] ?? "") : "");
            return { exitCode: 0, stdout: blockedOutput, stderr: "", timedOut: false };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res1 = await app1.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-run-repo-forbidden",
          workspace,
          maxRetries: 3,
          creditBudget: 30,
          unrelated403Policy: "forbidden",
          dryRun: true,
          persist: false,
        }),
      });
      expect(res1.status).toBe(422);
      expect(promptsForbidden).toHaveLength(1);
      expect(promptsForbidden[0]).toContain("**Unrelated 403 Scope Expansion**: `forbidden`");

      // Case 2: escalate_on_retry -> attempt 1 forbidden, attempt 2 escalates to allowed, then stops if still blocked
      const promptsEscalate: string[] = [];
      const app2 = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "copilot") {
            const pIdx = cmd.indexOf("-p");
            promptsEscalate.push(pIdx >= 0 ? (cmd[pIdx + 1] ?? "") : "");
            return { exitCode: 0, stdout: blockedOutput, stderr: "", timedOut: false };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res2 = await app2.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-run-repo-escalate",
          workspace,
          maxRetries: 3,
          creditBudget: 30,
          unrelated403Policy: "escalate_on_retry",
          dryRun: true,
          persist: false,
        }),
      });
      expect(res2.status).toBe(422);
      expect(promptsEscalate).toHaveLength(2);
      expect(promptsEscalate[0]).toContain("**Unrelated 403 Scope Expansion**: `forbidden`");
      expect(promptsEscalate[1]).toContain("**Unrelated 403 Scope Expansion**: `allowed`");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/rescue enforces per-hook (10 cr) and total repo credit limits", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-rescue-budget-"));
    try {
      const app = createApp({
        exec: async () => ({
          exitCode: 0,
          stdout: [
            "Fixed npm cache.",
            "```json",
            JSON.stringify({
              outcome: "RECOVERED",
              summary: "Cleared broken npm cache and reinstalled cleanly.",
            }),
            "```",
            "AI Credits 3.2",
          ].join("\n"),
          stderr: "",
          timedOut: false,
        }),
        enableLogging: false,
      });

      // Remaining repo budget is 6 (30 - 24), so effectiveCreditLimit is min(10, 6) = 6
      const okRes = await app.request("/api/remediation/rescue", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-rescue-ok",
          stage: "prepare",
          workspacePath: tempDir,
          plan: samplePlan,
          errorOutput: "npm ERR! ENOENT",
          rescueCreditBudget: 10,
          creditBudget: 30,
          creditsUsed: 24,
          persist: false,
        }),
      });
      expect(okRes.status).toBe(200);
      const okBody = (await okRes.json()) as {
        ok: boolean;
        outcome: string;
        effectiveCreditLimit: number;
        creditsSpent: number;
        creditsUsed: number;
        creditsRemaining: number;
      };
      expect(okBody.ok).toBe(true);
      expect(okBody.outcome).toBe("RECOVERED");
      expect(okBody.effectiveCreditLimit).toBe(6);
      expect(okBody.creditsSpent).toBe(3.2);
      expect(okBody.creditsUsed).toBe(27.2);
      expect(okBody.creditsRemaining).toBe(2.8);

      // Exhausted repo budget -> 429 BUDGET_EXCEEDED without invoking Copilot
      const exhaustedRes = await app.request("/api/remediation/rescue", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-rescue-exhausted",
          stage: "verify",
          workspacePath: tempDir,
          plan: samplePlan,
          errorOutput: "sh: 1: mmscore: not found",
          rescueCreditBudget: 10,
          creditBudget: 30,
          creditsUsed: 30,
          persist: false,
        }),
      });
      expect(exhaustedRes.status).toBe(429);
      const exhaustedBody = (await exhaustedRes.json()) as {
        ok: boolean;
        budgetExceeded: boolean;
        code: string;
        creditsSpent: number;
      };
      expect(exhaustedBody.ok).toBe(false);
      expect(exhaustedBody.budgetExceeded).toBe(true);
      expect(exhaustedBody.code).toBe("BUDGET_EXCEEDED");
      expect(exhaustedBody.creditsSpent).toBe(0);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/workspace/prepare invokes AI prepare rescue on npm install failure and defers 403 to patch", async () => {
    const cacheRoot = await mkdtemp(join(tmpdir(), "task-pilot-prepare-rescue-"));
    try {
      let rescueCalled = false;
      const mockExec: CommandRunner = async (cmd) => {
        if (cmd[0] === "gh" && cmd[1] === "repo" && cmd[2] === "clone") {
          const targetDir = cmd[4]!;
          await mkdir(join(targetDir, ".git"), { recursive: true });
          await Bun.write(
            join(targetDir, "package.json"),
            JSON.stringify({ name: "@acme-org/shared-utils", scripts: { test: "echo ok" } }),
          );
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        }
        if (cmd[0] === "npm" && cmd[1] === "install") {
          return {
            exitCode: 1,
            stdout: "",
            stderr: "npm error 403 Forbidden - websocket-driver-0.7.5.tgz",
            timedOut: false,
          };
        }
        if (cmd[0] === "copilot") {
          rescueCalled = true;
          return {
            exitCode: 0,
            stdout: [
              "JFrog 403 blocked websocket-driver@0.7.5; deferring to patch.",
              "```json",
              JSON.stringify({
                outcome: "DEFER_TO_PATCH",
                summary: "JFrog 403 blocked websocket-driver@0.7.5; defer install to patch stage.",
                nextHints: "Upgrade websocket-driver to 0.8.0 alongside target package.",
                blockedPackages: ["websocket-driver@0.7.5 -> 0.8.0"],
              }),
              "```",
              "AI Credits 1.8",
            ].join("\n"),
            stderr: "",
            timedOut: false,
          };
        }
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
      };

      const app = createApp({ exec: mockExec, enableLogging: false });
      const res = await app.request("/api/remediation/workspace/prepare", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-prepare-rescue",
          plan: samplePlan,
          workspacesRoot: cacheRoot,
          installDeps: true,
          enableAiRescue: true,
          rescueCreditBudget: 10,
          creditBudget: 30,
          persist: false,
        }),
      });
      expect(res.status).toBe(200);
      expect(rescueCalled).toBe(true);
      const body = (await res.json()) as {
        ok: boolean;
        depsInstalled: boolean;
        rescueOutcome: string;
        rescueCreditsSpent: number;
        rescueHints: string;
      };
      expect(body.ok).toBe(true);
      expect(body.depsInstalled).toBe(false);
      expect(body.rescueOutcome).toBe("DEFER_TO_PATCH");
      expect(body.rescueCreditsSpent).toBe(1.8);
      expect(body.rescueHints).toContain("websocket-driver@0.7.5 -> 0.8.0");
    } finally {
      await rm(cacheRoot, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/run-repo triggers bounded verify rescue on build failure and re-verifies to Draft PR", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-verify-rescue-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "web-app-bar",
          scripts: { build: "mmscore build" },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "web-app-bar" },
            "node_modules/shell-quote": { version: "1.12.0" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        targetRepo: "acme-org/web-app-bar",
        ownership: "consumer-repo",
        consumers: ["acme-org/web-app-bar"],
      };

      const workspace = {
        runId: "test-verify-rescue",
        targetRepo: consumerPlan.targetRepo,
        baseBranch: "develop",
        remediationBranch: "fix/vuln-shell-quote-1-11-0-rescue",
        workspacePath: tempDir,
        cacheHit: true,
        depsInstalled: false,
        installDurationMs: 0,
        packageName: "web-app-bar",
        detectedScripts: ["build"],
        recommendedVerifyCommands: ["npm run build"],
        plan: consumerPlan,
      };

      let copilotCalls = 0;
      let buildCalls = 0;
      let rescuePromptSeen = "";

      const app = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "copilot") {
            copilotCalls += 1;
            const pIdx = cmd.indexOf("-p");
            const promptText = pIdx >= 0 ? (cmd[pIdx + 1] ?? "") : "";
            if (copilotCalls === 1) {
              // Normal patch attempt
              return {
                exitCode: 0,
                stdout: [
                  "Updated lockfile.",
                  "```json",
                  JSON.stringify({
                    status: "LOCKFILE_REFRESHED",
                    impactScope: "BUILD_OR_DEV",
                    repository: consumerPlan.targetRepo,
                    vulnerablePackage: "shell-quote",
                    changedFiles: ["package-lock.json"],
                    validation: { build: "passed", tests: "not_configured", dependencyCheck: "passed" },
                    downstreamUpdateRequired: false,
                    prReady: true,
                    reason: "Refreshed shell-quote to 1.12.0.",
                  }),
                  "```",
                  "AI Credits 3.0",
                ].join("\n"),
                stderr: "",
                timedOut: false,
              };
            }
            // Second copilot call is the Verify Rescue Hook
            rescuePromptSeen = promptText;
            return {
              exitCode: 0,
              stdout: [
                "Re-synced node_modules so mmscore binary is installed.",
                "```json",
                JSON.stringify({
                  outcome: "RECOVERED",
                  summary: "Installed missing mmscore binary and verified npm run build.",
                }),
                "```",
                "AI Credits 2.0",
              ].join("\n"),
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return {
              exitCode: 0,
              stdout: " M package-lock.json\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd.join(" ").includes("npm run build")) {
            buildCalls += 1;
            if (buildCalls === 1) {
              return {
                exitCode: 127,
                stdout: "",
                stderr: "sh: 1: mmscore: not found",
                timedOut: false,
              };
            }
            return {
              exitCode: 0,
              stdout: "Build succeeded",
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-verify-rescue",
          workspace,
          maxRetries: 2,
          creditBudget: 30,
          enableAiRescue: true,
          rescueCreditBudget: 10,
          dryRun: true,
          persist: false,
        }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { ok: boolean; status: string };
      expect(body.ok).toBe(true);
      expect(body.status).toBe("completed");
      expect(copilotCalls).toBe(2);
      expect(buildCalls).toBe(2);
      expect(rescuePromptSeen).toContain("# AI Rescue Escalation (remediation / verify)");
      expect(rescuePromptSeen).toContain("# NPM Remediation Rescue Playbook");
      expect(rescuePromptSeen).not.toContain("name: npm-remediation-rescue");
      expect(rescuePromptSeen).toContain("max **10 credits**");
      expect(rescuePromptSeen).toContain("mmscore: not found");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/verify never passes when copilotStatus is ENVIRONMENT_BLOCKED even with stale git changes", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-verify-blocked-dirty-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "consumer-app",
          scripts: { build: "echo ok", test: "echo ok" },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "consumer-app",
          lockfileVersion: 3,
          packages: {
            "": { name: "consumer-app", version: "1.0.0" },
            "node_modules/ws": { version: "7.5.14" },
          },
        }),
      );

      let buildCalls = 0;
      const app = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "git" && cmd[1] === "status") {
            return {
              exitCode: 0,
              stdout: " M package-lock.json\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd.join(" ").includes("npm run build")) {
            buildCalls += 1;
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        dedupKey: "remediate:acme-org/consumer-app:ws@7.5.11",
        targetRepo: "acme-org/consumer-app",
        ownership: "consumer-repo",
        consumers: ["acme-org/consumer-app"],
        rootComponents: [],
        packages: [
          {
            ...samplePlan.packages[0]!,
            component: "ws",
            version: "7.5.11",
            fixVersion: "7.5.14",
            consumers: ["acme-org/consumer-app"],
            rootComponents: [],
          },
        ],
      };

      const res = await app.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-verify-blocked-dirty",
          workspacePath: tempDir,
          plan: consumerPlan,
          copilotStructuredOutput: {
            status: "ENVIRONMENT_BLOCKED",
            impactScope: "UNKNOWN",
            repository: "acme-org/consumer-app",
            vulnerablePackage: "ws",
            advisories: ["CVE-2026-140009"],
            changedFiles: [],
            prReady: false,
            reason:
              "The worktree has pre-existing uncommitted changes to package-lock.json; remediation was stopped to preserve them.",
          },
          persist: false,
        }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        passed: boolean;
        copilotStatus: string;
        nextAction: string;
        failureSummary: string | null;
      };
      expect(body.passed).toBe(false);
      expect(body.copilotStatus).toBe("ENVIRONMENT_BLOCKED");
      expect(body.nextAction).toBe("stop_blocked");
      expect(body.failureSummary).toContain("[ENVIRONMENT_BLOCKED]");
      expect(buildCalls).toBe(0);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/pr switches to remediationBranch before committing when HEAD is on another branch", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-pr-branch-switch-"));
    try {
      const gitCommands: string[] = [];
      const app = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "git") {
            gitCommands.push(cmd.join(" "));
          }
          if (cmd[0] === "git" && cmd[1] === "rev-parse" && cmd[2] === "--abbrev-ref") {
            return {
              exitCode: 0,
              stdout: "fix/vuln-batch-5pkgs-stale\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return {
              exitCode: 0,
              stdout: " M package-lock.json\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "rev-parse" && cmd[2] === "HEAD") {
            return {
              exitCode: 0,
              stdout: "abc1234\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
            return { exitCode: 0, stdout: "[]", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "create") {
            return {
              exitCode: 0,
              stdout: "https://github.com/acme-org/shared-utils/pull/99\n",
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/pr", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-pr-branch-switch",
          workspacePath: tempDir,
          plan: samplePlan,
          remediationBranch: "fix/vuln-ws-7-5-14-5156d92a",
          persist: false,
        }),
      });
      expect(res.status).toBe(200);
      const checkoutIdx = gitCommands.findIndex((c) =>
        c.includes("git checkout fix/vuln-ws-7-5-14-5156d92a"),
      );
      const addIdx = gitCommands.findIndex((c) => c.startsWith("git add"));
      expect(checkoutIdx).toBeGreaterThanOrEqual(0);
      expect(addIdx).toBeGreaterThan(checkoutIdx);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("ensureCleanWorkspaceBranch resets dirty worktree and checks out target remediationBranch", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-clean-branch-"));
    try {
      await mkdir(join(tempDir, ".git"), { recursive: true });
      const gitCommands: string[] = [];
      const res = await ensureCleanWorkspaceBranch(
        tempDir,
        "fix/vuln-ws-7-5-14-5156d92a",
        "main",
        async (cmd) => {
          gitCommands.push(cmd.join(" "));
          if (cmd[1] === "rev-parse") {
            return {
              exitCode: 0,
              stdout: "fix/vuln-batch-5pkgs-stale\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[1] === "status") {
            return {
              exitCode: 0,
              stdout: " M package-lock.json\n",
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
      );
      expect(res.resetPerformed).toBe(true);
      expect(res.previousBranch).toBe("fix/vuln-batch-5pkgs-stale");
      expect(gitCommands).toContain("git reset --hard");
      expect(gitCommands).toContain("git clean -fd");
      expect(gitCommands).toContain(
        "git checkout -B fix/vuln-ws-7-5-14-5156d92a origin/main",
      );
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/run-repo records real PR error in runsStore so finalize does not overwrite it with Dagu workflow finished", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-run-repo-pr-err-"));
    const runsStore = new RunsStore(":memory:");
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({ name: "consumer-app", scripts: {} }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "consumer-app",
          lockfileVersion: 3,
          packages: {
            "": { name: "consumer-app", version: "1.0.0" },
            "node_modules/ws": { version: "7.5.14" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        dedupKey: "remediate:acme-org/consumer-app:ws@7.5.11",
        targetRepo: "acme-org/consumer-app",
        ownership: "consumer-repo",
        consumers: ["acme-org/consumer-app"],
        rootComponents: [],
        packages: [
          {
            ...samplePlan.packages[0]!,
            component: "ws",
            version: "7.5.11",
            fixVersion: "7.5.14",
            consumers: ["acme-org/consumer-app"],
            rootComponents: [],
          },
        ],
      };

      const workspace = {
        runId: "dagu-test-pr-err",
        targetRepo: consumerPlan.targetRepo,
        baseBranch: "main",
        remediationBranch: "fix/vuln-ws-7-5-14-5156d92a",
        workspacePath: tempDir,
        cacheHit: true,
        depsInstalled: true,
        installDurationMs: 0,
        packageName: "consumer-app",
        detectedScripts: [],
        recommendedVerifyCommands: [],
        plan: consumerPlan,
      };

      const remediationStore = new RemediationStore(runsStore);
      const app = createApp({
        runsStore,
        remediationStore,
        exec: async (cmd) => {
          if (cmd[0] === "copilot") {
            return {
              exitCode: 0,
              stdout:
                'Updated ws.\n```json\n{"status":"LOCKFILE_REFRESHED","impactScope":"CONSUMER_ONLY","repository":"acme-org/consumer-app","vulnerablePackage":"ws","advisories":["CVE-2026-140009"],"changedFiles":["package-lock.json"],"prReady":true}\n```\n',
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return {
              exitCode: 0,
              stdout: " M package-lock.json\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
            return { exitCode: 0, stdout: "[]", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "create") {
            return {
              exitCode: 1,
              stdout: "",
              stderr:
                "pull request create failed: GraphQL: No commits between main and fix/vuln-ws-7-5-14-5156d92a",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "dagu-test-pr-err",
          workspace,
          dryRun: false,
          persist: false,
        }),
      });
      expect(res.status).toBe(500);

      // Simulate Dagu's finalize_run step running with cancelIncomplete: true
      const finRes = await app.request("/api/remediation/finalize", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "dagu-test-pr-err",
          cancelIncomplete: true,
          message: "Dagu workflow finished",
        }),
      });
      expect(finRes.status).toBe(200);

      const snapshot = remediationStore.getDashboardRunSnapshot("dagu-test-pr-err");
      const repoRow = snapshot?.repos.find(
        (r) => r.targetRepo === "acme-org/consumer-app",
      );
      expect(repoRow?.status).toBe("failed");
      expect(repoRow?.lastError).toContain("No commits between main");
      expect(repoRow?.lastError).not.toBe("Dagu workflow finished");
      expect(snapshot?.run.status).toBe("failed");
    } finally {
      runsStore.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("mergeRemediationPlans combines consumer fallback into queued consumer plan and /run-repo opens a single PR", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-merge-fallback-"));
    const libDir = join(tempDir, "shared-core");
    const appDir = join(tempDir, "consumer-app");
    const runId = `test-merge-fallback-${Date.now()}`;
    const runsStore = new RunsStore(":memory:");
    try {
      await mkdir(libDir, { recursive: true });
      await mkdir(appDir, { recursive: true });
      await Bun.write(
        join(libDir, "package.json"),
        JSON.stringify({ name: "@acme-org/shared-core", version: "1.0.0" }),
      );
      await Bun.write(
        join(libDir, "package-lock.json"),
        JSON.stringify({
          name: "@acme-org/shared-core",
          lockfileVersion: 3,
          packages: {
            "": { name: "@acme-org/shared-core", version: "1.0.0" },
            "node_modules/tar": { version: "7.5.22" },
            "node_modules/ws": { version: "8.21.3" },
          },
        }),
      );
      await Bun.write(
        join(appDir, "package.json"),
        JSON.stringify({ name: "consumer-app", version: "1.0.0", scripts: {} }),
      );
      await Bun.write(
        join(appDir, "package-lock.json"),
        JSON.stringify({
          name: "consumer-app",
          lockfileVersion: 3,
          packages: {
            "": { name: "consumer-app", version: "1.0.0" },
            "node_modules/tar": { version: "8.1.5" },
            "node_modules/ws": { version: "8.23.1" },
          },
        }),
      );

      const libPlan: RemediationPlan = {
        dedupKey: "remediate:acme-org/shared-core:main:batch-lib",
        targetRepo: "acme-org/shared-core",
        branch: "main",
        ownership: "owned-library",
        maxSeverity: "HIGH",
        packageCount: 2,
        cveCount: 2,
        findingCount: 2,
        consumers: ["acme-org/consumer-app"],
        rootComponents: ["@acme-org/shared-core"],
        packages: [
          {
            component: "tar",
            version: "7.5.22",
            fixVersion: "8.0.2",
            filePath: "/package-lock.json",
            severity: "HIGH",
            upgradeKind: "major",
            strategy: "upgrade_upstream",
            attributionSource: "lockfile",
            paths: [["consumer-app", "@acme-org/shared-core", "tar"]],
            consumers: ["acme-org/consumer-app"],
            rootComponents: ["@acme-org/shared-core"],
            cves: ["CVE-2026-140240"],
            cveDetails: [{ name: "CVE-2026-140240", severity: "HIGH" }],
            findingIds: ["f-tar"],
          },
          {
            component: "ws",
            version: "8.21.3",
            fixVersion: "8.23.0",
            filePath: "/package-lock.json",
            severity: "HIGH",
            upgradeKind: "minor",
            strategy: "upgrade_upstream",
            attributionSource: "lockfile",
            paths: [["consumer-app", "@acme-org/shared-core", "ws"]],
            consumers: ["acme-org/consumer-app"],
            rootComponents: ["@acme-org/shared-core"],
            cves: ["CVE-2026-140009"],
            cveDetails: [{ name: "CVE-2026-140009", severity: "HIGH" }],
            findingIds: ["f-ws-8"],
          },
        ],
        cves: ["CVE-2026-140009", "CVE-2026-140240"],
        cveDetails: [
          { name: "CVE-2026-140009", severity: "HIGH" },
          { name: "CVE-2026-140240", severity: "HIGH" },
        ],
        findingIds: ["f-tar", "f-ws-8"],
      };

      const consumerPlan: RemediationPlan = {
        dedupKey: "remediate:acme-org/consumer-app:ws@7.5.11",
        targetRepo: "acme-org/consumer-app",
        branch: "main",
        ownership: "consumer-repo",
        maxSeverity: "HIGH",
        packageCount: 1,
        cveCount: 1,
        findingCount: 1,
        consumers: ["acme-org/consumer-app"],
        rootComponents: [],
        packages: [
          {
            component: "ws",
            version: "7.5.11",
            fixVersion: "7.5.14",
            filePath: "/package-lock.json",
            severity: "HIGH",
            upgradeKind: "patch",
            strategy: "upgrade_direct",
            attributionSource: "consumer-fallback",
            paths: [["consumer-app", "@microsoft/signalr", "ws"]],
            consumers: ["acme-org/consumer-app"],
            rootComponents: [],
            cves: ["CVE-2026-140009"],
            cveDetails: [{ name: "CVE-2026-140009", severity: "HIGH" }],
            findingIds: ["f-ws-7"],
          },
        ],
        cves: ["CVE-2026-140009"],
        cveDetails: [{ name: "CVE-2026-140009", severity: "HIGH" }],
        findingIds: ["f-ws-7"],
      };

      // Unit check mergeRemediationPlans directly
      const mergedCheck = mergeRemediationPlans(consumerPlan, libPlan);
      expect(mergedCheck.packageCount).toBe(2);
      expect(mergedCheck.findingCount).toBe(3);
      const mergedWs = mergedCheck.packages.find((p) => p.component === "ws");
      expect(mergedWs?.fixVersion).toBe("8.23.0");
      expect(mergedWs?.paths.length).toBe(2);

      // Persist workspaces.json with both repos queued (owned-library first, consumer second)
      await saveRunArtifact(
        runId,
        "workspaces.json",
        JSON.stringify(
          {
            runId,
            preparedCount: 2,
            cacheHits: 0,
            workspaces: [
              {
                runId,
                targetRepo: libPlan.targetRepo,
                baseBranch: "main",
                remediationBranch: "fix/vuln-batch-2pkgs-lib",
                workspacePath: libDir,
                cacheHit: false,
                depsInstalled: true,
                installDurationMs: 0,
                packageName: "@acme-org/shared-core",
                detectedScripts: [],
                recommendedVerifyCommands: [],
                plan: libPlan,
              },
              {
                runId,
                targetRepo: consumerPlan.targetRepo,
                baseBranch: "main",
                remediationBranch: "fix/vuln-ws-7-5-14-direct",
                workspacePath: appDir,
                cacheHit: false,
                depsInstalled: true,
                installDurationMs: 0,
                packageName: "consumer-app",
                detectedScripts: [],
                recommendedVerifyCommands: [],
                plan: consumerPlan,
              },
            ],
          },
          null,
          2,
        ),
      );

      let prCreateCalls = 0;
      let consumerPromptSeen = "";
      const app = createApp({
        runsStore,
        exec: async (cmd, opts) => {
          if (cmd[0] === "copilot") {
            const promptArg = cmd[cmd.indexOf("-p") + 1] ?? "";
            if (opts?.cwd === libDir) {
              return {
                exitCode: 0,
                stdout:
                  'No upstream fix.\n```json\n{"status":"NO_UPSTREAM_FIX_AVAILABLE","impactScope":"PUBLISHED_RUNTIME","repository":"acme-org/shared-core","vulnerablePackage":"tar, ws","advisories":["CVE-2026-140240","CVE-2026-140009"],"changedFiles":[],"prReady":false,"reason":"No compatible parent release for tar 8."}\n```\n',
                stderr: "",
                timedOut: false,
              };
            }
            consumerPromptSeen = promptArg;
            return {
              exitCode: 0,
              stdout:
                'Applied overrides.\n```json\n{"status":"OVERRIDES_APPLIED","impactScope":"BUILD_OR_DEV","repository":"acme-org/consumer-app","vulnerablePackage":"tar, ws","advisories":["CVE-2026-140240","CVE-2026-140009"],"changedFiles":["package.json","package-lock.json","DEPENDENCIES_OVERRIDES.md"],"prReady":true}\n```\n',
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return {
              exitCode: 0,
              stdout: opts?.cwd === appDir ? " M package.json\n M package-lock.json\n?? DEPENDENCIES_OVERRIDES.md\n" : "",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
            return { exitCode: 0, stdout: "[]", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "create") {
            prCreateCalls += 1;
            return {
              exitCode: 0,
              stdout: "https://github.com/acme-org/consumer-app/pull/101\n",
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      // Step 1: Run upstream owned-library -> defers & merges into queued consumer plan
      const res1 = await app.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId,
          targetRepo: "acme-org/shared-core",
          dryRun: false,
          persist: true,
        }),
      });
      expect(res1.status).toBe(200);
      const body1 = (await res1.json()) as {
        ok: boolean;
        results: Array<{ status: string; targetRepo: string; packageCount: number }>;
      };
      expect(body1.ok).toBe(true);
      expect(body1.results[0]?.status).toBe("deferred_to_consumer");
      expect(body1.results[0]?.targetRepo).toBe("acme-org/consumer-app");
      expect(body1.results[0]?.packageCount).toBe(2);
      expect(prCreateCalls).toBe(0);

      // Step 2: Run queued consumer-app -> executes merged plan once and creates 1 single PR
      const res2 = await app.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId,
          targetRepo: "acme-org/consumer-app",
          dryRun: false,
          persist: true,
        }),
      });
      expect(res2.status).toBe(200);
      expect(prCreateCalls).toBe(1);
      expect(consumerPromptSeen).toContain("tar");
      expect(consumerPromptSeen).toContain("ws");
      expect(consumerPromptSeen).toContain("acme-org/shared-core");
    } finally {
      runsStore.close();
      await rm(tempDir, { recursive: true, force: true });
      await rm(join(process.cwd(), ".runs", runId), { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/run-repo runs all-checks and triggers AI Rescue when git commit pre-commit hook fails", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-commit-rescue-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "@acme-org/ux-utilities",
          version: "2.1.3",
          scripts: {
            "all-checks": "mmscore check",
            build: "mmscore build --lib",
            test: "jest",
          },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "@acme-org/ux-utilities",
          lockfileVersion: 3,
          packages: {
            "": { name: "@acme-org/ux-utilities", version: "2.1.3" },
            "node_modules/ws": { version: "7.5.14" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        dedupKey: "remediate:acme-org/ux-utilities:ws@7.5.11",
        targetRepo: "acme-org/ux-utilities",
        ownership: "consumer-repo",
        consumers: ["acme-org/ux-utilities"],
        rootComponents: [],
        packages: [
          {
            ...samplePlan.packages[0]!,
            component: "ws",
            version: "7.5.11",
            fixVersion: "7.5.14",
            consumers: ["acme-org/ux-utilities"],
            rootComponents: [],
          },
        ],
      };

      const workspace = {
        runId: "test-commit-rescue",
        targetRepo: consumerPlan.targetRepo,
        baseBranch: "main",
        remediationBranch: "fix/vuln-ws-7-5-14-5156d92a",
        workspacePath: tempDir,
        cacheHit: true,
        depsInstalled: true,
        installDurationMs: 0,
        packageName: "@acme-org/ux-utilities",
        detectedScripts: ["all-checks", "build", "test"],
        recommendedVerifyCommands: ["npm run all-checks", "npm run build", "npm test"],
        plan: consumerPlan,
      };

      let copilotCalls = 0;
      let commitCalls = 0;
      let allChecksCalls = 0;
      let rescuePromptSeen = "";

      const app = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "copilot") {
            copilotCalls += 1;
            const promptArg = cmd[cmd.indexOf("-p") + 1] ?? "";
            if (copilotCalls === 1) {
              return {
                exitCode: 0,
                stdout:
                  'Updated ws.\n```json\n{"status":"LOCKFILE_REFRESHED","impactScope":"CONSUMER_ONLY","repository":"acme-org/ux-utilities","vulnerablePackage":"ws","advisories":["CVE-2026-140009"],"changedFiles":["package-lock.json"],"prReady":true}\n```\n',
                stderr: "",
                timedOut: false,
              };
            }
            rescuePromptSeen = promptArg;
            return {
              exitCode: 0,
              stdout:
                'Removed unused @ts-expect-error.\n```json\n{"outcome":"RECOVERED","summary":"Removed unused @ts-expect-error in test file so husky pre-commit passes."}\n```\nAI Credits 1.5 (8s)\n',
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return {
              exitCode: 0,
              stdout: " M package-lock.json\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd.join(" ").includes("npm run all-checks")) {
            allChecksCalls += 1;
            return { exitCode: 0, stdout: "ok", stderr: "", timedOut: false };
          }
          if (cmd[0] === "git" && cmd.includes("commit")) {
            commitCalls += 1;
            if (commitCalls === 1) {
              return {
                exitCode: 1,
                stdout: "",
                stderr:
                  "src/helpers/tests/initialize-module.test.ts(9,1): error TS2578: Unused '@ts-expect-error' directive.\nhusky - pre-commit script failed (code 1)",
                timedOut: false,
              };
            }
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
            return { exitCode: 0, stdout: "[]", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "create") {
            return {
              exitCode: 0,
              stdout: "https://github.com/acme-org/ux-utilities/pull/77\n",
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-commit-rescue",
          workspace,
          enableAiRescue: true,
          rescueCreditBudget: 10,
          dryRun: false,
          persist: false,
        }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { ok: boolean; status: string };
      expect(body.ok).toBe(true);
      expect(body.status).toBe("completed");
      expect(allChecksCalls).toBe(2);
      expect(commitCalls).toBe(2);
      expect(copilotCalls).toBe(2);
      expect(rescuePromptSeen).toContain("TS2578");
      expect(rescuePromptSeen).toContain("husky - pre-commit script failed");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("inspectPackageScripts discovers custom check scripts from .husky/pre-commit and .github/workflows", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-discover-scripts-"));
    try {
      await mkdir(join(tempDir, ".husky"), { recursive: true });
      await mkdir(join(tempDir, ".github", "workflows"), { recursive: true });
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "custom-app",
          scripts: {
            build: "vite build",
            "verify:types": "tsc --noEmit",
            "test:ci": "vitest run",
            deploy: "echo deploy",
          },
        }),
      );
      await Bun.write(
        join(tempDir, ".husky", "pre-commit"),
        "#!/bin/sh\nnpm run verify:types\n",
      );
      await Bun.write(
        join(tempDir, ".github", "workflows", "ci.yaml"),
        "jobs:\n  ci:\n    steps:\n      - run: npm run test:ci\n      - run: npm run deploy\n",
      );

      const info = await inspectPackageScripts(tempDir);
      expect(info.recommendedVerifyCommands).toContain("npm run build");
      expect(info.recommendedVerifyCommands).toContain("npm run verify:types");
      expect(info.recommendedVerifyCommands).toContain("npm run test:ci");
      expect(info.recommendedVerifyCommands).not.toContain("npm run deploy");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("planRemediations infers target base branch from PR history or AI when not configured in repoBaseBranches", async () => {
    const finding = {
      id: "f-branch-1",
      dedupeKey: "wiz:acme-org/app-dev:ws:7.5.11:CVE-2026-140009",
      source: "wiz-graphql",
      packageName: "ws",
      installedVersion: "7.5.11",
      fixedVersion: "7.5.14",
      recommendedVersion: "7.5.14",
      severity: "HIGH" as const,
      cve: "CVE-2026-140009",
      status: "OPEN",
      risk: { cvssScore: 7.5, hasExploit: false, hasCisaKevExploit: false },
      firstDetectedAt: null,
      lastDetectedAt: null,
      description: null,
      dependency: {
        transitivity: "TRANSITIVE" as const,
        introducedBy: null,
        ecosystem: "npm",
      },
      detectedIn: {
        repository: "acme-org/app-dev",
        branch: "main",
        manifestPath: "/package-lock.json",
      },
      portalUrl: null,
    };

    const lockfileJson = JSON.stringify({
      name: "app-dev",
      lockfileVersion: 3,
      packages: {
        "": { name: "app-dev", version: "1.0.0" },
        "node_modules/ws": { version: "7.5.11" },
      },
    });

    // Case 1: clear majority of merged PRs target `develop` -> pr-history wins over default_branch `main`
    const res1 = await planRemediations([finding], {
      github: {
        getDefaultBranch: async () => "main",
        listRecentMergedPrBases: async () => ["develop", "develop", "develop", "main"],
        getBranchSha: async () => "sha-dev",
        getFileAtSha: async () => lockfileJson,
      },
    });
    expect(res1.plans[0]?.branch).toBe("develop");
    expect(res1.plans[0]?.branchSource).toBe("pr-history");

    // Case 2: ambiguous PR history -> inferBaseBranch AI callback decides
    let aiCalled = false;
    const res2 = await planRemediations([finding], {
      github: {
        getDefaultBranch: async () => "main",
        listRecentMergedPrBases: async () => ["develop", "main"],
        getBranchSha: async () => "sha-dev",
        getFileAtSha: async () => lockfileJson,
      },
      inferBaseBranch: async () => {
        aiCalled = true;
        return "develop";
      },
    });
    expect(aiCalled).toBe(true);
    expect(res2.plans[0]?.branch).toBe("develop");
    expect(res2.plans[0]?.branchSource).toBe("ai-inferred");

    // Case 3: explicit repoBaseBranches config still takes highest priority
    const res3 = await planRemediations([finding], {
      ownershipRules: { repoBaseBranches: { "acme-org/app-dev": "release/v2" } },
      github: {
        getDefaultBranch: async () => "main",
        listRecentMergedPrBases: async () => ["develop", "develop", "develop"],
        getBranchSha: async () => "sha-rel",
        getFileAtSha: async () => lockfileJson,
      },
    });
    expect(res3.plans[0]?.branch).toBe("release/v2");
    expect(res3.plans[0]?.branchSource).toBe("config");
  });

  test("POST /api/remediation/pr adapts PR body and commit message via AI when PR template and commitlint exist", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-pr-template-"));
    try {
      await mkdir(join(tempDir, ".github"), { recursive: true });
      await Bun.write(
        join(tempDir, ".github", "PULL_REQUEST_TEMPLATE.md"),
        "## Summary\n<!-- describe -->\n## Security Checklist\n- [ ] Verified\n",
      );
      await Bun.write(
        join(tempDir, "commitlint.config.js"),
        "module.exports = { extends: ['@commitlint/config-conventional'] };\n",
      );

      let commitMsgSeen = "";
      const app = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "copilot") {
            return {
              exitCode: 0,
              stdout:
                '```json\n{"commitMessage":"chore(deps): bump shell-quote to 1.11.0","prBody":"## Summary\\nUpgraded shell-quote to 1.11.0 (CVE-2026-102422).\\n## Security Checklist\\n- [x] Verified"}\n```',
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return { exitCode: 0, stdout: " M package-lock.json\n", stderr: "", timedOut: false };
          }
          if (cmd[0] === "git" && cmd.includes("commit")) {
            commitMsgSeen = cmd[cmd.indexOf("-m") + 1] ?? "";
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
            return { exitCode: 0, stdout: "[]", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "create") {
            return {
              exitCode: 0,
              stdout: "https://github.com/acme-org/shared-utils/pull/123\n",
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/pr", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-pr-template",
          workspacePath: tempDir,
          plan: samplePlan,
          remediationBranch: "fix/vuln-shell-quote-1-11-0-2ed78cc0",
          persist: false,
        }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { body: string };
      expect(body.body).toContain("## Security Checklist");
      expect(commitMsgSeen).toBe("chore(deps): bump shell-quote to 1.11.0");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/verify uses AI silent-failure review when a command exits 0 with error output", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-silent-ai-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({ name: "vite-app", scripts: { build: "vite build" } }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "vite-app",
          lockfileVersion: 3,
          packages: {
            "": { name: "vite-app", version: "1.0.0" },
            "node_modules/shell-quote": { version: "1.11.0" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        ownership: "consumer-repo",
      };

      const app = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "copilot") {
            return {
              exitCode: 0,
              stdout:
                '{"failed": true, "reason": "Vite/TypeScript build failed with TS2304 despite exit code 0."}',
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return { exitCode: 0, stdout: " M package-lock.json\n", stderr: "", timedOut: false };
          }
          if (cmd.join(" ").includes("npm run build")) {
            return {
              exitCode: 0,
              stdout: "vite v6.0.0 building for production...\nBuild failed with 1 error:\nsrc/index.ts:10:2: error TS2304: Cannot find name 'Foo'.\n",
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-silent-ai",
          workspacePath: tempDir,
          plan: consumerPlan,
          persist: false,
        }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        passed: boolean;
        commands: Array<{ passed: boolean; stderrTail: string }>;
      };
      expect(body.passed).toBe(false);
      expect(body.commands[0]?.passed).toBe(false);
      expect(body.commands[0]?.stderrTail).toContain("AI silent-failure review");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/run-repo isolates npm_config_cache, checks PR GitHub Actions, and repairs failing CI with Copilot", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-ci-repair-"));
    const observedCacheDirs: string[] = [];
    const executedCommands: string[] = [];
    let ciPollCount = 0;
    let prCreateCount = 0;
    let prEditCount = 0;
    let copilotCallCount = 0;
    let ciRescueSaw403Log = false;

    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "consumer-app",
          scripts: { build: "echo build-ok" },
        }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "consumer-app" },
            "node_modules/shell-quote": { version: "1.11.0" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        targetRepo: "acme-org/consumer-app",
        ownership: "consumer-repo",
        consumers: [],
        rootComponents: [],
      };

      const app = createApp({
        exec: async (cmd, options) => {
          executedCommands.push(cmd.join(" "));
          if (options?.env?.npm_config_cache) {
            observedCacheDirs.push(options.env.npm_config_cache);
          }

          if (cmd[0] === "copilot") {
            copilotCallCount += 1;
            const promptArg = cmd[cmd.indexOf("-p") + 1] ?? "";
            if (copilotCallCount === 1) {
              return {
                exitCode: 0,
                stdout: [
                  "Upgraded shell-quote.",
                  "```json",
                  JSON.stringify({
                    status: "LOCKFILE_REFRESHED",
                    impactScope: "BUILD_OR_DEV",
                    repository: "acme-org/consumer-app",
                    vulnerablePackage: "shell-quote",
                    changedFiles: ["package-lock.json"],
                    validation: {
                      build: "passed",
                      tests: "not_configured",
                      dependencyCheck: "passed",
                    },
                    downstreamUpdateRequired: false,
                    prReady: true,
                    reason: "Refreshed lockfile.",
                  }),
                  "```",
                ].join("\n"),
                stderr: "",
                timedOut: false,
              };
            }
            // 2nd copilot call: CI stage rescue
            if (promptArg.includes("cross-spawn-7.0.6.tgz") && promptArg.includes("403")) {
              ciRescueSaw403Log = true;
            }
            return {
              exitCode: 0,
              stdout: [
                "Fixed cross-spawn 403 in lockfile.",
                "```json",
                JSON.stringify({
                  outcome: "RECOVERED",
                  summary: "Updated cross-spawn to JFrog-compliant version and verified npm ci.",
                }),
                "```",
              ].join("\n"),
              stderr: "",
              timedOut: false,
            };
          }

          if (cmd[0] === "git" && cmd[1] === "status") {
            return { exitCode: 0, stdout: " M package-lock.json\n", stderr: "", timedOut: false };
          }
          if (cmd[0] === "git" && cmd[1] === "rev-parse" && cmd[2] === "HEAD") {
            return {
              exitCode: 0,
              stdout: prCreateCount === 0 ? "sha-initial-111\n" : "sha-repaired-222\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
            return {
              exitCode: 0,
              stdout:
                prCreateCount === 0
                  ? "[]"
                  : JSON.stringify([{ url: "https://github.com/acme-org/consumer-app/pull/42", number: 42 }]),
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "create") {
            prCreateCount += 1;
            return {
              exitCode: 0,
              stdout: "https://github.com/acme-org/consumer-app/pull/42\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "edit") {
            prEditCount += 1;
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "view") {
            ciPollCount += 1;
            // First poll: pending -> Second poll: FAILED -> Third poll (after repair): SUCCESS
            if (ciPollCount === 1) {
              return {
                exitCode: 0,
                stdout: JSON.stringify({
                  headRefOid: "sha-initial-111",
                  statusCheckRollup: [
                    {
                      __typename: "CheckRun",
                      name: "build-and-test",
                      workflowName: "CI",
                      status: "IN_PROGRESS",
                      conclusion: null,
                      detailsUrl: "https://github.com/acme-org/consumer-app/actions/runs/9001/job/1",
                    },
                  ],
                }),
                stderr: "",
                timedOut: false,
              };
            }
            if (ciPollCount === 2) {
              return {
                exitCode: 0,
                stdout: JSON.stringify({
                  headRefOid: "sha-initial-111",
                  statusCheckRollup: [
                    {
                      __typename: "CheckRun",
                      name: "build-and-test",
                      workflowName: "CI",
                      status: "COMPLETED",
                      conclusion: "FAILURE",
                      detailsUrl: "https://github.com/acme-org/consumer-app/actions/runs/9001/job/1",
                    },
                  ],
                }),
                stderr: "",
                timedOut: false,
              };
            }
            return {
              exitCode: 0,
              stdout: JSON.stringify({
                headRefOid: "sha-repaired-222",
                statusCheckRollup: [
                  {
                    __typename: "CheckRun",
                    name: "build-and-test",
                    workflowName: "CI",
                    status: "COMPLETED",
                    conclusion: "SUCCESS",
                    detailsUrl: "https://github.com/acme-org/consumer-app/actions/runs/9002/job/2",
                  },
                ],
              }),
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "run" && cmd[2] === "view") {
            return {
              exitCode: 0,
              stdout: "npm error 403 403 Forbidden - GET https://jfrog.local/artifactory/api/npm/cross-spawn/-/cross-spawn-7.0.6.tgz\n",
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-ci-repair",
          phase: "Phase 3 - Full Remediation + Draft PR",
          ensureDepsInstalled: true,
          checkPrCi: true,
          maxCiRepairAttempts: 2,
          ciPollIntervalMs: 5,
          ciNoChecksGraceMs: 10,
          persist: false,
          workspace: {
            runId: "test-ci-repair",
            targetRepo: "acme-org/consumer-app",
            baseBranch: "main",
            remediationBranch: "fix/vuln-shell-quote-1-11-0-test",
            workspacePath: tempDir,
            cacheHit: false,
            depsInstalled: false,
            installDurationMs: 0,
            packageName: "consumer-app",
            detectedScripts: ["build"],
            recommendedVerifyCommands: ["npm run build"],
            plan: consumerPlan,
          },
        }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        results: Array<{
          ok: boolean;
          prUrl: string;
          prUpdated: boolean;
          ciRepairAttempts: number;
          ciChecks: { status: string; ok: boolean };
        }>;
      };
      expect(body.ok).toBe(true);
      expect(body.results[0]?.prUrl).toBe("https://github.com/acme-org/consumer-app/pull/42");
      expect(body.results[0]?.prUpdated).toBe(true);
      expect(body.results[0]?.ciRepairAttempts).toBe(1);
      expect(body.results[0]?.ciChecks?.status).toBe("passed");
      expect(ciRescueSaw403Log).toBe(true);
      expect(prCreateCount).toBe(1);
      expect(prEditCount).toBe(1);
      // Verify isolated npm_config_cache was injected and npm ci guard ran
      expect(observedCacheDirs.length).toBeGreaterThan(0);
      expect(observedCacheDirs[0]).toContain("taskpilot-npm-cache-");
      expect(executedCommands.some((c) => c.includes("npm ci --no-audit --no-fund"))).toBe(true);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/run-repo completes cleanly when PR has no GitHub Actions checks", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-ci-none-"));
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({ name: "consumer-app", scripts: {} }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "consumer-app" },
            "node_modules/shell-quote": { version: "1.11.0" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        targetRepo: "acme-org/consumer-app",
        ownership: "consumer-repo",
        consumers: [],
        rootComponents: [],
      };

      const app = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "git" && cmd[1] === "status") {
            return { exitCode: 0, stdout: " M package-lock.json\n", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
            return { exitCode: 0, stdout: "[]", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "create") {
            return {
              exitCode: 0,
              stdout: "https://github.com/acme-org/consumer-app/pull/43\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "view") {
            return {
              exitCode: 0,
              stdout: JSON.stringify({ headRefOid: "abc123", statusCheckRollup: [] }),
              stderr: "",
              timedOut: false,
            };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/run-repo", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-ci-none",
          phase: "Phase 3 - Full Remediation + Draft PR",
          checkPrCi: true,
          ciPollIntervalMs: 5,
          ciNoChecksGraceMs: 10,
          persist: false,
          workspace: {
            runId: "test-ci-none",
            targetRepo: "acme-org/consumer-app",
            baseBranch: "main",
            remediationBranch: "fix/vuln-shell-quote-1-11-0-none",
            workspacePath: tempDir,
            cacheHit: false,
            depsInstalled: false,
            installDurationMs: 0,
            packageName: "consumer-app",
            detectedScripts: [],
            recommendedVerifyCommands: [],
            plan: consumerPlan,
          },
        }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        results: Array<{
          prUrl: string;
          ciChecks: { status: string; ok: boolean };
        }>;
      };
      expect(body.ok).toBe(true);
      expect(body.results[0]?.prUrl).toBe("https://github.com/acme-org/consumer-app/pull/43");
      expect(body.results[0]?.ciChecks?.status).toBe("no_checks");
      expect(body.results[0]?.ciChecks?.ok).toBe(true);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("POST /api/remediation/check-ci verifies PR GitHub Actions independently and repairs failures via Copilot", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "task-pilot-check-ci-endpoint-"));
    let poll = 0;
    let editCalled = false;
    try {
      await Bun.write(
        join(tempDir, "package.json"),
        JSON.stringify({ name: "consumer-app", scripts: {} }),
      );
      await Bun.write(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "consumer-app" },
            "node_modules/shell-quote": { version: "1.11.0" },
          },
        }),
      );

      const consumerPlan: RemediationPlan = {
        ...samplePlan,
        targetRepo: "acme-org/consumer-app",
        ownership: "consumer-repo",
        consumers: [],
        rootComponents: [],
      };

      const app = createApp({
        exec: async (cmd) => {
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "view") {
            poll += 1;
            return {
              exitCode: 0,
              stdout: JSON.stringify({
                headRefOid: poll === 1 ? "sha-1" : "sha-2",
                statusCheckRollup: [
                  {
                    __typename: "CheckRun",
                    name: "ci-build",
                    workflowName: "CI",
                    status: "COMPLETED",
                    conclusion: poll === 1 ? "FAILURE" : "SUCCESS",
                    detailsUrl: `https://github.com/acme-org/consumer-app/actions/runs/${8000 + poll}/job/1`,
                  },
                ],
              }),
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "run" && cmd[2] === "view") {
            return {
              exitCode: 0,
              stdout: "npm error 403 Forbidden - cross-spawn-7.0.6.tgz\n",
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "copilot") {
            return {
              exitCode: 0,
              stdout: '```json\n{"outcome":"RECOVERED","summary":"Fixed CI 403 blocker"}\n```',
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "git" && cmd[1] === "status") {
            return { exitCode: 0, stdout: " M package-lock.json\n", stderr: "", timedOut: false };
          }
          if (cmd[0] === "git" && cmd[1] === "rev-parse" && cmd[2] === "HEAD") {
            return { exitCode: 0, stdout: "sha-2\n", stderr: "", timedOut: false };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "list") {
            return {
              exitCode: 0,
              stdout: JSON.stringify([{ url: "https://github.com/acme-org/consumer-app/pull/99", number: 99 }]),
              stderr: "",
              timedOut: false,
            };
          }
          if (cmd[0] === "gh" && cmd[1] === "pr" && cmd[2] === "edit") {
            editCalled = true;
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
          }
          return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
        },
        enableLogging: false,
      });

      const res = await app.request("/api/remediation/check-ci", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          runId: "test-check-ci-endpoint",
          targetRepo: "acme-org/consumer-app",
          prUrl: "https://github.com/acme-org/consumer-app/pull/99",
          commitSha: "sha-1",
          maxCiRepairAttempts: 2,
          ciPollIntervalMs: 5,
          ciNoChecksGraceMs: 10,
          persist: false,
          workspace: {
            runId: "test-check-ci-endpoint",
            targetRepo: "acme-org/consumer-app",
            baseBranch: "main",
            remediationBranch: "fix/vuln-shell-quote-1-11-0-checkci",
            workspacePath: tempDir,
            cacheHit: false,
            depsInstalled: false,
            installDurationMs: 0,
            packageName: "consumer-app",
            detectedScripts: [],
            recommendedVerifyCommands: [],
            plan: consumerPlan,
          },
        }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        prUpdated: boolean;
        ciRepairAttempts: number;
        ciChecks: { status: string };
      };
      expect(body.ok).toBe(true);
      expect(body.prUpdated).toBe(true);
      expect(body.ciRepairAttempts).toBe(1);
      expect(body.ciChecks.status).toBe("passed");
      expect(editCalled).toBe(true);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
