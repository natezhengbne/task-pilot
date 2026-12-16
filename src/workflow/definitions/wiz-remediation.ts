import { isRunCancelledError } from "../../shared/exec.ts";
import type { WorkflowDefinition } from "../types.ts";

export interface WizRemediationParams extends Record<string, unknown> {
  report_path: string;
  source: string;
  min_severity: string;
  owned_scopes: string;
  phase: string;
  max_retries: number;
  credit_budget: number;
  enable_ai_rescue: boolean;
  rescue_credit_budget: number;
  verify_downstream: boolean;
  check_pr_ci: boolean;
  max_ci_repair_attempts: number;
}

interface IngestResponse {
  ok?: boolean;
  runId?: string;
  findings?: unknown[];
  summary?: Record<string, unknown>;
}

interface PlanResponse {
  ok?: boolean;
  runId?: string;
  targetRepos?: string[];
  summary?: {
    planCount?: number;
    [key: string]: unknown;
  };
}

interface PrepareBatchResponse {
  ok?: boolean;
  runId?: string;
  preparedCount?: number;
  targetRepos?: string[];
  failures?: unknown[];
}

export const wizRemediationWorkflow: WorkflowDefinition<WizRemediationParams> = {
  id: "wiz-remediation",
  name: "Wiz Vulnerability Remediation",
  description:
    "Ingest a Wiz vulnerability report, plan repository fixes, prepare workspaces, patch & verify each repository, and open Draft PRs.",
  runIdPrefix: "run",
  params: [
    {
      name: "report_path",
      label: "Vulnerability Report",
      type: "upload-file",
      required: true,
      description: "Uploaded JSON report filename from /uploads (e.g. 202611.25.json).",
    },
    {
      name: "phase",
      label: "Execution Phase",
      type: "enum",
      default: "Phase 3 - Full Remediation + Draft PR",
      options: [
        "Phase 3 - Full Remediation + Draft PR",
        "Phase 2 - Copilot Remediation (Verify Only)",
        "Phase 1 - Analysis Only",
      ],
      description: "Stop after planning (Phase 1), verification (Phase 2), or Draft PR creation (Phase 3).",
    },
    {
      name: "min_severity",
      label: "Minimum Severity",
      type: "enum",
      default: "HIGH",
      options: ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
      description: "Minimum vulnerability severity to include.",
    },
    {
      name: "source",
      label: "Source Adapter",
      type: "enum",
      default: "wiz-graphql",
      options: ["wiz-graphql"],
      description: "Vulnerability report source adapter.",
      advanced: true,
    },
    {
      name: "owned_scopes",
      label: "Owned npm Scopes",
      type: "string",
      default: "",
      placeholder: "@my-org,@shared",
      description: "Comma-separated owned npm scopes (optional; defaults to config/ownership.json).",
      advanced: true,
    },
    {
      name: "max_retries",
      label: "Max Retries / Repo",
      type: "integer",
      default: 2,
      min: 1,
      max: 5,
      description: "Maximum Copilot remediation attempts per repository.",
      advanced: true,
    },
    {
      name: "credit_budget",
      label: "Credit Budget / Repo",
      type: "integer",
      default: 30,
      min: 1,
      max: 200,
      description: "Copilot credit budget per repository.",
      advanced: true,
    },
    {
      name: "enable_ai_rescue",
      label: "Enable AI Rescue",
      type: "boolean",
      default: true,
      description: "Enable bounded AI rescue hooks when prepare or verify steps fail unexpectedly.",
      advanced: true,
    },
    {
      name: "rescue_credit_budget",
      label: "AI Rescue Credit Cap",
      type: "integer",
      default: 10,
      min: 1,
      max: 100,
      description: "Dedicated credit cap per AI rescue invocation.",
      advanced: true,
    },
    {
      name: "verify_downstream",
      label: "Verify Downstream Consumers",
      type: "boolean",
      default: false,
      description: "Whether to verify downstream consumer repositories after patching.",
      advanced: true,
    },
    {
      name: "check_pr_ci",
      label: "Check PR GitHub Actions",
      type: "boolean",
      default: true,
      description:
        "After opening a Draft PR, wait for GitHub Actions checks and invoke Copilot to repair failing CI.",
      advanced: true,
    },
    {
      name: "max_ci_repair_attempts",
      label: "Max CI Repair Attempts",
      type: "integer",
      default: 2,
      min: 0,
      max: 5,
      description: "Maximum Copilot repair attempts when PR GitHub Actions fail.",
      advanced: true,
    },
  ],
  steps: [
    {
      id: "ingest_vulnerabilities",
      name: "Ingest Vulnerabilities",
      description: "Parse report & filter findings",
    },
    {
      id: "plan_remediation",
      name: "Plan Remediation",
      description: "Map findings to target repos",
      dependsOn: ["ingest_vulnerabilities"],
    },
    {
      id: "preflight_check",
      name: "Preflight Check",
      description: "Verify gh, Copilot & npm auth",
      dependsOn: ["plan_remediation"],
    },
    {
      id: "prepare_workspaces",
      name: "Prepare Workspaces",
      description: "Sync repos & clean node_modules",
      dependsOn: ["preflight_check"],
    },
    {
      id: "remediate_repos",
      name: "Remediate Repos",
      description: "Patch, verify & open Draft PRs",
      dependsOn: ["prepare_workspaces"],
    },
    {
      id: "verify_pr_ci",
      name: "Verify PR CI",
      description: "Check Actions & Copilot repair",
      dependsOn: ["remediate_repos"],
    },
    {
      id: "finalize_run",
      name: "Finalize Run",
      description: "Save final status & summary",
      dependsOn: ["plan_remediation", "remediate_repos", "verify_pr_ci"],
    },
  ],
  async execute(ctx, params) {
    let runError: unknown = null;
    let shouldFinalize = false;

    try {
      await ctx.step("ingest_vulnerabilities", async () => {
        const res = await ctx.callEndpoint<IngestResponse>(
          "/api/vulnerabilities/ingest",
          {
            method: "POST",
            timeoutMs: 30_000,
            body: {
              runId: ctx.runId,
              source: params.source,
              phase: params.phase,
              reportPath: params.report_path,
              policy: {
                minSeverity: params.min_severity,
                ownedScopes: params.owned_scopes,
              },
            },
          },
        );
        return {
          runId: res.data?.runId ?? ctx.runId,
          findingsCount: Array.isArray(res.data?.findings)
            ? res.data.findings.length
            : 0,
        };
      });

      shouldFinalize = true;

      const planOut = await ctx.step("plan_remediation", async () => {
        const res = await ctx.callEndpoint<PlanResponse>(
          "/api/vulnerabilities/plan",
          {
            method: "POST",
            timeoutMs: 120_000,
            body: {
              runId: ctx.runId,
              useGitHub: true,
              ownedScopes: params.owned_scopes,
            },
          },
        );
        const planCount =
          typeof res.data?.summary?.planCount === "number"
            ? res.data.summary.planCount
            : Array.isArray(res.data?.targetRepos)
              ? res.data.targetRepos.length
              : 0;
        return {
          planCount,
          targetRepos: res.data?.targetRepos ?? [],
        };
      });

      const isPhase2Or3 = /^Phase [23]/.test(params.phase);
      const planCount = planOut?.planCount ?? 0;
      const shouldRemediate = isPhase2Or3 && planCount > 0;
      const skipReason = !isPhase2Or3
        ? `Skipped in ${params.phase}`
        : "No remediable plans generated";

      if (!shouldRemediate) {
        ctx.skipStep("preflight_check", skipReason);
        ctx.skipStep("prepare_workspaces", skipReason);
        ctx.skipStep("remediate_repos", skipReason);
        ctx.skipStep("verify_pr_ci", skipReason);
        return;
      }

      await ctx.step("preflight_check", async () => {
        const res = await ctx.callEndpoint("/api/preflight", {
          method: "POST",
          timeoutMs: 15_000,
          body: {
            checks: ["gh", "copilot", "git", "node", "npm", "npm-auth"],
          },
        });
        return res.data;
      });

      const prepOut = await ctx.step("prepare_workspaces", async () => {
        const res = await ctx.callEndpoint<PrepareBatchResponse>(
          "/api/remediation/workspaces/prepare",
          {
            method: "POST",
            timeoutMs: 900_000,
            body: {
              runId: ctx.runId,
              reuseExisting: true,
              installDeps: false,
              enableAiRescue: params.enable_ai_rescue,
              rescueCreditBudget: params.rescue_credit_budget,
              creditBudget: params.credit_budget,
            },
          },
        );
        return {
          preparedCount: res.data?.preparedCount ?? 0,
          targetRepos: res.data?.targetRepos ?? [],
        };
      });

      const targetRepos = prepOut?.targetRepos ?? [];
      const createdPrTargets: Array<{
        targetRepo: string;
        prUrl: string;
        commitSha?: string | null;
      }> = [];
      const seenPrUrls = new Set<string>();

      await ctx.step(
        "remediate_repos",
        async () => {
          const results: Array<{
            targetRepo: string;
            ok: boolean;
            status: number;
            error?: string;
          }> = [];

          const repoQueue = [...targetRepos];
          const queuedRepoKeys = new Set(
            repoQueue.map((r) => r.trim().toLowerCase()),
          );

          for (let i = 0; i < repoQueue.length; i += 1) {
            const targetRepo = repoQueue[i]!;
            ctx.throwIfCancelled();
            const res = await ctx.callEndpoint<Record<string, unknown>>(
              "/api/remediation/run-repo",
              {
                method: "POST",
                timeoutMs: 3_600_000,
                allowErrorStatus: true,
                body: {
                  runId: ctx.runId,
                  targetRepo,
                  phase: params.phase,
                  maxRetries: params.max_retries,
                  creditBudget: params.credit_budget,
                  enableAiRescue: params.enable_ai_rescue,
                  rescueCreditBudget: params.rescue_credit_budget,
                  verifyDownstream: params.verify_downstream,
                  deferConsumerFallbacks: true,
                  checkPrCi: false,
                },
              },
            );

            if (res.ok && res.data) {
              const nestedResults = Array.isArray(res.data.results)
                ? (res.data.results as Array<Record<string, unknown>>)
                : [];
              const candidates =
                nestedResults.length > 0 ? nestedResults : [res.data];
              for (const item of candidates) {
                if (
                  item.status === "deferred_to_consumer" &&
                  typeof item.targetRepo === "string" &&
                  item.targetRepo.trim()
                ) {
                  const deferredRepo = item.targetRepo.trim();
                  const key = deferredRepo.toLowerCase();
                  if (!queuedRepoKeys.has(key)) {
                    queuedRepoKeys.add(key);
                    repoQueue.push(deferredRepo);
                  }
                }
                const prUrl =
                  typeof item.prUrl === "string" ? item.prUrl.trim() : "";
                const itemDryRun = item.dryRun === true;
                if (prUrl && !itemDryRun && !seenPrUrls.has(prUrl)) {
                  seenPrUrls.add(prUrl);
                  createdPrTargets.push({
                    targetRepo:
                      typeof item.targetRepo === "string" && item.targetRepo.trim()
                        ? item.targetRepo.trim()
                        : targetRepo,
                    prUrl,
                    ...(typeof item.commitSha === "string" && item.commitSha.trim()
                      ? { commitSha: item.commitSha.trim() }
                      : {}),
                  });
                }
              }
            }

            results.push({
              targetRepo,
              ok: res.ok,
              status: res.status,
              ...(!res.ok &&
              res.data &&
              typeof res.data.error === "string"
                ? { error: res.data.error }
                : {}),
            });
          }

          return {
            total: repoQueue.length,
            succeeded: results.filter((r) => r.ok).length,
            failed: results.filter((r) => !r.ok).length,
            createdPrCount: createdPrTargets.length,
            results,
          };
        },
        {
          when: targetRepos.length > 0,
          skipReason: "No prepared target repositories to remediate",
          continueOnError: true,
        },
      );

      const isPhase3 = params.phase === "Phase 3 - Full Remediation + Draft PR";
      const shouldVerifyPrCi =
        isPhase3 && params.check_pr_ci && createdPrTargets.length > 0;
      const ciSkipReason = !isPhase3
        ? `Skipped in ${params.phase}`
        : !params.check_pr_ci
          ? "Disabled via check_pr_ci=false"
          : "No Draft PRs created to verify";

      await ctx.step(
        "verify_pr_ci",
        async () => {
          const results: Array<{
            targetRepo: string;
            prUrl: string;
            ok: boolean;
            ciStatus: string;
            ciRepairAttempts: number;
            error?: string;
          }> = [];

          for (const prTarget of createdPrTargets) {
            ctx.throwIfCancelled();
            const res = await ctx.callEndpoint<Record<string, unknown>>(
              "/api/remediation/check-ci",
              {
                method: "POST",
                timeoutMs: 1_800_000,
                allowErrorStatus: true,
                body: {
                  runId: ctx.runId,
                  targetRepo: prTarget.targetRepo,
                  prUrl: prTarget.prUrl,
                  ...(prTarget.commitSha ? { commitSha: prTarget.commitSha } : {}),
                  maxCiRepairAttempts: params.max_ci_repair_attempts,
                  creditBudget: params.credit_budget,
                  rescueCreditBudget: params.rescue_credit_budget,
                  enableAiRescue: params.enable_ai_rescue,
                  verifyDownstream: params.verify_downstream,
                },
              },
            );

            const ciChecks =
              res.data?.ciChecks && typeof res.data.ciChecks === "object"
                ? (res.data.ciChecks as Record<string, unknown>)
                : null;
            const ciStatus =
              typeof ciChecks?.status === "string"
                ? ciChecks.status
                : res.ok
                  ? "passed"
                  : "failed";
            const ciRepairAttempts =
              typeof res.data?.ciRepairAttempts === "number"
                ? res.data.ciRepairAttempts
                : 0;

            results.push({
              targetRepo: prTarget.targetRepo,
              prUrl: prTarget.prUrl,
              ok: res.ok,
              ciStatus,
              ciRepairAttempts,
              ...(!res.ok &&
              res.data &&
              (typeof res.data.reason === "string" || typeof res.data.error === "string")
                ? {
                    error: String(res.data.reason ?? res.data.error),
                  }
                : {}),
            });
          }

          return {
            total: results.length,
            passed: results.filter((r) => r.ok && r.ciStatus !== "no_checks").length,
            noChecks: results.filter((r) => r.ciStatus === "no_checks").length,
            failed: results.filter((r) => !r.ok).length,
            repaired: results.filter((r) => r.ok && r.ciRepairAttempts > 0).length,
            results,
          };
        },
        {
          when: shouldVerifyPrCi,
          skipReason: ciSkipReason,
          continueOnError: true,
        },
      );
    } catch (err) {
      runError = err;
      throw err;
    } finally {
      if (shouldFinalize && !ctx.signal.aborted && !isRunCancelledError(runError)) {
        try {
          await ctx.step("finalize_run", async () => {
            const res = await ctx.callEndpoint("/api/remediation/finalize", {
              method: "POST",
              timeoutMs: 15_000,
              body: {
                runId: ctx.runId,
                cancelIncomplete: true,
                message: "Workflow finished",
              },
            });
            return res.data;
          });
        } catch {
          // Do not mask primary workflow failure
        }
      }
    }
  },
};
