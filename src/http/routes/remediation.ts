import { existsSync, readdirSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import type { RemediationStore } from "../../db/remediation-store.ts";
import type { RunsStore, RunStatus } from "../../db/runs-store.ts";
import { formatPlanArtifactSlug, formatPlanTrackingKey, resolvePlanManifest } from "../../domain/manifest.ts";
import {
  mergeRemediationPlans,
  type RemediationPlan,
} from "../../domain/remediation-plan.ts";
import {
  buildRemediationBranchName,
  extractCopilotSummaryForPr,
  type RemediationVerificationResult,
  type StructuredRemediationOutput,
  type UpstreamTriageContext,
} from "../../domain/remediation.ts";
import {
  checkPrCiActions,
  type CheckPrCiResult,
} from "../../services/remediation/ci.ts";
import {
  getCopilotPatchHttpStatus,
  runCopilotRemediationPatch,
  type RunCopilotPatchInput,
} from "../../services/remediation/copilot.ts";
import {
  createRemediationDraftPr,
  type CreateDraftPrInput,
} from "../../services/remediation/pr.ts";
import {
  DEFAULT_RESCUE_CREDIT_BUDGET,
  runAiRescueHook,
  type RunAiRescueInput,
} from "../../services/remediation/rescue.ts";
import {
  verifyRemediationWorkspace,
  type VerifyRemediationInput,
} from "../../services/remediation/verify.ts";
import {
  ensureCleanWorkspaceBranch,
  prepareRemediationWorkspace,
  prepareRemediationWorkspacesBatch,
  type CommandRunner,
  type PrepareWorkspaceInput,
  type PrepareWorkspaceResult,
  type PrepareWorkspacesBatchInput,
} from "../../services/remediation/workspace.ts";
import {
  bindExecEnv,
  bindExecSignal,
  isRunCancelledError,
  RunCancelledError,
  runCommand,
} from "../../shared/exec.ts";
import {
  readRunArtifactJson,
  resolveRunId,
  saveRunArtifact,
} from "../../shared/runs.ts";

const STRAY_TEMP_DIR_RE = /^\.(?:taskpilot-lock-[a-z0-9._-]+|[a-z0-9._-]+-resolution)$/i;

/**
 * Removes untracked temporary lockfile-resolution directories that Copilot
 * occasionally creates inside the repository (e.g. `.domutils-resolution/`,
 * `.taskpilot-lock-*`) so they never pollute verification diffs or PR commits.
 */
async function cleanupStrayTempDirs(
  workspacePath: string,
  exec: CommandRunner,
): Promise<string[]> {
  if (!workspacePath || !existsSync(workspacePath)) return [];
  let candidates: string[] = [];
  try {
    candidates = readdirSync(workspacePath, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && STRAY_TEMP_DIR_RE.test(entry.name))
      .map((entry) => entry.name);
  } catch {
    return [];
  }
  if (candidates.length === 0) return [];

  const removed: string[] = [];
  for (const name of candidates) {
    // Only remove if completely untracked in git
    const trackedRes = await exec(["git", "ls-files", "--", name], {
      cwd: workspacePath,
      timeoutMs: 10_000,
    });
    if (trackedRes.exitCode === 0 && !trackedRes.timedOut && !trackedRes.stdout.trim()) {
      await rm(join(workspacePath, name), { recursive: true, force: true }).catch(() => {});
      removed.push(name);
    }
  }
  return removed;
}

export function formatVerifyEventMessage(
  result: RemediationVerificationResult,
  isFallback = result.nextAction === "fallback_to_consumers",
): string {
  if (result.passed) {
    const statusTag = result.copilotStatus ? ` [${result.copilotStatus}]` : "";
    const reasonText = result.copilotReason?.trim();
    return `Verification passed${statusTag} (${result.changedFiles.length} file(s) changed, ${result.commands.length} command(s))${reasonText ? ` — ${reasonText}` : ""}`;
  }
  if (isFallback) {
    const fallbackTargets = (result.fallbackPlans ?? [])
      .map((p) => p.targetRepo)
      .join(", ");
    const targetText = fallbackTargets ? ` (${fallbackTargets})` : "";
    const statusTag = result.copilotStatus ? ` [${result.copilotStatus}]` : "";
    const reasonText =
      result.fallbackReason?.trim() ||
      result.copilotReason?.trim() ||
      "upstream change not required/available";
    return `Fallback to consumer(s)${targetText}${statusTag}: ${reasonText}`;
  }
  return `Verification failed: ${result.failureSummary ?? "checks did not pass"}`;
}

export interface RemediationRouteDeps {
  exec?: CommandRunner;
  runsStore?: RunsStore;
  remediationStore?: RemediationStore;
}

async function parseJsonObject(
  rawBody: string,
): Promise<Record<string, unknown>> {
  if (!rawBody.trim()) {
    throw new Error("Invalid JSON body: request body is empty.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSON body: ${msg}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Expected a JSON object body.");
  }
  return parsed as Record<string, unknown>;
}

function assertPlan(value: unknown): RemediationPlan {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Expected a JSON object for field `plan`.");
  }
  const plan = value as Partial<RemediationPlan>;
  if (typeof plan.targetRepo !== "string" || !plan.targetRepo.trim()) {
    throw new Error("Invalid JSON body: `plan.targetRepo` is required.");
  }
  if (!Array.isArray(plan.packages)) {
    throw new Error("Invalid JSON body: `plan.packages` must be an array.");
  }
  return plan as RemediationPlan;
}

export function createRemediationRoute(
  deps: RemediationRouteDeps = {},
): Hono {
  const route = new Hono();
  const exec = deps.exec ?? runCommand;
  const runsStore = deps.runsStore;
  const remediationStore = deps.remediationStore;

  const createAbortScope = (runId: string, requestSignal?: AbortSignal) => {
    const scope = runsStore?.createRunAbortSignal(runId, requestSignal);
    const signal = scope?.signal ?? requestSignal;
    const scopedExec = signal ? bindExecSignal(exec, signal) : exec;
    const throwIfCancelled = () => {
      if (signal?.aborted || runsStore?.isRunCancelled(runId)) {
        throw new RunCancelledError(signal?.reason ?? "Run was cancelled");
      }
    };
    const markCancelledIfClientAborted = () => {
      if (requestSignal?.aborted && runsStore && !runsStore.isRunCancelled(runId)) {
        runsStore.cancelRun(runId, {
          reason: "Request aborted by client/orchestrator",
        });
      }
    };
    return {
      signal,
      exec: scopedExec,
      throwIfCancelled,
      markCancelledIfClientAborted,
      cleanup: () => scope?.cleanup(),
    };
  };

  interface RunPrCiCheckAndRepairInput {
    runId: string;
    plan: RemediationPlan;
    targetRepo: string;
    workspacePath: string;
    remediationBranch: string;
    baseBranch: string;
    prUrl: string;
    commitSha: string | null;
    reportPath: string | null;
    maxCiRepairAttempts: number;
    creditBudget: number;
    creditsUsed: number;
    rescueCreditBudget: number;
    enableAiRescue: boolean;
    allowUnrelated403Overrides?: boolean;
    ensureDepsInstalled: boolean;
    verifyDownstream: boolean;
    persist: boolean;
    ciTimeoutMs?: number;
    ciPollIntervalMs?: number;
    ciNoChecksGraceMs?: number;
    copilotSummary?: string | null;
    upstreamContext?: UpstreamTriageContext | null;
    upstreamContexts?: UpstreamTriageContext[] | null;
    changedFiles?: string[];
    patchAttempt?: number;
    repoExec: CommandRunner;
    abortScope: ReturnType<typeof createAbortScope>;
  }

  interface RunPrCiCheckAndRepairResult {
    ok: boolean;
    prUrl: string;
    prUpdated: boolean;
    commitSha: string | null;
    reportPath: string | null;
    ciChecks: CheckPrCiResult;
    ciRepairAttempts: number;
    creditsUsed: number;
    reason?: string;
  }

  const runPrCiCheckAndRepair = async (
    params: RunPrCiCheckAndRepairInput,
  ): Promise<RunPrCiCheckAndRepairResult> => {
    const {
      runId,
      plan,
      targetRepo,
      workspacePath,
      remediationBranch,
      baseBranch,
      maxCiRepairAttempts,
      creditBudget,
      rescueCreditBudget,
      enableAiRescue,
      allowUnrelated403Overrides,
      ensureDepsInstalled,
      verifyDownstream,
      persist,
      ciTimeoutMs,
      ciPollIntervalMs,
      ciNoChecksGraceMs,
      copilotSummary,
      upstreamContext,
      upstreamContexts,
      patchAttempt = 1,
      repoExec,
      abortScope,
    } = params;

    let activePrUrl = params.prUrl;
    let activeCommitSha = params.commitSha;
    let activeReportPath = params.reportPath;
    let prUpdated = false;
    let currentCredits = params.creditsUsed;
    let changedFiles = params.changedFiles ?? [];
    let ciRepairAttempt = 0;

    while (true) {
      abortScope.throwIfCancelled();
      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: "verifying",
        remediationBranch,
        prUrl: activePrUrl,
        reportPath: activeReportPath,
        currentStep: "ci",
      });
      runsStore?.recordEvent(runId, {
        scope: formatPlanTrackingKey(plan),
        stepId: "ci",
        status: "started",
        attempt: ciRepairAttempt + 1,
        message: `Checking GitHub Actions for PR ${activePrUrl}`,
      });

      const ciChecks = await checkPrCiActions(
        {
          targetRepo,
          prUrl: activePrUrl,
          commitSha: activeCommitSha,
          workspacePath,
          timeoutMs: ciTimeoutMs,
          pollIntervalMs: ciPollIntervalMs,
          noChecksGraceMs: ciNoChecksGraceMs,
          signal: abortScope.signal,
        },
        repoExec,
      );
      abortScope.throwIfCancelled();

      if (ciChecks.status === "passed" || ciChecks.status === "no_checks") {
        runsStore?.recordEvent(runId, {
          scope: formatPlanTrackingKey(plan),
          stepId: "ci",
          status: ciChecks.status === "passed" ? "succeeded" : "info",
          attempt: ciRepairAttempt + 1,
          durationMs: ciChecks.durationMs,
          message:
            ciChecks.status === "passed"
              ? `PR CI checks passed (${ciChecks.checks.length} check(s))`
              : `No GitHub Actions / PR checks triggered for ${activePrUrl}`,
        });
        return {
          ok: true,
          prUrl: activePrUrl,
          prUpdated,
          commitSha: activeCommitSha,
          reportPath: activeReportPath,
          ciChecks,
          ciRepairAttempts: ciRepairAttempt,
          creditsUsed: currentCredits,
        };
      }

      runsStore?.recordEvent(runId, {
        scope: formatPlanTrackingKey(plan),
        stepId: "ci",
        status: "failed",
        attempt: ciRepairAttempt + 1,
        durationMs: ciChecks.durationMs,
        message:
          ciChecks.failureSummary ??
          `PR CI checks ended with status '${ciChecks.status}'`,
      });

      const canRepairCi =
        enableAiRescue &&
        ciChecks.status === "failed" &&
        ciRepairAttempt < maxCiRepairAttempts &&
        currentCredits < creditBudget;

      if (!canRepairCi) {
        const reason =
          ciChecks.failureSummary ||
          `PR CI checks ${ciChecks.status} for ${activePrUrl}`;
        remediationStore?.markRepoFailed(runId, formatPlanTrackingKey(plan), {
          reason,
          attempt: patchAttempt,
          creditsUsed: currentCredits,
          creditBudget,
          autoFinalize: false,
        });
        return {
          ok: false,
          prUrl: activePrUrl,
          prUpdated,
          commitSha: activeCommitSha,
          reportPath: activeReportPath,
          ciChecks,
          ciRepairAttempts: ciRepairAttempt,
          creditsUsed: currentCredits,
          reason,
        };
      }

      ciRepairAttempt += 1;
      runsStore?.recordEvent(runId, {
        scope: formatPlanTrackingKey(plan),
        stepId: "ci",
        status: "info",
        attempt: ciRepairAttempt,
        message: `[AI Rescue] PR CI failed; launching Copilot CI repair (${ciRepairAttempt}/${maxCiRepairAttempts}, limit ${Math.min(rescueCreditBudget, Math.max(0, creditBudget - currentCredits))} cr)`,
      });

      const ciRescue = await runAiRescueHook(
        {
          runId,
          stage: "ci",
          workspacePath,
          plan,
          errorOutput:
            ciChecks.failureSummary ?? "GitHub Actions CI check failed.",
          changedFiles,
          allowUnrelated403Overrides,
          rescueCreditBudget,
          totalCreditBudget: creditBudget,
          creditsUsed: currentCredits,
          persist,
        },
        repoExec,
      );
      abortScope.throwIfCancelled();
      currentCredits = ciRescue.creditsUsed;
      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        creditsUsed: currentCredits,
        creditBudget,
        currentStep: "ci",
      });
      runsStore?.recordEvent(runId, {
        scope: formatPlanTrackingKey(plan),
        stepId: "ci",
        status: ciRescue.outcome === "RECOVERED" ? "succeeded" : "failed",
        attempt: ciRepairAttempt,
        durationMs: ciRescue.durationMs,
        message: `[AI Rescue] CI repair ${ciRescue.outcome} (${ciRescue.creditsSpent} cr, total ${currentCredits}/${creditBudget}): ${ciRescue.summary}`,
      });

      if (ciRescue.outcome !== "RECOVERED") {
        const reason = `PR CI failed and Copilot repair returned ${ciRescue.outcome}: ${ciRescue.summary}`;
        remediationStore?.markRepoFailed(runId, formatPlanTrackingKey(plan), {
          reason,
          attempt: patchAttempt,
          creditsUsed: currentCredits,
          creditBudget,
          autoFinalize: false,
        });
        return {
          ok: false,
          prUrl: activePrUrl,
          prUpdated,
          commitSha: activeCommitSha,
          reportPath: activeReportPath,
          ciChecks,
          ciRepairAttempts: ciRepairAttempt,
          creditsUsed: currentCredits,
          reason,
        };
      }

      const reverify = await verifyRemediationWorkspace(
        {
          runId,
          workspacePath,
          plan,
          requireChanges: false,
          ensureDepsInstalled,
          verifyDownstream,
          persist,
        },
        repoExec,
      );
      abortScope.throwIfCancelled();
      changedFiles = reverify.changedFiles;
      if (!reverify.passed) {
        const reason =
          reverify.failureSummary ||
          `Local re-verification failed after Copilot CI repair (attempt ${ciRepairAttempt}).`;
        remediationStore?.markRepoFailed(runId, formatPlanTrackingKey(plan), {
          reason,
          attempt: patchAttempt,
          creditsUsed: currentCredits,
          creditBudget,
          autoFinalize: false,
        });
        return {
          ok: false,
          prUrl: activePrUrl,
          prUpdated,
          commitSha: activeCommitSha,
          reportPath: activeReportPath,
          ciChecks,
          ciRepairAttempts: ciRepairAttempt,
          creditsUsed: currentCredits,
          reason,
        };
      }

      const updatedPr = await createRemediationDraftPr(
        {
          runId,
          workspacePath,
          plan,
          remediationBranch,
          baseBranch,
          verification: reverify,
          copilotSummary: copilotSummary ?? null,
          upstreamContext: upstreamContext ?? null,
          upstreamContexts: upstreamContexts ?? null,
          draft: true,
          dryRun: false,
          persist,
        },
        repoExec,
      );
      abortScope.throwIfCancelled();
      activePrUrl = updatedPr.prUrl ?? activePrUrl;
      activeCommitSha = updatedPr.commitSha;
      activeReportPath = updatedPr.artifacts?.prReportPath ?? activeReportPath;
      prUpdated = Boolean(updatedPr.prUpdated) || prUpdated;
    }
  };

  /**
   * POST /api/remediation/workspace/prepare
   * Phase 2 Step 1 (single repo): Prepares a persistent cached workspace in `.workspaces/`
   * and checks out the remediation branch. Defers `npm install` by default (`installDeps: false`)
   * so patching happens before installing dependencies.
   */
  route.post("/workspace/prepare", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const plan = assertPlan(body.plan);
    const runId = resolveRunId(body.runId, runsStore);

    const input: PrepareWorkspaceInput = {
      runId,
      plan,
      baseBranch: typeof body.baseBranch === "string" ? body.baseBranch : undefined,
      branchPrefix:
        typeof body.branchPrefix === "string" ? body.branchPrefix : undefined,
      remediationBranch:
        typeof body.remediationBranch === "string"
          ? body.remediationBranch
          : undefined,
      reuseExisting:
        typeof body.reuseExisting === "boolean" ? body.reuseExisting : undefined,
      installDeps:
        typeof body.installDeps === "boolean" ? body.installDeps : undefined,
      workspacesRoot:
        typeof body.workspacesRoot === "string" ? body.workspacesRoot : undefined,
      timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : undefined,
      installTimeoutMs:
        typeof body.installTimeoutMs === "number"
          ? body.installTimeoutMs
          : undefined,
      enableAiRescue:
        typeof body.enableAiRescue === "boolean"
          ? body.enableAiRescue
          : undefined,
      rescueCreditBudget:
        typeof body.rescueCreditBudget === "number"
          ? body.rescueCreditBudget
          : undefined,
      totalCreditBudget:
        typeof body.creditBudget === "number"
          ? body.creditBudget
          : typeof body.totalCreditBudget === "number"
            ? body.totalCreditBudget
            : undefined,
      persist: typeof body.persist === "boolean" ? body.persist : undefined,
    };

    const startMs = performance.now();
    const releaseActivity = runsStore?.trackRunActivity(runId);
    const abortScope = createAbortScope(runId, c.req.raw.signal);
    remediationStore?.updateRepo(runId, plan.targetRepo, {
      plan,
      status: "preparing",
      currentStep: "prepare",
      clearError: true,
    });
    runsStore?.recordEvent(runId, {
      scope: formatPlanTrackingKey(plan),
      stepId: "prepare",
      status: "started",
      message: `Preparing workspace for ${plan.targetRepo}@${input.baseBranch ?? plan.branch ?? "main"}`,
    });

    try {
      abortScope.throwIfCancelled();
      const result = await prepareRemediationWorkspace(input, abortScope.exec);
      abortScope.throwIfCancelled();
      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: "prepared",
        remediationBranch: result.remediationBranch,
        cacheHit: result.cacheHit,
        ...(result.rescueCreditsSpent
          ? { creditsUsed: result.rescueCreditsSpent }
          : {}),
        currentStep: "prepare",
      });
      runsStore?.recordEvent(runId, {
        scope: formatPlanTrackingKey(plan),
        stepId: "prepare",
        status: "succeeded",
        durationMs: Math.round(performance.now() - startMs),
        message: result.rescueOutcome
          ? `Workspace ready via AI rescue (${result.rescueOutcome}, ${result.rescueCreditsSpent ?? 0} cr, branch ${result.remediationBranch})`
          : `Workspace ready (${result.cacheHit ? "cache hit" : "fresh clone"}, branch ${result.remediationBranch})`,
      });
      return c.json({
        ok: true,
        ...result,
        plan,
      });
    } catch (err) {
      if (isRunCancelledError(err)) {
        abortScope.markCancelledIfClientAborted();
        return c.json(
          {
            ok: false,
            cancelled: true,
            runId,
            status: "cancelled",
            error: err.message,
          },
          409,
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: "failed",
        lastError: msg,
        currentStep: "prepare",
        autoFinalize: true,
        event: {
          scope: formatPlanTrackingKey(plan),
          stepId: "prepare",
          status: "failed",
          durationMs: Math.round(performance.now() - startMs),
          message: `Workspace preparation failed: ${msg}`,
        },
      });
      throw err;
    } finally {
      abortScope.cleanup();
      releaseActivity?.();
    }
  });

  /**
   * POST /api/remediation/workspaces/prepare
   * Phase 2 Step 1 (batch): Clones/updates all target repositories in `.workspaces/`
   * and checks out each remediation branch. Defers `npm install` by default (`installDeps: false`)
   * so registries blocking Critical vulnerable packages do not fail preparation before patching.
   */
  route.post("/workspaces/prepare", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const runId = resolveRunId(body.runId, runsStore);

    let rawPlans: unknown = body.plans;
    if (rawPlans === undefined && typeof body.runId === "string" && body.runId.trim()) {
      const stored = await readRunArtifactJson<{ plans?: unknown[] }>(
        runId,
        "plans.json",
      );
      if (stored && Array.isArray(stored.plans)) {
        rawPlans = stored.plans;
      }
    }
    if (!Array.isArray(rawPlans)) {
      return c.json(
        {
          ok: false,
          error:
            "Invalid JSON body: `plans` must be an array (or provide `runId` with stored plans.json).",
        },
        400,
      );
    }
    // Always prepare owned-library repos before consumer-repo targets so sequential
    // DAG loops (e.g. Dagu max_concurrent=1) finish upstream triage first and can
    // merge any consumer fallback plans into queued consumer workspaces (1 PR per repo).
    const plans = rawPlans
      .map((p) => assertPlan(p))
      .sort((a, b) => {
        const rank = (o: RemediationPlan["ownership"]) =>
          o === "owned-library" ? 0 : 1;
        return rank(a.ownership) - rank(b.ownership);
      });
    const persist = typeof body.persist === "boolean" ? body.persist : true;

    const input: PrepareWorkspacesBatchInput = {
      runId,
      plans,
      branchPrefix:
        typeof body.branchPrefix === "string" ? body.branchPrefix : undefined,
      reuseExisting:
        typeof body.reuseExisting === "boolean" ? body.reuseExisting : undefined,
      installDeps:
        typeof body.installDeps === "boolean" ? body.installDeps : undefined,
      workspacesRoot:
        typeof body.workspacesRoot === "string" ? body.workspacesRoot : undefined,
      timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : undefined,
      installTimeoutMs:
        typeof body.installTimeoutMs === "number"
          ? body.installTimeoutMs
          : undefined,
      enableAiRescue:
        typeof body.enableAiRescue === "boolean"
          ? body.enableAiRescue
          : undefined,
      rescueCreditBudget:
        typeof body.rescueCreditBudget === "number"
          ? body.rescueCreditBudget
          : undefined,
      totalCreditBudget:
        typeof body.creditBudget === "number"
          ? body.creditBudget
          : typeof body.totalCreditBudget === "number"
            ? body.totalCreditBudget
            : undefined,
      persist: typeof body.persist === "boolean" ? body.persist : undefined,
    };

    const releaseActivity = runsStore?.trackRunActivity(runId);
    const abortScope = createAbortScope(runId, c.req.raw.signal);
    try {
      abortScope.throwIfCancelled();
      if (runsStore && plans.length > 0) {
        for (const plan of plans) {
          remediationStore?.updateRepo(runId, plan.targetRepo, {
            plan,
            currentStep: "prepare",
          });
        }
      }

      const repoStartTimes = new Map<string, number>();
      const result = await prepareRemediationWorkspacesBatch(input, abortScope.exec, {
        onRepoStart: (plan, index, total) => {
          repoStartTimes.set(plan.targetRepo, performance.now());
          remediationStore?.updateRepo(runId, plan.targetRepo, {
            plan,
            status: "preparing",
            currentStep: "prepare",
            clearError: true,
          });
          runsStore?.recordEvent(runId, {
            scope: formatPlanTrackingKey(plan),
            stepId: "prepare",
            status: "started",
            message: `[${index + 1}/${total}] Preparing workspace for ${plan.targetRepo}`,
          });
        },
        onRepoDone: (prepared, index, total) => {
          const started = repoStartTimes.get(prepared.targetRepo);
          const durationMs = started ? Math.round(performance.now() - started) : null;
          remediationStore?.updateRepo(runId, prepared.targetRepo, {
            plan: prepared.plan,
            status: "prepared",
            remediationBranch: prepared.remediationBranch,
            cacheHit: prepared.cacheHit,
            currentStep: "prepare",
          });
          runsStore?.recordEvent(runId, {
            scope: formatPlanTrackingKey(prepared.plan),
            stepId: "prepare",
            status: "succeeded",
            durationMs,
            message: `[${index + 1}/${total}] Workspace ready (${prepared.cacheHit ? "cache hit" : "fresh clone"}, branch ${prepared.remediationBranch})`,
          });
        },
        onRepoError: (plan, err, index, total) => {
          if (isRunCancelledError(err)) {
            throw err;
          }
          const started = repoStartTimes.get(plan.targetRepo);
          const durationMs = started ? Math.round(performance.now() - started) : null;
          const msg = err instanceof Error ? err.message : String(err);
          remediationStore?.updateRepo(runId, plan.targetRepo, {
            plan,
            status: "failed",
            lastError: msg,
            currentStep: "prepare",
          });
          runsStore?.recordEvent(runId, {
            scope: formatPlanTrackingKey(plan),
            stepId: "prepare",
            status: "failed",
            durationMs,
            message: `[${index + 1}/${total}] Prepare failed: ${msg}`,
          });
        },
      });

      abortScope.throwIfCancelled();

      if (plans.length > 0 && result.workspaces.length === 0) {
        runsStore?.finalizeRun(runId, {
          status: "failed",
          error: "All workspace preparations failed",
          message: "All workspace preparations failed",
        });
      }

      if (persist) {
        await saveRunArtifact(
          runId,
          "workspaces.json",
          `${JSON.stringify(result, null, 2)}\n`,
        );
      }

      return c.json({
        ok: true,
        targetRepos: result.workspaces.map((w) => w.targetRepo),
        ...result,
      });
    } catch (err) {
      if (isRunCancelledError(err)) {
        abortScope.markCancelledIfClientAborted();
        return c.json(
          {
            ok: false,
            cancelled: true,
            runId,
            status: "cancelled",
            error: err.message,
          },
          409,
        );
      }
      throw err;
    } finally {
      abortScope.cleanup();
      releaseActivity?.();
    }
  });

  /**
   * POST /api/remediation/patch
   * Phase 2 Step 2: Runs GitHub Copilot CLI inside the workspace with retry & credit limits.
   */
  route.post("/patch", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const plan = assertPlan(body.plan);
    const workspacePath =
      typeof body.workspacePath === "string" ? body.workspacePath.trim() : "";
    const dryRun = Boolean(body.dryRun);
    if (!workspacePath && !dryRun) {
      return c.json(
        { ok: false, error: "Field `workspacePath` is required." },
        400,
      );
    }

    const runId = resolveRunId(body.runId, runsStore);

    const input: RunCopilotPatchInput = {
      runId,
      workspacePath,
      plan,
      attempt: typeof body.attempt === "number" ? body.attempt : undefined,
      maxRetries: typeof body.maxRetries === "number" ? body.maxRetries : undefined,
      creditBudget:
        typeof body.creditBudget === "number" ? body.creditBudget : undefined,
      creditsUsed:
        typeof body.creditsUsed === "number" ? body.creditsUsed : undefined,
      creditsPerAttempt:
        typeof body.creditsPerAttempt === "number"
          ? body.creditsPerAttempt
          : undefined,
      previousError:
        typeof body.previousError === "string" ? body.previousError : null,
      depsInstalled:
        typeof body.depsInstalled === "boolean" ? body.depsInstalled : undefined,
      impactScope:
        body.impactScope === "PUBLISHED_RUNTIME" ||
        body.impactScope === "BUILD_OR_DEV" ||
        body.impactScope === "UNKNOWN"
          ? body.impactScope
          : undefined,
      allowUnrelated403Overrides:
        typeof body.allowUnrelated403Overrides === "boolean"
          ? body.allowUnrelated403Overrides
          : undefined,
      model: typeof body.model === "string" ? body.model : undefined,
      extraInstructions:
        typeof body.extraInstructions === "string"
          ? body.extraInstructions
          : undefined,
      timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : undefined,
      dryRun,
      persist: typeof body.persist === "boolean" ? body.persist : true,
    };

    const attempt = input.attempt ?? 1;
    const startMs = performance.now();
    const releaseActivity = runsStore?.trackRunActivity(runId);
    const abortScope = createAbortScope(runId, c.req.raw.signal);
    remediationStore?.updateRepo(runId, plan.targetRepo, {
      plan,
      status: "patching",
      attempt,
      maxRetries: input.maxRetries ?? null,
      creditsUsed: input.creditsUsed ?? 0,
      creditBudget: input.creditBudget ?? null,
      currentStep: "patch",
      clearError: true,
    });
    runsStore?.recordEvent(runId, {
      scope: formatPlanTrackingKey(plan),
      stepId: "patch",
      status: "started",
      attempt,
      message: `Copilot patch started (attempt ${attempt}${input.maxRetries ? `/${input.maxRetries}` : ""})`,
    });

    try {
      abortScope.throwIfCancelled();
      const result = await runCopilotRemediationPatch(input, abortScope.exec);
      abortScope.throwIfCancelled();
      const durationMs = Math.round(performance.now() - startMs);
      const httpStatus = getCopilotPatchHttpStatus(result);
      const isTerminalFailure = !result.ok && httpStatus >= 400;

      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: isTerminalFailure ? "failed" : "patching",
        attempt: result.attempt,
        maxRetries: result.maxRetries,
        creditsUsed: result.creditsUsed,
        creditBudget: result.creditBudget,
        lastError: result.ok ? null : (result.error ?? result.code ?? "Copilot patch failed"),
        clearError: result.ok,
        currentStep: "patch",
        autoFinalize: isTerminalFailure,
        event: {
          scope: formatPlanTrackingKey(plan),
          stepId: "patch",
          status: result.ok ? "succeeded" : "failed",
          attempt: result.attempt,
          durationMs,
          message: result.ok
            ? `Copilot patch finished (${result.changedFiles.length} file(s) changed, credits ${result.creditsUsed}/${result.creditBudget})`
            : `Copilot patch failed (${result.code ?? "ERROR"}): ${result.error ?? "unknown error"}`,
        },
      });

      return c.json(result, httpStatus);
    } catch (err) {
      if (isRunCancelledError(err)) {
        abortScope.markCancelledIfClientAborted();
        return c.json(
          {
            ok: false,
            cancelled: true,
            runId,
            status: "cancelled",
            error: err.message,
          },
          409,
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: "failed",
        lastError: msg,
        currentStep: "patch",
        autoFinalize: true,
        event: {
          scope: formatPlanTrackingKey(plan),
          stepId: "patch",
          status: "failed",
          attempt,
          durationMs: Math.round(performance.now() - startMs),
          message: `Copilot patch errored: ${msg}`,
        },
      });
      throw err;
    } finally {
      abortScope.cleanup();
      releaseActivity?.();
    }
  });

  /**
   * POST /api/remediation/verify
   * Phase 2 Step 3: Verifies git diff, lockfile upgrade satisfaction, repo build/test,
   * and optional downstream consumer validation.
   */
  route.post("/verify", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const plan = assertPlan(body.plan);
    const workspacePath =
      typeof body.workspacePath === "string" ? body.workspacePath.trim() : "";
    if (!workspacePath) {
      return c.json(
        { ok: false, error: "Field `workspacePath` is required." },
        400,
      );
    }

    const runId = resolveRunId(body.runId, runsStore);

    const input: VerifyRemediationInput = {
      runId,
      workspacePath,
      plan,
      commands: Array.isArray(body.commands)
        ? body.commands.filter((x): x is string => typeof x === "string")
        : undefined,
      requireChanges:
        typeof body.requireChanges === "boolean" ? body.requireChanges : undefined,
      verifyLockfile:
        typeof body.verifyLockfile === "boolean" ? body.verifyLockfile : undefined,
      verifyDownstream:
        typeof body.verifyDownstream === "boolean"
          ? body.verifyDownstream
          : undefined,
      downstreamRepos: Array.isArray(body.downstreamRepos)
        ? body.downstreamRepos.filter((x): x is string => typeof x === "string")
        : undefined,
      copilotOutput:
        typeof body.copilotOutput === "string" ? body.copilotOutput : undefined,
      copilotStructuredOutput:
        body.copilotStructuredOutput &&
        typeof body.copilotStructuredOutput === "object" &&
        !Array.isArray(body.copilotStructuredOutput)
          ? (body.copilotStructuredOutput as StructuredRemediationOutput)
          : undefined,
      commandTimeoutMs:
        typeof body.commandTimeoutMs === "number"
          ? body.commandTimeoutMs
          : undefined,
      persist: typeof body.persist === "boolean" ? body.persist : true,
    };

    const startMs = performance.now();
    const releaseActivity = runsStore?.trackRunActivity(runId);
    const abortScope = createAbortScope(runId, c.req.raw.signal);
    remediationStore?.updateRepo(runId, plan.targetRepo, {
      plan,
      status: "verifying",
      currentStep: "verify",
    });
    runsStore?.recordEvent(runId, {
      scope: formatPlanTrackingKey(plan),
      stepId: "verify",
      status: "started",
      message: `Verifying lockfile & tests for ${plan.targetRepo}`,
    });

    try {
      abortScope.throwIfCancelled();
      const result = await verifyRemediationWorkspace(input, abortScope.exec);
      abortScope.throwIfCancelled();
      const durationMs = Math.round(performance.now() - startMs);
      const isFallback = result.nextAction === "fallback_to_consumers";

      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: isFallback ? "completed" : "verifying",
        lastError:
          result.passed || isFallback
            ? null
            : (result.failureSummary ?? "Verification failed"),
        clearError: result.passed || isFallback,
        currentStep: "verify",
        autoFinalize: false,
      });
      runsStore?.recordEvent(runId, {
        scope: formatPlanTrackingKey(plan),
        stepId: "verify",
        status: result.passed ? "succeeded" : isFallback ? "info" : "failed",
        durationMs,
        message: formatVerifyEventMessage(result, isFallback),
      });
      return c.json({
        ok: true,
        runId,
        workspacePath,
        ...result,
      });
    } catch (err) {
      if (isRunCancelledError(err)) {
        abortScope.markCancelledIfClientAborted();
        return c.json(
          {
            ok: false,
            cancelled: true,
            runId,
            status: "cancelled",
            error: err.message,
          },
          409,
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: "failed",
        lastError: msg,
        currentStep: "verify",
        autoFinalize: true,
        event: {
          scope: formatPlanTrackingKey(plan),
          stepId: "verify",
          status: "failed",
          durationMs: Math.round(performance.now() - startMs),
          message: `Verification errored: ${msg}`,
        },
      });
      throw err;
    } finally {
      abortScope.cleanup();
      releaseActivity?.();
    }
  });

  /**
   * POST /api/remediation/pr
   * Phase 3: Commits verified changes, pushes temporary branch, and opens a Draft PR
   * (or generates only the Markdown report when `dryRun: true`).
   */
  route.post("/pr", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const plan = assertPlan(body.plan);
    const remediationBranch =
      typeof body.remediationBranch === "string"
        ? body.remediationBranch.trim()
        : "";
    if (!remediationBranch) {
      return c.json(
        { ok: false, error: "Field `remediationBranch` is required." },
        400,
      );
    }

    const dryRun = Boolean(body.dryRun);
    const workspacePath =
      typeof body.workspacePath === "string" ? body.workspacePath.trim() : "";
    if (!workspacePath && !dryRun) {
      return c.json(
        { ok: false, error: "Field `workspacePath` is required." },
        400,
      );
    }

    const runId = resolveRunId(body.runId, runsStore);

    const rawUpstream =
      body.upstreamContext &&
      typeof body.upstreamContext === "object" &&
      !Array.isArray(body.upstreamContext)
        ? (body.upstreamContext as Record<string, unknown>)
        : null;
    const upstreamContext: UpstreamTriageContext | null =
      rawUpstream &&
      typeof rawUpstream.repository === "string" &&
      rawUpstream.repository.trim()
        ? {
            repository: rawUpstream.repository.trim(),
            status:
              typeof rawUpstream.status === "string"
                ? rawUpstream.status
                : null,
            reason:
              typeof rawUpstream.reason === "string"
                ? rawUpstream.reason
                : null,
            copilotSummary:
              typeof rawUpstream.copilotSummary === "string"
                ? rawUpstream.copilotSummary
                : null,
          }
        : null;

    const input: CreateDraftPrInput = {
      runId,
      workspacePath,
      plan,
      remediationBranch,
      baseBranch: typeof body.baseBranch === "string" ? body.baseBranch : undefined,
      title: typeof body.title === "string" ? body.title : undefined,
      commitMessage:
        typeof body.commitMessage === "string" ? body.commitMessage : undefined,
      verification:
        body.verification && typeof body.verification === "object"
          ? (body.verification as RemediationVerificationResult)
          : null,
      copilotSummary:
        typeof body.copilotSummary === "string" ? body.copilotSummary : null,
      upstreamContext,
      draft: typeof body.draft === "boolean" ? body.draft : true,
      dryRun,
      persist: typeof body.persist === "boolean" ? body.persist : true,
      timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : undefined,
    };

    const startMs = performance.now();
    const releaseActivity = runsStore?.trackRunActivity(runId);
    const abortScope = createAbortScope(runId, c.req.raw.signal);
    remediationStore?.updateRepo(runId, plan.targetRepo, {
      plan,
      status: "creating_pr",
      remediationBranch,
      dryRun,
      currentStep: "pr",
    });
    runsStore?.recordEvent(runId, {
      scope: formatPlanTrackingKey(plan),
      stepId: "pr",
      status: "started",
      message: dryRun
        ? `Generating dry-run report for ${plan.targetRepo}`
        : `Opening Draft PR for ${plan.targetRepo} (${remediationBranch})`,
    });

    try {
      abortScope.throwIfCancelled();
      const result = await createRemediationDraftPr(input, abortScope.exec);
      abortScope.throwIfCancelled();
      const durationMs = Math.round(performance.now() - startMs);
      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: "completed",
        remediationBranch: result.remediationBranch,
        dryRun: result.dryRun,
        prUrl: result.prUrl,
        reportPath: result.artifacts?.prReportPath ?? null,
        clearError: true,
        currentStep: "pr",
        autoFinalize: true,
        event: {
          scope: formatPlanTrackingKey(plan),
          stepId: "pr",
          status: "succeeded",
          durationMs,
          message: result.prUrl
            ? result.prUpdated
              ? `Draft PR updated: ${result.prUrl}`
              : `Draft PR opened: ${result.prUrl}`
            : `Dry-run report generated (${result.remediationBranch})`,
        },
      });
      return c.json(result);
    } catch (err) {
      if (isRunCancelledError(err)) {
        abortScope.markCancelledIfClientAborted();
        return c.json(
          {
            ok: false,
            cancelled: true,
            runId,
            status: "cancelled",
            error: err.message,
          },
          409,
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      remediationStore?.updateRepo(runId, plan.targetRepo, {
        plan,
        status: "failed",
        lastError: msg,
        currentStep: "pr",
        autoFinalize: true,
        event: {
          scope: formatPlanTrackingKey(plan),
          stepId: "pr",
          status: "failed",
          durationMs: Math.round(performance.now() - startMs),
          message: `PR creation failed: ${msg}`,
        },
      });
      throw err;
    } finally {
      abortScope.cleanup();
      releaseActivity?.();
    }
  });

  /**
   * POST /api/remediation/run-repo
   * Self-contained per-repository Phase 2 & 3 execution (patch -> verify -> retry /
   * consumer fallback -> Draft PR / finalize). Designed for lightweight DAG orchestrators
   * (e.g. Dagu) that only pass `runId` + `targetRepo` instead of large JSON payloads.
   */
  route.post("/run-repo", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const runId = typeof body.runId === "string" ? body.runId.trim() : "";
    if (!runId) {
      return c.json({ ok: false, error: "Field `runId` is required." }, 400);
    }

    const requestedTargetRepo =
      typeof body.targetRepo === "string" ? body.targetRepo.trim() : "";

    type StoredWorkspace = PrepareWorkspaceResult & {
      plan: RemediationPlan;
      deferredExtraInstructions?: string[];
      deferredUpstreamContexts?: UpstreamTriageContext[];
    };
    let workspace: StoredWorkspace | null = null;

    if (
      body.workspace &&
      typeof body.workspace === "object" &&
      !Array.isArray(body.workspace)
    ) {
      const candidate = body.workspace as Partial<StoredWorkspace>;
      workspace = {
        ...(candidate as StoredWorkspace),
        plan: assertPlan(candidate.plan),
        targetRepo:
          typeof candidate.targetRepo === "string" && candidate.targetRepo.trim()
            ? candidate.targetRepo.trim()
            : assertPlan(candidate.plan).targetRepo,
      };
    } else {
      if (!requestedTargetRepo) {
        return c.json(
          {
            ok: false,
            error: "Field `targetRepo` is required when `workspace` is not provided.",
          },
          400,
        );
      }
      const stored = await readRunArtifactJson<{ workspaces?: StoredWorkspace[] }>(
        runId,
        "workspaces.json",
      );
      workspace =
        stored?.workspaces?.find((w) => w.targetRepo === requestedTargetRepo) ?? null;
      if (!workspace) {
        return c.json(
          {
            ok: false,
            error: `Prepared workspace for "${requestedTargetRepo}" not found in run "${runId}".`,
          },
          404,
        );
      }
    }

    const phase =
      typeof body.phase === "string" && body.phase.trim()
        ? body.phase.trim()
        : "Phase 3 - Full Remediation + Draft PR";
    const dryRun =
      typeof body.dryRun === "boolean"
        ? body.dryRun
        : phase !== "Phase 3 - Full Remediation + Draft PR";
    const maxRetries =
      typeof body.maxRetries === "number" && body.maxRetries > 0
        ? Math.min(Math.floor(body.maxRetries), 5)
        : 2;
    const creditBudget =
      typeof body.creditBudget === "number" && body.creditBudget > 0
        ? Math.floor(body.creditBudget)
        : 30;
    const policy403: "auto" | "forbidden" | "escalate_on_retry" | "allowed" =
      body.unrelated403Policy === "allowed" ||
      body.unrelated403Policy === "forbidden" ||
      body.unrelated403Policy === "escalate_on_retry"
        ? body.unrelated403Policy
        : body.allowUnrelated403Overrides === true
          ? "allowed"
          : body.allowUnrelated403Overrides === false
            ? "forbidden"
            : "auto";
    const enableAiRescue =
      typeof body.enableAiRescue === "boolean" ? body.enableAiRescue : true;
    const rescueCreditBudget =
      typeof body.rescueCreditBudget === "number" && body.rescueCreditBudget > 0
        ? Math.floor(body.rescueCreditBudget)
        : DEFAULT_RESCUE_CREDIT_BUDGET;
    const verifyDownstream = Boolean(body.verifyDownstream);
    const checkPrCi =
      typeof body.checkPrCi === "boolean"
        ? body.checkPrCi
        : process.env.NODE_ENV !== "test";
    const maxCiRepairAttempts =
      typeof body.maxCiRepairAttempts === "number" && body.maxCiRepairAttempts >= 0
        ? Math.min(Math.floor(body.maxCiRepairAttempts), 5)
        : 2;
    const ciTimeoutMs =
      typeof body.ciTimeoutMs === "number" && body.ciTimeoutMs > 0
        ? Math.floor(body.ciTimeoutMs)
        : undefined;
    const ciPollIntervalMs =
      typeof body.ciPollIntervalMs === "number" && body.ciPollIntervalMs > 0
        ? Math.floor(body.ciPollIntervalMs)
        : undefined;
    const ciNoChecksGraceMs =
      typeof body.ciNoChecksGraceMs === "number" && body.ciNoChecksGraceMs >= 0
        ? Math.floor(body.ciNoChecksGraceMs)
        : undefined;
    const ensureDepsInstalled =
      typeof body.ensureDepsInstalled === "boolean"
        ? body.ensureDepsInstalled
        : process.env.NODE_ENV !== "test";
    const persist = typeof body.persist === "boolean" ? body.persist : true;
    const deferConsumerFallbacks = Boolean(body.deferConsumerFallbacks);
    const workspacesRoot =
      typeof body.workspacesRoot === "string" ? body.workspacesRoot : undefined;

    const releaseActivity = runsStore?.trackRunActivity(runId);
    const abortScope = createAbortScope(runId, c.req.raw.signal);

    let activePlan: RemediationPlan = workspace.plan;

    const executeSingleWorkspace = async (
      ws: StoredWorkspace,
      opts: {
        allowConsumerFallback: boolean;
        verifyDownstream: boolean;
        extraInstructions?: string;
        upstreamContext?: UpstreamTriageContext | null;
        upstreamContexts?: UpstreamTriageContext[] | null;
      },
    ): Promise<Record<string, unknown>[]> => {
      activePlan = ws.plan;
      const manifest = resolvePlanManifest(ws.plan);
      let npmCacheDir: string | null = null;
      if (manifest.ecosystem === "npm") {
        npmCacheDir = await mkdtemp(join(tmpdir(), "taskpilot-npm-cache-"));
      }
      const repoExec = npmCacheDir
        ? bindExecEnv(abortScope.exec, {
            npm_config_cache: npmCacheDir,
            NPM_CONFIG_CACHE: npmCacheDir,
          })
        : abortScope.exec;

      try {
      let attempt = 1;
      let creditsUsed = ws.rescueCreditsSpent ?? 0;
      let previousError: string | null = null;
      let allowUnrelated403Overrides: boolean | undefined =
        policy403 === "allowed"
          ? true
          : policy403 === "forbidden" || policy403 === "escalate_on_retry"
            ? false
            : undefined;
      let prRescueUsed = false;
      const mergedExtraInstructions = [
        opts.extraInstructions?.trim(),
        ws.rescueHints?.trim()
          ? `Prepare AI rescue notes: ${ws.rescueHints.trim()}`
          : "",
      ]
        .filter(Boolean)
        .join("\n\n");

      while (true) {
        abortScope.throwIfCancelled();
        await ensureCleanWorkspaceBranch(
          ws.workspacePath,
          ws.remediationBranch,
          ws.baseBranch,
          repoExec,
        );
        abortScope.throwIfCancelled();
        const patchStartMs = performance.now();
        remediationStore?.updateRepo(runId, ws.plan.targetRepo, {
          plan: ws.plan,
          status: "patching",
          attempt,
          maxRetries,
          creditsUsed,
          creditBudget,
          currentStep: "patch",
          clearError: true,
        });
        runsStore?.recordEvent(runId, {
          scope: formatPlanTrackingKey(ws.plan),
          stepId: "patch",
          status: "started",
          attempt,
          message: `Copilot patch started (attempt ${attempt}/${maxRetries})`,
        });

        const patch = await runCopilotRemediationPatch(
          {
            runId,
            workspacePath: ws.workspacePath,
            plan: ws.plan,
            attempt,
            maxRetries,
            creditBudget,
            creditsUsed,
            previousError,
            depsInstalled: Boolean(ws.depsInstalled),
            allowUnrelated403Overrides,
            extraInstructions: mergedExtraInstructions || undefined,
            persist,
          },
          repoExec,
        );
        abortScope.throwIfCancelled();
        const patchDurationMs = Math.round(performance.now() - patchStartMs);
        remediationStore?.updateRepo(runId, ws.plan.targetRepo, {
          plan: ws.plan,
          status: "patching",
          attempt: patch.attempt,
          maxRetries: patch.maxRetries,
          creditsUsed: patch.creditsUsed,
          creditBudget: patch.creditBudget,
          lastError: patch.ok ? null : (patch.error ?? patch.code ?? "Copilot patch failed"),
          clearError: patch.ok,
          currentStep: "patch",
          event: {
            scope: formatPlanTrackingKey(ws.plan),
            stepId: "patch",
            status: patch.ok ? "succeeded" : "failed",
            attempt: patch.attempt,
            durationMs: patchDurationMs,
            message: patch.ok
              ? `Copilot patch finished (${patch.changedFiles.length} file(s) changed, credits ${patch.creditsUsed}/${patch.creditBudget})`
              : `Copilot patch failed (${patch.code ?? "ERROR"}): ${patch.error ?? "unknown error"}`,
          },
        });

        abortScope.throwIfCancelled();
        await cleanupStrayTempDirs(ws.workspacePath, repoExec);
        const verifyStartMs = performance.now();
        remediationStore?.updateRepo(runId, ws.plan.targetRepo, {
          plan: ws.plan,
          status: "verifying",
          currentStep: "verify",
        });
        runsStore?.recordEvent(runId, {
          scope: formatPlanTrackingKey(ws.plan),
          stepId: "verify",
          status: "started",
          message: `Verifying lockfile & tests for ${ws.plan.targetRepo}`,
        });

        let verify = await verifyRemediationWorkspace(
          {
            runId,
            workspacePath: ws.workspacePath,
            plan: ws.plan,
            ensureDepsInstalled,
            verifyDownstream: opts.verifyDownstream,
            copilotOutput: patch.copilotOutput,
            copilotStructuredOutput: patch.structuredOutput ?? undefined,
            persist,
          },
          repoExec,
        );
        abortScope.throwIfCancelled();
        const verifyDurationMs = Math.round(performance.now() - verifyStartMs);
        const fallbackPlans = Array.isArray(verify.fallbackPlans)
          ? verify.fallbackPlans
          : [];
        const isFallback =
          opts.allowConsumerFallback &&
          verify.nextAction === "fallback_to_consumers" &&
          fallbackPlans.length > 0;

        let currentCredits = patch.creditsUsed || creditsUsed;
        let effectiveCopilotSummary =
          patch.ok && !patch.timedOut
            ? patch.copilotOutput
            : extractCopilotSummaryForPr(patch.copilotOutput);

        // Bounded AI Verify Rescue: whenever verification fails with a recoverable
        // `retry_patch` outcome (build/test/all-checks failure, partial lockfile
        // resolution, or downstream check failure), let AI Rescue inspect the exact
        // failure and repair the workspace in-place before burning a full retry.
        const canRunVerifyRescue =
          enableAiRescue &&
          !verify.passed &&
          !isFallback &&
          verify.nextAction === "retry_patch" &&
          currentCredits < creditBudget;

        if (canRunVerifyRescue) {
          abortScope.throwIfCancelled();
          runsStore?.recordEvent(runId, {
            scope: formatPlanTrackingKey(ws.plan),
            stepId: "verify",
            status: "info",
            attempt,
            message: `[AI Rescue] Verification failed; launching bounded verify rescue (limit ${Math.min(rescueCreditBudget, Math.max(0, creditBudget - currentCredits))} cr)`,
          });
          const rescue = await runAiRescueHook(
            {
              runId,
              stage: "verify",
              workspacePath: ws.workspacePath,
              plan: ws.plan,
              errorOutput: verify.failureSummary ?? "Verification command failed.",
              changedFiles: verify.changedFiles,
              allowUnrelated403Overrides,
              rescueCreditBudget,
              totalCreditBudget: creditBudget,
              creditsUsed: currentCredits,
              persist,
            },
            repoExec,
          );
          abortScope.throwIfCancelled();
          currentCredits = rescue.creditsUsed;
          creditsUsed = rescue.creditsUsed;
          remediationStore?.updateRepo(runId, ws.plan.targetRepo, {
            plan: ws.plan,
            creditsUsed: currentCredits,
            creditBudget,
            currentStep: "verify",
          });
          runsStore?.recordEvent(runId, {
            scope: formatPlanTrackingKey(ws.plan),
            stepId: "verify",
            status: rescue.outcome === "RECOVERED" ? "succeeded" : "failed",
            attempt,
            durationMs: rescue.durationMs,
            message: `[AI Rescue] Verify rescue ${rescue.outcome} (${rescue.creditsSpent} cr, total ${currentCredits}/${creditBudget}): ${rescue.summary}`,
          });

          if (rescue.outcome === "RECOVERED") {
            abortScope.throwIfCancelled();
            await cleanupStrayTempDirs(ws.workspacePath, repoExec);
            if (!patch.ok || patch.timedOut || !effectiveCopilotSummary.trim()) {
              effectiveCopilotSummary = rescue.copilotOutput || rescue.summary;
            }
            verify = await verifyRemediationWorkspace(
              {
                runId,
                workspacePath: ws.workspacePath,
                plan: ws.plan,
                ensureDepsInstalled,
                verifyDownstream: opts.verifyDownstream,
                copilotOutput: patch.copilotOutput,
                copilotStructuredOutput: patch.structuredOutput ?? undefined,
                persist,
              },
              repoExec,
            );
            abortScope.throwIfCancelled();
          }
        }

        remediationStore?.updateRepo(runId, ws.plan.targetRepo, {
          plan: ws.plan,
          status: isFallback ? "completed" : "verifying",
          lastError:
            verify.passed || isFallback
              ? null
              : (verify.failureSummary ?? "Verification failed"),
          clearError: verify.passed || isFallback,
          currentStep: "verify",
          autoFinalize: false,
        });
        runsStore?.recordEvent(runId, {
          scope: formatPlanTrackingKey(ws.plan),
          stepId: "verify",
          status: verify.passed ? "succeeded" : isFallback ? "info" : "failed",
          durationMs: verifyDurationMs,
          message: formatVerifyEventMessage(verify, isFallback),
        });

        if (verify.passed) {
          abortScope.throwIfCancelled();
          const prStartMs = performance.now();
          remediationStore?.updateRepo(runId, ws.plan.targetRepo, {
            plan: ws.plan,
            status: "creating_pr",
            remediationBranch: ws.remediationBranch,
            dryRun,
            currentStep: "pr",
          });
          let pr: Awaited<ReturnType<typeof createRemediationDraftPr>>;
          try {
            pr = await createRemediationDraftPr(
              {
                runId,
                workspacePath: ws.workspacePath,
                plan: ws.plan,
                remediationBranch: ws.remediationBranch,
                baseBranch: ws.baseBranch,
                verification: verify,
                copilotSummary: effectiveCopilotSummary,
                upstreamContext: opts.upstreamContext ?? null,
                upstreamContexts: opts.upstreamContexts ?? null,
                draft: true,
                dryRun,
                persist,
              },
              repoExec,
            );
          } catch (prErr) {
            if (isRunCancelledError(prErr)) {
              throw prErr;
            }
            const prErrMsg = prErr instanceof Error ? prErr.message : String(prErr);
            const isLocalGitHookFailure =
              prErrMsg.startsWith("git commit failed:") ||
              prErrMsg.startsWith("git add failed:") ||
              /husky|pre-commit|lint-staged/i.test(prErrMsg);
            const canRescueCommitHook =
              enableAiRescue &&
              !prRescueUsed &&
              isLocalGitHookFailure &&
              currentCredits < creditBudget;
            if (!canRescueCommitHook) {
              throw prErr;
            }

            abortScope.throwIfCancelled();
            prRescueUsed = true;
            runsStore?.recordEvent(runId, {
              scope: formatPlanTrackingKey(ws.plan),
              stepId: "pr",
              status: "info",
              attempt,
              message: `[AI Rescue] git commit hook failed; launching bounded verify rescue (limit ${Math.min(rescueCreditBudget, Math.max(0, creditBudget - currentCredits))} cr)`,
            });
            const rescue = await runAiRescueHook(
              {
                runId,
                stage: "verify",
                workspacePath: ws.workspacePath,
                plan: ws.plan,
                errorOutput: prErrMsg,
                changedFiles: verify.changedFiles,
                allowUnrelated403Overrides,
                rescueCreditBudget,
                totalCreditBudget: creditBudget,
                creditsUsed: currentCredits,
                persist,
              },
              repoExec,
            );
            abortScope.throwIfCancelled();
            currentCredits = rescue.creditsUsed;
            creditsUsed = rescue.creditsUsed;
            remediationStore?.updateRepo(runId, ws.plan.targetRepo, {
              plan: ws.plan,
              creditsUsed: currentCredits,
              creditBudget,
              currentStep: "pr",
            });
            runsStore?.recordEvent(runId, {
              scope: formatPlanTrackingKey(ws.plan),
              stepId: "pr",
              status: rescue.outcome === "RECOVERED" ? "succeeded" : "failed",
              attempt,
              durationMs: rescue.durationMs,
              message: `[AI Rescue] Commit hook rescue ${rescue.outcome} (${rescue.creditsSpent} cr, total ${currentCredits}/${creditBudget}): ${rescue.summary}`,
            });

            if (rescue.outcome !== "RECOVERED") {
              throw prErr;
            }

            verify = await verifyRemediationWorkspace(
              {
                runId,
                workspacePath: ws.workspacePath,
                plan: ws.plan,
                ensureDepsInstalled,
                verifyDownstream: opts.verifyDownstream,
                copilotOutput: patch.copilotOutput,
                copilotStructuredOutput: patch.structuredOutput ?? undefined,
                persist,
              },
              repoExec,
            );
            abortScope.throwIfCancelled();
            if (!verify.passed) {
              throw new Error(
                verify.failureSummary ||
                  `Re-verification failed after commit-hook rescue (${prErrMsg})`,
              );
            }

            pr = await createRemediationDraftPr(
              {
                runId,
                workspacePath: ws.workspacePath,
                plan: ws.plan,
                remediationBranch: ws.remediationBranch,
                baseBranch: ws.baseBranch,
                verification: verify,
                copilotSummary: effectiveCopilotSummary,
                upstreamContext: opts.upstreamContext ?? null,
                upstreamContexts: opts.upstreamContexts ?? null,
                draft: true,
                dryRun,
                persist,
              },
              repoExec,
            );
          }
          abortScope.throwIfCancelled();

          let ciChecks: CheckPrCiResult | null = null;
          let ciRepairAttempt = 0;

          if (!dryRun && pr.prUrl && checkPrCi) {
            const ciOutcome = await runPrCiCheckAndRepair({
              runId,
              plan: ws.plan,
              targetRepo: ws.targetRepo,
              workspacePath: ws.workspacePath,
              remediationBranch: ws.remediationBranch,
              baseBranch: ws.baseBranch,
              prUrl: pr.prUrl,
              commitSha: pr.commitSha,
              reportPath: pr.artifacts?.prReportPath ?? null,
              maxCiRepairAttempts,
              creditBudget,
              creditsUsed: currentCredits,
              rescueCreditBudget,
              enableAiRescue,
              allowUnrelated403Overrides,
              ensureDepsInstalled,
              verifyDownstream: opts.verifyDownstream,
              persist,
              ciTimeoutMs,
              ciPollIntervalMs,
              ciNoChecksGraceMs,
              copilotSummary: effectiveCopilotSummary,
              upstreamContext: opts.upstreamContext ?? null,
              upstreamContexts: opts.upstreamContexts ?? null,
              changedFiles: verify.changedFiles,
              patchAttempt: patch.attempt || attempt,
              repoExec,
              abortScope,
            });
            ciChecks = ciOutcome.ciChecks;
            ciRepairAttempt = ciOutcome.ciRepairAttempts;
            currentCredits = ciOutcome.creditsUsed;
            creditsUsed = ciOutcome.creditsUsed;
            pr = {
              ...pr,
              prUrl: ciOutcome.prUrl,
              prUpdated: ciOutcome.prUpdated || pr.prUpdated,
              commitSha: ciOutcome.commitSha,
              ...(ciOutcome.reportPath
                ? {
                    artifacts: {
                      ...pr.artifacts,
                      prReportPath: ciOutcome.reportPath,
                    },
                  }
                : {}),
            };
            if (!ciOutcome.ok) {
              return [
                {
                  ...(pr as unknown as Record<string, unknown>),
                  ok: false,
                  status: "failed",
                  ciChecks,
                  ciRepairAttempts: ciRepairAttempt,
                  creditsUsed: currentCredits,
                  creditBudget,
                  reason: ciOutcome.reason,
                },
              ];
            }
          }

          remediationStore?.updateRepo(runId, ws.plan.targetRepo, {
            plan: ws.plan,
            status: "completed",
            remediationBranch: pr.remediationBranch,
            dryRun: pr.dryRun,
            prUrl: pr.prUrl,
            reportPath: pr.artifacts?.prReportPath ?? null,
            clearError: true,
            currentStep: ciChecks ? "ci" : "pr",
            autoFinalize: false,
            event: {
              scope: formatPlanTrackingKey(ws.plan),
              stepId: "pr",
              status: "succeeded",
              durationMs: Math.round(performance.now() - prStartMs),
              message: pr.prUrl
                ? `Draft PR ready: ${pr.prUrl}${ciChecks ? ` (CI: ${ciChecks.status})` : ""}`
                : `Dry-run report generated (${pr.remediationBranch})`,
            },
          });
          return [
            {
              ...(pr as unknown as Record<string, unknown>),
              ...(ciChecks ? { ciChecks, ciRepairAttempts: ciRepairAttempt } : {}),
            },
          ];
        }

        if (isFallback) {
          abortScope.throwIfCancelled();
          const upstreamNote = `Upstream owned-library (${ws.targetRepo}) fallback (${verify.copilotStatus || "fallback_to_consumers"}): ${verify.fallbackReason || "Refresh consumer lockfile or apply consumer-scoped fix."}`;
          const upstreamContext: UpstreamTriageContext = {
            repository: ws.targetRepo,
            status: verify.copilotStatus || "fallback_to_consumers",
            reason: verify.fallbackReason || null,
            copilotSummary: patch.copilotOutput || null,
          };

          const consumerResults: Record<string, unknown>[] = [];
          const deferredNewFallbackPlans: RemediationPlan[] = [];
          const immediateFallbackPlans: RemediationPlan[] = [];

          // If a consumer repo is already queued in workspaces.json for this run,
          // merge this fallback plan into that queued workspace instead of opening
          // a second competing PR against the same repository. When
          // `deferConsumerFallbacks` is enabled, newly discovered consumer fallbacks
          // are also queued into workspaces.json so subsequent owned libraries can
          // merge into them before a single consolidated PR is opened per consumer.
          const storedBatch = persist
            ? await readRunArtifactJson<{
                workspaces?: StoredWorkspace[];
                [key: string]: unknown;
              }>(runId, "workspaces.json")
            : null;
          let storedBatchUpdated = false;

          for (const fbPlan of fallbackPlans) {
            const fbRepoLower = fbPlan.targetRepo.trim().toLowerCase();
            const fbManifestDir = fbPlan.manifestDir ?? "";
            const queued = storedBatch?.workspaces?.find(
              (candidate) =>
                candidate.plan.ownership === "consumer-repo" &&
                candidate.targetRepo.trim().toLowerCase() === fbRepoLower &&
                (candidate.plan.manifestDir ?? "") === fbManifestDir,
            );

            if (queued) {
              const mergedPlan = mergeRemediationPlans(queued.plan, fbPlan);
              const mergedBranch = buildRemediationBranchName(mergedPlan);
              queued.plan = mergedPlan;
              queued.remediationBranch = mergedBranch;
              queued.deferredExtraInstructions = [
                ...(queued.deferredExtraInstructions ?? []),
                upstreamNote,
              ];
              queued.deferredUpstreamContexts = [
                ...(queued.deferredUpstreamContexts ?? []),
                upstreamContext,
              ];
              storedBatchUpdated = true;

              remediationStore?.updateRepo(runId, queued.targetRepo, {
                plan: mergedPlan,
                remediationBranch: mergedBranch,
                currentStep: "prepare",
              });
              runsStore?.recordEvent(runId, {
                scope: formatPlanTrackingKey(mergedPlan),
                stepId: "plan",
                status: "info",
                message: `Merged fallback from ${ws.targetRepo} (${fbPlan.packageCount} pkg(s), ${fbPlan.cveCount} CVE(s)) into queued consumer plan — will remediate together in 1 PR (${mergedPlan.packageCount} pkg(s), ${mergedPlan.cveCount} CVE(s))`,
              });

              consumerResults.push({
                ok: true,
                status: "deferred_to_consumer",
                runId,
                targetRepo: queued.targetRepo,
                remediationBranch: mergedBranch,
                mergedFromUpstream: ws.targetRepo,
                packageCount: mergedPlan.packageCount,
                cveCount: mergedPlan.cveCount,
              });
            } else if (deferConsumerFallbacks && storedBatch && persist) {
              deferredNewFallbackPlans.push(fbPlan);
            } else {
              immediateFallbackPlans.push(fbPlan);
            }
          }

          if (deferredNewFallbackPlans.length > 0 && storedBatch) {
            const deferredBatch = await prepareRemediationWorkspacesBatch(
              {
                runId,
                plans: deferredNewFallbackPlans,
                reuseExisting: true,
                installDeps: false,
                workspacesRoot,
                persist,
              },
              abortScope.exec,
            );
            abortScope.throwIfCancelled();

            storedBatch.workspaces = storedBatch.workspaces ?? [];
            for (const consumerWs of deferredBatch.workspaces) {
              const queuedWs: StoredWorkspace = {
                ...consumerWs,
                deferredExtraInstructions: [upstreamNote],
                deferredUpstreamContexts: [upstreamContext],
              };
              storedBatch.workspaces.push(queuedWs);
              storedBatchUpdated = true;

              remediationStore?.updateRepo(runId, queuedWs.targetRepo, {
                plan: queuedWs.plan,
                status: "prepared",
                remediationBranch: queuedWs.remediationBranch,
                currentStep: "prepare",
              });
              runsStore?.recordEvent(runId, {
                scope: formatPlanTrackingKey(queuedWs.plan),
                stepId: "plan",
                status: "info",
                message: `Queued consumer fallback from ${ws.targetRepo} (${queuedWs.plan.packageCount} pkg(s), ${queuedWs.plan.cveCount} CVE(s)) — waiting for remaining upstream libraries before opening 1 consolidated PR`,
              });

              consumerResults.push({
                ok: true,
                status: "deferred_to_consumer",
                runId,
                targetRepo: queuedWs.targetRepo,
                remediationBranch: queuedWs.remediationBranch,
                mergedFromUpstream: ws.targetRepo,
                packageCount: queuedWs.plan.packageCount,
                cveCount: queuedWs.plan.cveCount,
              });
            }
          }

          if (storedBatchUpdated && storedBatch) {
            await saveRunArtifact(
              runId,
              "workspaces.json",
              `${JSON.stringify(storedBatch, null, 2)}\n`,
            );
          }

          if (immediateFallbackPlans.length > 0) {
            const fallbackBatch = await prepareRemediationWorkspacesBatch(
              {
                runId,
                plans: immediateFallbackPlans,
                reuseExisting: true,
                installDeps: false,
                workspacesRoot,
              },
              abortScope.exec,
            );
            abortScope.throwIfCancelled();

            for (const consumerWs of fallbackBatch.workspaces) {
              abortScope.throwIfCancelled();
              const sub = await executeSingleWorkspace(consumerWs, {
                allowConsumerFallback: false,
                verifyDownstream: false,
                extraInstructions: upstreamNote,
                upstreamContext,
                upstreamContexts: [upstreamContext],
              });
              consumerResults.push(...sub);
            }
          }

          return consumerResults;
        }

        const currentAttempt = patch.attempt || attempt;
        const shouldEscalate403 =
          verify.copilotStatus === "REGISTRY_BLOCKED_UNRELATED" &&
          policy403 === "escalate_on_retry" &&
          !allowUnrelated403Overrides &&
          currentAttempt < maxRetries &&
          currentCredits < creditBudget;
        const isBlocked = verify.nextAction === "stop_blocked";
        const canRetry =
          shouldEscalate403 ||
          (!isBlocked &&
            currentAttempt < maxRetries &&
            currentCredits < creditBudget);

        if (canRetry) {
          if (shouldEscalate403) {
            allowUnrelated403Overrides = true;
          }
          attempt = currentAttempt + 1;
          creditsUsed = currentCredits;
          previousError =
            verify.failureSummary || patch.error || "Verification failed.";
          continue;
        }

        const reason =
          verify.failureSummary ||
          patch.error ||
          (isBlocked
            ? `Remediation blocked (${verify.copilotStatus || "stop_blocked"})`
            : "Verification failed; retry or credit limit reached");
        remediationStore?.markRepoFailed(runId, formatPlanTrackingKey(ws.plan), {
          reason,
          attempt: currentAttempt,
          creditsUsed: currentCredits,
          creditBudget,
          autoFinalize: false,
        });
        return [
          {
            ok: false,
            status: "failed",
            runId,
            targetRepo: ws.targetRepo,
            remediationBranch: ws.remediationBranch,
            attempts: currentAttempt,
            creditsUsed: currentCredits,
            creditBudget,
            reason,
          },
        ];
      }
      } finally {
        if (npmCacheDir) {
          await rm(npmCacheDir, { recursive: true, force: true }).catch(() => {});
        }
      }
    };

    try {
      abortScope.throwIfCancelled();
      const deferredInstructions =
        workspace.deferredExtraInstructions?.filter(Boolean).join("\n\n") || undefined;
      const deferredUpstreams = workspace.deferredUpstreamContexts ?? [];
      const results = await executeSingleWorkspace(workspace, {
        allowConsumerFallback: workspace.plan.ownership === "owned-library",
        verifyDownstream,
        extraInstructions: deferredInstructions,
        upstreamContext: deferredUpstreams[0] ?? null,
        upstreamContexts: deferredUpstreams.length > 0 ? deferredUpstreams : null,
      });
      const failed = results.filter(
        (r) => r.ok === false || r.status === "failed",
      );
      const ok = failed.length === 0;
      return c.json(
        {
          ok,
          runId,
          targetRepo: workspace.targetRepo,
          status: ok ? "completed" : "failed",
          dashboardUrl: `/runs/${encodeURIComponent(runId)}`,
          results,
        },
        ok ? 200 : 422,
      );
    } catch (err) {
      if (isRunCancelledError(err)) {
        abortScope.markCancelledIfClientAborted();
        return c.json(
          {
            ok: false,
            cancelled: true,
            runId,
            targetRepo: workspace.targetRepo,
            status: "cancelled",
            dashboardUrl: `/runs/${encodeURIComponent(runId)}`,
            error: err.message,
          },
          409,
        );
      }
      const message = err instanceof Error ? err.message : String(err);
      remediationStore?.markRepoFailed(runId, formatPlanTrackingKey(activePlan), {
        reason: message,
        autoFinalize: false,
      });
      throw err;
    } finally {
      abortScope.cleanup();
      releaseActivity?.();
    }
  });

  /**
   * POST /api/remediation/check-ci
   * Dedicated post-PR GitHub Actions verification & Copilot repair endpoint.
   * Checks whether any Actions ran on the Draft PR; if any fail, invokes Copilot
   * CI rescue, re-verifies locally, pushes/updates the PR, and re-checks CI.
   */
  route.post("/check-ci", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const runId = typeof body.runId === "string" ? body.runId.trim() : "";
    if (!runId) {
      return c.json({ ok: false, error: "Field `runId` is required." }, 400);
    }

    type StoredWorkspace = PrepareWorkspaceResult & {
      plan: RemediationPlan;
    };

    const requestedTargetRepo =
      typeof body.targetRepo === "string" ? body.targetRepo.trim() : "";
    let workspace: StoredWorkspace | null = null;
    if (
      body.workspace &&
      typeof body.workspace === "object" &&
      !Array.isArray(body.workspace)
    ) {
      const candidate = body.workspace as Partial<StoredWorkspace>;
      workspace = {
        ...(candidate as StoredWorkspace),
        plan: assertPlan(candidate.plan),
        targetRepo:
          typeof candidate.targetRepo === "string" && candidate.targetRepo.trim()
            ? candidate.targetRepo.trim()
            : assertPlan(candidate.plan).targetRepo,
      };
    } else {
      if (!requestedTargetRepo) {
        return c.json(
          {
            ok: false,
            error: "Field `targetRepo` is required when `workspace` is not provided.",
          },
          400,
        );
      }
      const stored = await readRunArtifactJson<{ workspaces?: StoredWorkspace[] }>(
        runId,
        "workspaces.json",
      );
      workspace =
        stored?.workspaces?.find((w) => w.targetRepo === requestedTargetRepo) ?? null;
      if (!workspace) {
        return c.json(
          {
            ok: false,
            error: `Prepared workspace for "${requestedTargetRepo}" not found in run "${runId}".`,
          },
          404,
        );
      }
    }

    const slug = formatPlanArtifactSlug(workspace.plan);
    const storedPr = await readRunArtifactJson<{
      prUrl?: string | null;
      commitSha?: string | null;
      remediationBranch?: string | null;
      baseBranch?: string | null;
      prReportPath?: string | null;
      dryRun?: boolean;
    }>(runId, `pr-result-${slug}.json`);

    const prUrl =
      (typeof body.prUrl === "string" && body.prUrl.trim()) ||
      (typeof storedPr?.prUrl === "string" && storedPr.prUrl.trim()) ||
      "";
    if (!prUrl) {
      return c.json({
        ok: true,
        skipped: true,
        runId,
        targetRepo: workspace.targetRepo,
        reason: "No PR URL found to check CI.",
      });
    }

    const commitSha =
      typeof body.commitSha === "string" && body.commitSha.trim()
        ? body.commitSha.trim()
        : (storedPr?.commitSha ?? null);
    const remediationBranch =
      (typeof body.remediationBranch === "string" && body.remediationBranch.trim()) ||
      storedPr?.remediationBranch ||
      workspace.remediationBranch;
    const baseBranch =
      (typeof body.baseBranch === "string" && body.baseBranch.trim()) ||
      storedPr?.baseBranch ||
      workspace.baseBranch;
    const reportPath = storedPr?.prReportPath ?? null;

    const maxCiRepairAttempts =
      typeof body.maxCiRepairAttempts === "number" && body.maxCiRepairAttempts >= 0
        ? Math.min(Math.floor(body.maxCiRepairAttempts), 5)
        : 2;
    const creditBudget =
      typeof body.creditBudget === "number" && body.creditBudget > 0
        ? Math.floor(body.creditBudget)
        : 30;
    const creditsUsed =
      typeof body.creditsUsed === "number" && body.creditsUsed >= 0
        ? body.creditsUsed
        : 0;
    const rescueCreditBudget =
      typeof body.rescueCreditBudget === "number" && body.rescueCreditBudget > 0
        ? Math.floor(body.rescueCreditBudget)
        : DEFAULT_RESCUE_CREDIT_BUDGET;
    const enableAiRescue =
      typeof body.enableAiRescue === "boolean" ? body.enableAiRescue : true;
    const allowUnrelated403Overrides =
      typeof body.allowUnrelated403Overrides === "boolean"
        ? body.allowUnrelated403Overrides
        : undefined;
    const ensureDepsInstalled =
      typeof body.ensureDepsInstalled === "boolean"
        ? body.ensureDepsInstalled
        : process.env.NODE_ENV !== "test";
    const verifyDownstream = Boolean(body.verifyDownstream);
    const persist = typeof body.persist === "boolean" ? body.persist : true;
    const ciTimeoutMs =
      typeof body.ciTimeoutMs === "number" && body.ciTimeoutMs > 0
        ? Math.floor(body.ciTimeoutMs)
        : undefined;
    const ciPollIntervalMs =
      typeof body.ciPollIntervalMs === "number" && body.ciPollIntervalMs > 0
        ? Math.floor(body.ciPollIntervalMs)
        : undefined;
    const ciNoChecksGraceMs =
      typeof body.ciNoChecksGraceMs === "number" && body.ciNoChecksGraceMs >= 0
        ? Math.floor(body.ciNoChecksGraceMs)
        : undefined;

    const releaseActivity = runsStore?.trackRunActivity(runId);
    const abortScope = createAbortScope(runId, c.req.raw.signal);
    const manifest = resolvePlanManifest(workspace.plan);
    let npmCacheDir: string | null = null;

    try {
      abortScope.throwIfCancelled();
      if (manifest.ecosystem === "npm") {
        npmCacheDir = await mkdtemp(join(tmpdir(), "taskpilot-npm-cache-"));
      }
      const repoExec = npmCacheDir
        ? bindExecEnv(abortScope.exec, {
            npm_config_cache: npmCacheDir,
            NPM_CONFIG_CACHE: npmCacheDir,
          })
        : abortScope.exec;

      const ciOutcome = await runPrCiCheckAndRepair({
        runId,
        plan: workspace.plan,
        targetRepo: workspace.targetRepo,
        workspacePath: workspace.workspacePath,
        remediationBranch,
        baseBranch,
        prUrl,
        commitSha,
        reportPath,
        maxCiRepairAttempts,
        creditBudget,
        creditsUsed,
        rescueCreditBudget,
        enableAiRescue,
        allowUnrelated403Overrides,
        ensureDepsInstalled,
        verifyDownstream,
        persist,
        ciTimeoutMs,
        ciPollIntervalMs,
        ciNoChecksGraceMs,
        repoExec,
        abortScope,
      });

      if (ciOutcome.ok) {
        remediationStore?.updateRepo(runId, workspace.plan.targetRepo, {
          plan: workspace.plan,
          status: "completed",
          remediationBranch,
          prUrl: ciOutcome.prUrl,
          reportPath: ciOutcome.reportPath,
          clearError: true,
          currentStep: "ci",
          autoFinalize: false,
        });
      }

      return c.json(
        {
          ok: ciOutcome.ok,
          runId,
          targetRepo: workspace.targetRepo,
          prUrl: ciOutcome.prUrl,
          prUpdated: ciOutcome.prUpdated,
          commitSha: ciOutcome.commitSha,
          ciChecks: ciOutcome.ciChecks,
          ciRepairAttempts: ciOutcome.ciRepairAttempts,
          creditsUsed: ciOutcome.creditsUsed,
          ...(ciOutcome.reason ? { reason: ciOutcome.reason } : {}),
        },
        ciOutcome.ok ? 200 : 422,
      );
    } catch (err) {
      if (isRunCancelledError(err)) {
        abortScope.markCancelledIfClientAborted();
        return c.json(
          {
            ok: false,
            cancelled: true,
            runId,
            targetRepo: workspace.targetRepo,
            status: "cancelled",
            error: err.message,
          },
          409,
        );
      }
      throw err;
    } finally {
      if (npmCacheDir) {
        await rm(npmCacheDir, { recursive: true, force: true }).catch(() => {});
      }
      abortScope.cleanup();
      releaseActivity?.();
    }
  });

  /**
   * POST /api/remediation/rescue
   * Standalone bounded AI rescue hook (`prepare` | `verify`) with a dedicated credit
   * cap (default 10 credits) bounded by the repository's remaining credit budget.
   */
  route.post("/rescue", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const plan = assertPlan(body.plan);
    const stage =
      body.stage === "prepare" || body.stage === "verify" || body.stage === "ci"
        ? body.stage
        : null;
    if (!stage) {
      return c.json(
        { ok: false, error: "Field `stage` must be 'prepare', 'verify', or 'ci'." },
        400,
      );
    }
    const workspacePath =
      typeof body.workspacePath === "string" ? body.workspacePath.trim() : "";
    const dryRun = Boolean(body.dryRun);
    if (!workspacePath && !dryRun) {
      return c.json(
        { ok: false, error: "Field `workspacePath` is required." },
        400,
      );
    }
    const errorOutput =
      typeof body.errorOutput === "string" ? body.errorOutput : "";
    const runId = resolveRunId(body.runId, runsStore);

    const input: RunAiRescueInput = {
      runId,
      stage,
      workspacePath,
      plan,
      errorOutput,
      rescueCreditBudget:
        typeof body.rescueCreditBudget === "number"
          ? body.rescueCreditBudget
          : undefined,
      totalCreditBudget:
        typeof body.creditBudget === "number"
          ? body.creditBudget
          : typeof body.totalCreditBudget === "number"
            ? body.totalCreditBudget
            : undefined,
      creditsUsed:
        typeof body.creditsUsed === "number" ? body.creditsUsed : undefined,
      changedFiles: Array.isArray(body.changedFiles)
        ? body.changedFiles.filter((f): f is string => typeof f === "string")
        : undefined,
      allowUnrelated403Overrides:
        typeof body.allowUnrelated403Overrides === "boolean"
          ? body.allowUnrelated403Overrides
          : undefined,
      model: typeof body.model === "string" ? body.model : undefined,
      timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : undefined,
      dryRun,
      persist: typeof body.persist === "boolean" ? body.persist : true,
    };

    const releaseActivity = runsStore?.trackRunActivity(runId);
    const abortScope = createAbortScope(runId, c.req.raw.signal);
    try {
      abortScope.throwIfCancelled();
      const result = await runAiRescueHook(input, abortScope.exec);
      abortScope.throwIfCancelled();
      if (runsStore && result.creditsSpent > 0) {
        remediationStore?.updateRepo(runId, plan.targetRepo, {
          plan,
          creditsUsed: result.creditsUsed,
          creditBudget: result.totalCreditBudget,
          currentStep: stage,
        });
        runsStore.recordEvent(runId, {
          scope: formatPlanTrackingKey(plan),
          stepId: stage,
          status: result.outcome === "RECOVERED" ? "succeeded" : "info",
          durationMs: result.durationMs,
          message: `[AI Rescue] ${stage} rescue ${result.outcome} (${result.creditsSpent} cr): ${result.summary}`,
        });
      }

      return c.json(result, result.budgetExceeded ? 429 : 200);
    } catch (err) {
      if (isRunCancelledError(err)) {
        abortScope.markCancelledIfClientAborted();
        return c.json(
          {
            ok: false,
            cancelled: true,
            runId,
            status: "cancelled",
            error: err.message,
          },
          409,
        );
      }
      throw err;
    } finally {
      abortScope.cleanup();
      releaseActivity?.();
    }
  });

  /**
   * POST /api/remediation/finalize
   * Optional terminal callback for n8n to record a repo-level failure (when retries/credits
   * are exhausted) or finalize the overall run (e.g. Phase 1 completion / loop end).
   */
  route.post("/finalize", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const runId = typeof body.runId === "string" ? body.runId.trim() : "";
    if (!runId) {
      return c.json({ ok: false, error: "Field `runId` is required." }, 400);
    }

    const targetRepo =
      typeof body.targetRepo === "string" && body.targetRepo.trim()
        ? body.targetRepo.trim()
        : null;

    if (targetRepo) {
      const reason =
        typeof body.reason === "string" && body.reason.trim()
          ? body.reason.trim()
          : typeof body.failureSummary === "string" && body.failureSummary.trim()
            ? body.failureSummary.trim()
            : typeof body.error === "string" && body.error.trim()
              ? body.error.trim()
              : "Remediation failed";
      remediationStore?.markRepoFailed(runId, targetRepo, {
        reason,
        attempt: typeof body.attempt === "number" ? body.attempt : undefined,
        creditsUsed:
          typeof body.creditsUsed === "number" ? body.creditsUsed : undefined,
        creditBudget:
          typeof body.creditBudget === "number" ? body.creditBudget : undefined,
        autoFinalize: true,
      });
    } else {
      const status =
        body.status === "completed" ||
        body.status === "partial_failed" ||
        body.status === "failed" ||
        body.status === "cancelled"
          ? (body.status as RunStatus)
          : undefined;
      runsStore?.finalizeRun(runId, {
        status,
        error: typeof body.error === "string" ? body.error : null,
        message: typeof body.message === "string" ? body.message : undefined,
        cancelIncomplete:
          typeof body.cancelIncomplete === "boolean"
            ? body.cancelIncomplete
            : status === "cancelled",
      });
    }

    const snapshot = runsStore?.getRunSnapshot(runId) ?? null;
    return c.json({
      ok: true,
      runId,
      dashboardUrl: `/runs/${encodeURIComponent(runId)}`,
      status: snapshot?.run.status ?? "completed",
    });
  });

  /**
   * POST /api/remediation/cancel
   * Marks a running run as stopped/cancelled and transitions any non-terminal repos to cancelled.
   */
  route.post("/cancel", async (c) => {
    const body = await parseJsonObject(await c.req.text());
    const runId = typeof body.runId === "string" ? body.runId.trim() : "";
    if (!runId) {
      return c.json({ ok: false, error: "Field `runId` is required." }, 400);
    }

    const reason =
      typeof body.reason === "string" && body.reason.trim()
        ? body.reason.trim()
        : "Run manually stopped";
    const cancelled = runsStore?.cancelRun(runId, { reason }) ?? false;
    const snapshot = runsStore?.getRunSnapshot(runId) ?? null;
    if (!snapshot) {
      return c.json({ ok: false, error: `Run '${runId}' not found.` }, 404);
    }

    return c.json({
      ok: true,
      runId,
      cancelled,
      status: snapshot.run.status,
      dashboardUrl: `/runs/${encodeURIComponent(runId)}`,
    });
  });

  return route;
}
