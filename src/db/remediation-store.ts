import type { Database } from "bun:sqlite";
import { formatPlanTrackingKey } from "../domain/manifest.ts";
import type { RemediationPlan } from "../domain/remediation-plan.ts";
import {
  nowIso,
  type RecordEventInput,
  type RunEventRecord,
  type RunRecord,
  type RunsStore,
  type RunStatus,
  type RunStepRecord,
} from "./runs-store.ts";

export type RepoRunStatus =
  | "pending"
  | "preparing"
  | "prepared"
  | "patching"
  | "verifying"
  | "creating_pr"
  | "completed"
  | "failed"
  | "cancelled";

const ACTIVE_REPO_STATUSES = new Set<RepoRunStatus>([
  "preparing",
  "patching",
  "verifying",
  "creating_pr",
]);

const TERMINAL_REPO_STATUSES = new Set<RepoRunStatus>([
  "completed",
  "failed",
  "cancelled",
]);

export function isActiveRepoStatus(status: RepoRunStatus): boolean {
  return ACTIVE_REPO_STATUSES.has(status);
}

export function isTerminalRepoStatus(status: RepoRunStatus): boolean {
  return TERMINAL_REPO_STATUSES.has(status);
}

export interface StoredPackageDetail {
  component: string;
  version: string;
  fixVersion: string | null;
  severity: string;
  upgradeKind: string;
  strategy: string;
  cves: string[];
  cveDetails: { name: string; severity: string }[];
}

export interface RemediationRepoRecord {
  runId: string;
  targetRepo: string;
  branch: string;
  remediationBranch: string | null;
  ownership: string;
  maxSeverity: string;
  packageCount: number;
  cveCount: number;
  findingCount: number;
  consumers: string[];
  rootComponents: string[];
  packages: StoredPackageDetail[];
  status: RepoRunStatus;
  attempt: number;
  maxRetries: number | null;
  creditsUsed: number;
  creditBudget: number | null;
  cacheHit: boolean | null;
  dryRun: boolean | null;
  prUrl: string | null;
  reportPath: string | null;
  lastError: string | null;
  startedAt: string | null;
  updatedAt: string;
  finishedAt: string | null;
}

export interface RemediationActiveRepoSummary {
  targetRepo: string;
  status: RepoRunStatus;
  maxSeverity: string;
  packageCount: number;
  cveCount: number;
  packagesPreview: string[];
}

export interface DashboardRunSummary extends RunRecord {
  // Convenience fields derived from summary / remediation_repos for dashboard rendering
  runType: string;
  source: string | null;
  phase: string | null;
  currentStage: string | null;
  totalFindings: number;
  totalRepos: number;
  completedRepos: number;
  failedRepos: number;
  activeRepos: number;
  pendingRepos: number;
  totalPackages: number;
  totalCves: number;
  totalCreditsUsed: number;
  totalCreditBudget: number | null;
  severityCounts: Record<string, number>;
  activeTargets: RemediationActiveRepoSummary[];
  repos: RemediationRepoRecord[];
}

export interface DashboardRunSnapshot {
  run: RunRecord & {
    runType: string;
    source: string | null;
    phase: string | null;
    currentStage: string | null;
    totalFindings: number;
    totalRepos: number;
    completedRepos: number;
    failedRepos: number;
  };
  steps: RunStepRecord[];
  repos: RemediationRepoRecord[];
  events: Array<
    RunEventRecord & {
      targetRepo: string | null;
      stage: string;
    }
  >;
}

export interface UpdateRepoPatch {
  plan?: RemediationPlan;
  branch?: string;
  remediationBranch?: string | null;
  ownership?: string;
  maxSeverity?: string;
  packageCount?: number;
  cveCount?: number;
  findingCount?: number;
  status?: RepoRunStatus;
  attempt?: number;
  maxRetries?: number | null;
  creditsUsed?: number;
  creditBudget?: number | null;
  cacheHit?: boolean | null;
  dryRun?: boolean | null;
  prUrl?: string | null;
  reportPath?: string | null;
  lastError?: string | null;
  clearError?: boolean;
  currentStep?: string;
  autoFinalize?: boolean;
  /** Optional event recorded atomically in the same transaction before emitting SSE snapshots. */
  event?: RecordEventInput;
}

interface RawRepoRow {
  run_id: string;
  target_repo: string;
  branch: string;
  remediation_branch: string | null;
  ownership: string;
  max_severity: string;
  package_count: number;
  cve_count: number;
  finding_count: number;
  consumers_json: string | null;
  root_components_json: string | null;
  packages_json: string | null;
  status: string;
  attempt: number;
  max_retries: number | null;
  credits_used: number;
  credit_budget: number | null;
  cache_hit: number | null;
  dry_run: number | null;
  pr_url: string | null;
  report_path: string | null;
  last_error: string | null;
  started_at: string | null;
  updated_at: string;
  finished_at: string | null;
}

function safeParseJsonArray<T>(raw: string | null | undefined): T[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

function serializePlanPackages(plan: RemediationPlan): StoredPackageDetail[] {
  return (plan.packages ?? []).map((p) => ({
    component: p.component,
    version: p.version,
    fixVersion: p.fixVersion ?? null,
    severity: p.severity,
    upgradeKind: p.upgradeKind,
    strategy: p.strategy,
    cves: p.cves ?? [],
    cveDetails:
      p.cveDetails && p.cveDetails.length > 0
        ? p.cveDetails.map((c) => ({ name: c.name, severity: c.severity }))
        : (p.cves ?? []).map((name) => ({ name, severity: p.severity })),
  }));
}

function mapRepoRow(row: RawRepoRow): RemediationRepoRecord {
  return {
    runId: row.run_id,
    targetRepo: row.target_repo,
    branch: row.branch,
    remediationBranch: row.remediation_branch,
    ownership: row.ownership,
    maxSeverity: row.max_severity,
    packageCount: row.package_count,
    cveCount: row.cve_count,
    findingCount: row.finding_count,
    consumers: safeParseJsonArray<string>(row.consumers_json),
    rootComponents: safeParseJsonArray<string>(row.root_components_json),
    packages: safeParseJsonArray<StoredPackageDetail>(row.packages_json),
    status: row.status as RepoRunStatus,
    attempt: row.attempt,
    maxRetries: row.max_retries,
    creditsUsed: row.credits_used,
    creditBudget: row.credit_budget,
    cacheHit: row.cache_hit === null ? null : row.cache_hit === 1,
    dryRun: row.dry_run === null ? null : row.dry_run === 1,
    prUrl: row.pr_url,
    reportPath: row.report_path,
    lastError: row.last_error,
    startedAt: row.started_at,
    updatedAt: row.updated_at,
    finishedAt: row.finished_at,
  };
}

function inferWorkflowId(
  explicit: string | null | undefined,
  source: string | null | undefined,
  totalRepos = 0,
): string {
  if (explicit && explicit.trim()) return explicit.trim();
  const s = (source ?? "").toLowerCase();
  if (s.includes("wiz") || s.includes("remediation") || totalRepos > 0) {
    return "wiz-remediation";
  }
  return "generic";
}

function readSummaryNumber(summary: Record<string, unknown>, key: string): number {
  const val = summary[key];
  return typeof val === "number" && Number.isFinite(val) ? val : 0;
}

function readSummaryString(
  summary: Record<string, unknown>,
  key: string,
): string | null {
  const val = summary[key];
  return typeof val === "string" && val.trim() ? val : null;
}

/**
 * Remediation-domain store layered on top of the generic `RunsStore`.
 * Owns `remediation_repos` and synchronizes summary metrics into `runs.summary_json`.
 */
export class RemediationStore {
  private readonly db: Database;

  constructor(private readonly runsStore: RunsStore) {
    this.db = runsStore.getDatabase();
    this.initSchema();
    this.registerHooks();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS remediation_repos (
        run_id TEXT NOT NULL,
        target_repo TEXT NOT NULL,
        branch TEXT NOT NULL DEFAULT 'main',
        remediation_branch TEXT,
        ownership TEXT NOT NULL DEFAULT 'consumer-repo',
        max_severity TEXT NOT NULL DEFAULT 'UNKNOWN',
        package_count INTEGER NOT NULL DEFAULT 0,
        cve_count INTEGER NOT NULL DEFAULT 0,
        finding_count INTEGER NOT NULL DEFAULT 0,
        consumers_json TEXT,
        root_components_json TEXT,
        packages_json TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        attempt INTEGER NOT NULL DEFAULT 0,
        max_retries INTEGER,
        credits_used REAL NOT NULL DEFAULT 0,
        credit_budget INTEGER,
        cache_hit INTEGER,
        dry_run INTEGER,
        pr_url TEXT,
        report_path TEXT,
        last_error TEXT,
        started_at TEXT,
        updated_at TEXT NOT NULL,
        finished_at TEXT,
        PRIMARY KEY (run_id, target_repo),
        FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_remediation_repos_run_id
        ON remediation_repos(run_id);
    `);
  }

  private registerHooks(): void {
    this.runsStore.registerFinalizeHook((ctx) => {
      const preCounts = this.getRepoCounts(ctx.runId);
      if (preCounts.total === 0) {
        return;
      }

      if (ctx.cancelIncomplete) {
        const trimmedError = ctx.error?.trim();
        const trimmedMessage = ctx.message?.trim();
        const repoReason =
          trimmedError ||
          (ctx.requestedStatus === "cancelled" && trimmedMessage
            ? trimmedMessage
            : trimmedMessage
              ? `Run finalized before repository completed (${trimmedMessage})`
              : "Run stopped before repository finished");

        this.db
          .query(
            `UPDATE remediation_repos
             SET status = 'cancelled',
                 last_error = COALESCE(last_error, ?),
                 updated_at = ?,
                 finished_at = COALESCE(finished_at, ?)
             WHERE run_id = ?
               AND status NOT IN ('completed', 'failed', 'cancelled')`,
          )
          .run(repoReason, ctx.ts, ctx.ts, ctx.runId);
      }

      const counts = this.getRepoCounts(ctx.runId);

      let inferredStatus: RunStatus;
      if (ctx.isReap) {
        inferredStatus =
          counts.completed > 0
            ? "partial_failed"
            : counts.failed > 0
              ? "failed"
              : "cancelled";
      } else if (counts.failed === 0 && counts.cancelled === 0) {
        inferredStatus = "completed";
      } else if (counts.completed > 0) {
        inferredStatus = "partial_failed";
      } else if (counts.failed > 0) {
        inferredStatus = "failed";
      } else {
        inferredStatus = "cancelled";
      }

      const resolvedStatus = ctx.requestedStatus ?? inferredStatus;
      return {
        inferredStatus,
        summaryPatch: {
          totalRepos: counts.total,
          completedRepos: counts.completed,
          failedRepos: counts.failed,
        },
        defaultMessage: `Run finished with status "${resolvedStatus}" (${counts.completed}/${counts.total} completed, ${counts.failed} failed${counts.cancelled > 0 ? `, ${counts.cancelled} stopped` : ""})`,
      };
    });
  }

  recordIngest(
    runId: string,
    info: {
      source: string;
      workflowId?: string;
      totalFindings: number;
      phase?: string | null;
      durationMs?: number;
    },
  ): void {
    const ts = nowIso();
    const workflowId = inferWorkflowId(info.workflowId, info.source);

    this.db.transaction(() => {
      this.runsStore.mergeSummaryInTx(
        runId,
        {
          source: info.source,
          ...(info.phase !== undefined && info.phase !== null
            ? { phase: info.phase }
            : {}),
          totalFindings: info.totalFindings,
        },
        {
          workflowId,
          status: "running",
          currentStep: "ingest",
          clearFinishedAt: true,
          ts,
        },
      );

      this.runsStore.insertEventInTx(
        runId,
        {
          stepId: "ingest",
          status: "succeeded",
          durationMs: info.durationMs ?? null,
          message: `Ingested ${info.totalFindings} finding(s) from ${info.source}`,
        },
        ts,
      );
    })();

    this.runsStore.notifyRunChanged(runId);
  }

  recordPlans(
    runId: string,
    plans: RemediationPlan[],
    opts: { durationMs?: number } = {},
  ): void {
    const ts = nowIso();
    const upsertRepo = this.db.query(
      `INSERT INTO remediation_repos (
         run_id, target_repo, branch, ownership, max_severity,
         package_count, cve_count, finding_count,
         consumers_json, root_components_json, packages_json,
         status, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
       ON CONFLICT(run_id, target_repo) DO UPDATE SET
         branch = excluded.branch,
         ownership = excluded.ownership,
         max_severity = excluded.max_severity,
         package_count = excluded.package_count,
         cve_count = excluded.cve_count,
         finding_count = excluded.finding_count,
         consumers_json = excluded.consumers_json,
         root_components_json = excluded.root_components_json,
         packages_json = excluded.packages_json,
         updated_at = excluded.updated_at`,
    );

    this.db.transaction(() => {
      this.runsStore.ensureRunInTx(
        runId,
        {
          workflowId: "wiz-remediation",
          currentStep: "plan",
        },
        ts,
      );

      for (const plan of plans) {
        upsertRepo.run(
          runId,
          formatPlanTrackingKey(plan),
          plan.branch || "main",
          plan.ownership,
          plan.maxSeverity,
          plan.packageCount,
          plan.cveCount,
          plan.findingCount,
          JSON.stringify(plan.consumers ?? []),
          JSON.stringify(plan.rootComponents ?? []),
          JSON.stringify(serializePlanPackages(plan)),
          ts,
        );
      }

      this.syncRepoSummaryInTx(runId, ts, "plan", false);
      this.runsStore.insertEventInTx(
        runId,
        {
          stepId: "plan",
          status: "succeeded",
          durationMs: opts.durationMs ?? null,
          message:
            plans.length > 0
              ? `Planned ${plans.length} target repo(s): ${plans.map((p) => p.targetRepo).join(", ")}`
              : "Planned 0 target repos (no remediable findings)",
        },
        ts,
      );
    })();

    this.runsStore.notifyRunChanged(runId);
  }

  updateRepo(runId: string, targetRepo: string, patch: UpdateRepoPatch): void {
    const resolvedRepo = patch.plan ? formatPlanTrackingKey(patch.plan) : targetRepo;
    const ts = nowIso();

    this.db.transaction(() => {
      this.runsStore.ensureRunInTx(
        runId,
        {
          workflowId: patch.plan ? "wiz-remediation" : undefined,
          currentStep: patch.currentStep,
        },
        ts,
      );

      const existing = this.db
        .query(
          "SELECT * FROM remediation_repos WHERE run_id = ? AND target_repo = ?",
        )
        .get(runId, resolvedRepo) as RawRepoRow | null;

      const plan = patch.plan;
      const consumersJson = plan
        ? JSON.stringify(plan.consumers ?? [])
        : (existing?.consumers_json ?? null);
      const rootComponentsJson = plan
        ? JSON.stringify(plan.rootComponents ?? [])
        : (existing?.root_components_json ?? null);
      const packagesJson = plan
        ? JSON.stringify(serializePlanPackages(plan))
        : (existing?.packages_json ?? null);

      const nextStatus: RepoRunStatus =
        patch.status ?? (existing?.status as RepoRunStatus | undefined) ?? "pending";
      const isTerminal = isTerminalRepoStatus(nextStatus);
      const startedAt =
        existing?.started_at ?? (nextStatus !== "pending" ? ts : null);
      const finishedAt = isTerminal ? ts : (existing?.finished_at ?? null);

      if (!existing) {
        this.db
          .query(
            `INSERT INTO remediation_repos (
               run_id, target_repo, branch, remediation_branch, ownership, max_severity,
               package_count, cve_count, finding_count,
               consumers_json, root_components_json, packages_json,
               status, attempt, max_retries,
               credits_used, credit_budget, cache_hit, dry_run, pr_url, report_path,
               last_error, started_at, updated_at, finished_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            runId,
            resolvedRepo,
            patch.branch ?? plan?.branch ?? "main",
            patch.remediationBranch ?? null,
            patch.ownership ?? plan?.ownership ?? "consumer-repo",
            patch.maxSeverity ?? plan?.maxSeverity ?? "UNKNOWN",
            patch.packageCount ?? plan?.packageCount ?? 0,
            patch.cveCount ?? plan?.cveCount ?? 0,
            patch.findingCount ?? plan?.findingCount ?? 0,
            consumersJson,
            rootComponentsJson,
            packagesJson,
            nextStatus,
            patch.attempt ?? 0,
            patch.maxRetries ?? null,
            patch.creditsUsed ?? 0,
            patch.creditBudget ?? null,
            patch.cacheHit === undefined || patch.cacheHit === null
              ? null
              : patch.cacheHit
                ? 1
                : 0,
            patch.dryRun === undefined || patch.dryRun === null
              ? null
              : patch.dryRun
                ? 1
                : 0,
            patch.prUrl ?? null,
            patch.reportPath ?? null,
            patch.clearError ? null : (patch.lastError ?? null),
            startedAt,
            ts,
            finishedAt,
          );
      } else {
        this.db
          .query(
            `UPDATE remediation_repos SET
               branch = ?,
               remediation_branch = ?,
               ownership = ?,
               max_severity = ?,
               package_count = ?,
               cve_count = ?,
               finding_count = ?,
               consumers_json = ?,
               root_components_json = ?,
               packages_json = ?,
               status = ?,
               attempt = ?,
               max_retries = ?,
               credits_used = ?,
               credit_budget = ?,
               cache_hit = ?,
               dry_run = ?,
               pr_url = ?,
               report_path = ?,
               last_error = ?,
               started_at = ?,
               updated_at = ?,
               finished_at = ?
             WHERE run_id = ? AND target_repo = ?`,
          )
          .run(
            patch.branch ?? plan?.branch ?? existing.branch,
            patch.remediationBranch !== undefined
              ? patch.remediationBranch
              : existing.remediation_branch,
            patch.ownership ?? plan?.ownership ?? existing.ownership,
            patch.maxSeverity ?? plan?.maxSeverity ?? existing.max_severity,
            patch.packageCount ?? plan?.packageCount ?? existing.package_count,
            patch.cveCount ?? plan?.cveCount ?? existing.cve_count,
            patch.findingCount ?? plan?.findingCount ?? existing.finding_count,
            consumersJson,
            rootComponentsJson,
            packagesJson,
            nextStatus,
            patch.attempt !== undefined ? patch.attempt : existing.attempt,
            patch.maxRetries !== undefined
              ? patch.maxRetries
              : existing.max_retries,
            patch.creditsUsed !== undefined
              ? patch.creditsUsed
              : existing.credits_used,
            patch.creditBudget !== undefined
              ? patch.creditBudget
              : existing.credit_budget,
            patch.cacheHit !== undefined
              ? patch.cacheHit === null
                ? null
                : patch.cacheHit
                  ? 1
                  : 0
              : existing.cache_hit,
            patch.dryRun !== undefined
              ? patch.dryRun === null
                ? null
                : patch.dryRun
                  ? 1
                  : 0
              : existing.dry_run,
            patch.prUrl !== undefined ? patch.prUrl : existing.pr_url,
            patch.reportPath !== undefined
              ? patch.reportPath
              : existing.report_path,
            patch.clearError
              ? null
              : patch.lastError !== undefined
                ? patch.lastError
                : existing.last_error,
            startedAt,
            ts,
            finishedAt,
            runId,
            resolvedRepo,
          );
      }

      if (patch.event) {
        this.runsStore.insertEventInTx(
          runId,
          { scope: resolvedRepo, ...patch.event },
          ts,
        );
      }

      this.syncRepoSummaryInTx(
        runId,
        ts,
        patch.currentStep ?? null,
        Boolean(patch.autoFinalize),
      );
    })();

    this.runsStore.notifyRunChanged(runId);
  }

  markRepoFailed(
    runId: string,
    targetRepo: string,
    opts: {
      reason?: string | null;
      attempt?: number;
      creditsUsed?: number;
      creditBudget?: number | null;
      autoFinalize?: boolean;
    } = {},
  ): void {
    const reason = opts.reason?.trim() || "Remediation failed";
    this.updateRepo(runId, targetRepo, {
      status: "failed",
      attempt: opts.attempt,
      creditsUsed: opts.creditsUsed,
      creditBudget: opts.creditBudget,
      lastError: reason,
      currentStep: "finalize",
      autoFinalize: opts.autoFinalize ?? true,
      event: {
        scope: targetRepo,
        stepId: "finalize",
        status: "failed",
        attempt: opts.attempt ?? null,
        message: `${targetRepo} failed: ${reason}`,
      },
    });
  }

  listRepos(runId: string): RemediationRepoRecord[] {
    const rows = this.db
      .query(
        `SELECT * FROM remediation_repos
         WHERE run_id = ?
         ORDER BY
           CASE status
             WHEN 'patching' THEN 1
             WHEN 'verifying' THEN 2
             WHEN 'creating_pr' THEN 3
             WHEN 'preparing' THEN 4
             WHEN 'prepared' THEN 5
             WHEN 'pending' THEN 6
             WHEN 'failed' THEN 7
             WHEN 'completed' THEN 8
             ELSE 9
           END,
           target_repo ASC`,
      )
      .all(runId) as RawRepoRow[];
    return rows.map(mapRepoRow);
  }

  getDashboardRunSnapshot(runId: string): DashboardRunSnapshot | null {
    const base = this.runsStore.getRunSnapshot(runId);
    if (!base) return null;

    const repos = this.listRepos(runId);
    const summary = base.run.summary;
    const totalRepos =
      repos.length > 0 ? repos.length : readSummaryNumber(summary, "totalRepos");
    const completedRepos =
      repos.length > 0
        ? repos.filter((r) => r.status === "completed").length
        : readSummaryNumber(summary, "completedRepos");
    const failedRepos =
      repos.length > 0
        ? repos.filter((r) => r.status === "failed").length
        : readSummaryNumber(summary, "failedRepos");

    return {
      run: {
        ...base.run,
        runType: base.run.workflowId,
        source: readSummaryString(summary, "source"),
        phase: readSummaryString(summary, "phase"),
        currentStage: base.run.currentStep,
        totalFindings: readSummaryNumber(summary, "totalFindings"),
        totalRepos,
        completedRepos,
        failedRepos,
      },
      steps: base.steps,
      repos,
      events: base.events.map((e) => ({
        id: e.id,
        runId: e.runId,
        scope: e.scope,
        targetRepo: e.scope,
        stepId: e.stepId,
        stage: e.stepId,
        status: e.status,
        attempt: e.attempt,
        durationMs: e.durationMs,
        message: e.message,
        createdAt: e.createdAt,
      })),
    };
  }

  listDashboardRuns(limit = 50): DashboardRunSummary[] {
    const runs = this.runsStore.listRuns(limit);
    if (runs.length === 0) return [];

    const runIds = runs.map((r) => r.runId);
    const placeholders = runIds.map(() => "?").join(", ");
    const repoRows = this.db
      .query(
        `SELECT * FROM remediation_repos
         WHERE run_id IN (${placeholders})
         ORDER BY
           CASE status
             WHEN 'patching' THEN 1
             WHEN 'verifying' THEN 2
             WHEN 'creating_pr' THEN 3
             WHEN 'preparing' THEN 4
             WHEN 'prepared' THEN 5
             WHEN 'failed' THEN 6
             WHEN 'pending' THEN 7
             WHEN 'completed' THEN 8
             ELSE 9
           END,
           target_repo ASC`,
      )
      .all(...runIds) as RawRepoRow[];

    const reposByRun = new Map<string, RemediationRepoRecord[]>();
    for (const row of repoRows) {
      const mapped = mapRepoRow(row);
      let list = reposByRun.get(mapped.runId);
      if (!list) {
        list = [];
        reposByRun.set(mapped.runId, list);
      }
      list.push(mapped);
    }

    return runs.map((run) => {
      const repos = reposByRun.get(run.runId) ?? [];
      const summary = run.summary;
      let activeRepos = 0;
      let pendingRepos = 0;
      let completedRepos = 0;
      let failedRepos = 0;
      let totalPackages = 0;
      let totalCves = 0;
      let totalCreditsUsed = 0;
      let totalCreditBudgetSum = 0;
      let hasCreditBudget = false;
      const severityCounts: Record<string, number> = {};
      const activeTargets: RemediationActiveRepoSummary[] = [];

      for (const repo of repos) {
        const isActive =
          run.status === "running" && isActiveRepoStatus(repo.status);
        if (isActive) activeRepos++;
        if (repo.status === "pending" || repo.status === "prepared") {
          pendingRepos++;
        }
        if (repo.status === "completed") completedRepos++;
        if (repo.status === "failed") failedRepos++;
        totalPackages += repo.packageCount;
        totalCves += repo.cveCount;
        totalCreditsUsed =
          Math.round((totalCreditsUsed + (repo.creditsUsed ?? 0)) * 100) / 100;
        if (repo.creditBudget !== null && repo.creditBudget !== undefined) {
          totalCreditBudgetSum += repo.creditBudget;
          hasCreditBudget = true;
        }

        if (repo.packages.length > 0) {
          for (const pkg of repo.packages) {
            if (pkg.cveDetails.length > 0) {
              for (const cve of pkg.cveDetails) {
                const sev = cve.severity || "UNKNOWN";
                severityCounts[sev] = (severityCounts[sev] ?? 0) + 1;
              }
            } else {
              const sev = pkg.severity || "UNKNOWN";
              severityCounts[sev] = (severityCounts[sev] ?? 0) + 1;
            }
          }
        } else if (repo.maxSeverity && repo.maxSeverity !== "UNKNOWN") {
          severityCounts[repo.maxSeverity] =
            (severityCounts[repo.maxSeverity] ?? 0) + Math.max(1, repo.cveCount);
        }

        if (isActive) {
          activeTargets.push({
            targetRepo: repo.targetRepo,
            status: repo.status,
            maxSeverity: repo.maxSeverity,
            packageCount: repo.packageCount,
            cveCount: repo.cveCount,
            packagesPreview: repo.packages.slice(0, 3).map((p) => p.component),
          });
        }
      }

      if (activeTargets.length === 0 && repos.length > 0) {
        for (const repo of repos.slice(0, 2)) {
          activeTargets.push({
            targetRepo: repo.targetRepo,
            status: repo.status,
            maxSeverity: repo.maxSeverity,
            packageCount: repo.packageCount,
            cveCount: repo.cveCount,
            packagesPreview: repo.packages.slice(0, 3).map((p) => p.component),
          });
        }
      }

      return {
        ...run,
        runType: run.workflowId,
        source: readSummaryString(summary, "source"),
        phase: readSummaryString(summary, "phase"),
        currentStage: run.currentStep,
        totalFindings: readSummaryNumber(summary, "totalFindings"),
        totalRepos:
          repos.length > 0 ? repos.length : readSummaryNumber(summary, "totalRepos"),
        completedRepos:
          repos.length > 0
            ? completedRepos
            : readSummaryNumber(summary, "completedRepos"),
        failedRepos:
          repos.length > 0
            ? failedRepos
            : readSummaryNumber(summary, "failedRepos"),
        activeRepos,
        pendingRepos,
        totalPackages,
        totalCves,
        totalCreditsUsed,
        totalCreditBudget: hasCreditBudget ? totalCreditBudgetSum : null,
        severityCounts,
        activeTargets,
        repos,
      };
    });
  }

  private getRepoCounts(runId: string): {
    total: number;
    completed: number;
    failed: number;
    cancelled: number;
  } {
    const row = this.db
      .query(
        `SELECT
           COUNT(*) AS total,
           SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed,
           SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
           SUM(CASE WHEN status = 'cancelled' THEN 1 ELSE 0 END) AS cancelled
         FROM remediation_repos
         WHERE run_id = ?`,
      )
      .get(runId) as {
      total: number;
      completed: number | null;
      failed: number | null;
      cancelled: number | null;
    };
    return {
      total: row?.total ?? 0,
      completed: row?.completed ?? 0,
      failed: row?.failed ?? 0,
      cancelled: row?.cancelled ?? 0,
    };
  }

  private syncRepoSummaryInTx(
    runId: string,
    ts: string,
    currentStep: string | null,
    autoFinalize: boolean,
  ): void {
    const counts = this.getRepoCounts(runId);
    const allTerminal =
      counts.total > 0 &&
      counts.completed + counts.failed + counts.cancelled === counts.total;

    const summaryPatch = {
      totalRepos: counts.total,
      completedRepos: counts.completed,
      failedRepos: counts.failed,
    };

    if (autoFinalize && allTerminal) {
      const finalStatus: RunStatus =
        counts.failed === 0 && counts.cancelled === 0
          ? "completed"
          : counts.completed > 0
            ? "partial_failed"
            : counts.failed > 0
              ? "failed"
              : "cancelled";

      this.runsStore.mergeSummaryInTx(runId, summaryPatch, {
        status: finalStatus,
        currentStep: "done",
        finishedAt: ts,
        ts,
      });
      return;
    }

    this.runsStore.mergeSummaryInTx(runId, summaryPatch, {
      currentStep,
      ts,
    });
  }
}
