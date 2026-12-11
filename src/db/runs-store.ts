import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

export type RunStatus =
  | "queued"
  | "running"
  | "completed"
  | "partial_failed"
  | "failed"
  | "cancelled";

export type RunStepStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "skipped"
  | "cancelled";

export type RunEventStatus = "started" | "succeeded" | "failed" | "info";

export type TriggerSource =
  | "ui"
  | "api"
  | "cli"
  | "schedule"
  | "external"
  | (string & {});

const TERMINAL_RUN_STATUSES = new Set<RunStatus>([
  "completed",
  "partial_failed",
  "failed",
  "cancelled",
]);

const TERMINAL_STEP_STATUSES = new Set<RunStepStatus>([
  "completed",
  "failed",
  "skipped",
  "cancelled",
]);

export function isTerminalRunStatus(status: RunStatus): boolean {
  return TERMINAL_RUN_STATUSES.has(status);
}

export function isTerminalStepStatus(status: RunStepStatus): boolean {
  return TERMINAL_STEP_STATUSES.has(status);
}

export interface RunRecord {
  runId: string;
  workflowId: string;
  triggerSource: TriggerSource;
  params: Record<string, unknown>;
  status: RunStatus;
  currentStep: string | null;
  summary: Record<string, unknown>;
  error: string | null;
  parentRunId: string | null;
  queuedAt: string;
  startedAt: string | null;
  updatedAt: string;
  finishedAt: string | null;
}

export interface RunStepRecord {
  runId: string;
  stepId: string;
  seq: number;
  name: string;
  status: RunStepStatus;
  attempt: number;
  output: unknown;
  error: string | null;
  durationMs: number | null;
  startedAt: string | null;
  finishedAt: string | null;
  updatedAt: string;
}

export interface RunEventRecord {
  id: number;
  runId: string;
  scope: string | null;
  stepId: string;
  status: RunEventStatus;
  attempt: number | null;
  durationMs: number | null;
  message: string;
  createdAt: string;
}

export interface RunSnapshot {
  run: RunRecord;
  steps: RunStepRecord[];
  events: RunEventRecord[];
}

export type RunChangeListener = (runId: string) => void;
export type RunSnapshotListener = (snapshot: RunSnapshot) => void;

export interface EnsureRunOptions {
  workflowId?: string | null;
  triggerSource?: TriggerSource | null;
  params?: Record<string, unknown>;
  status?: RunStatus;
  currentStep?: string | null;
  summary?: Record<string, unknown>;
  parentRunId?: string | null;
}

export interface CreateRunInput {
  runId?: string;
  runIdPrefix?: string;
  workflowId: string;
  triggerSource?: TriggerSource;
  params?: Record<string, unknown>;
  status?: RunStatus;
  currentStep?: string | null;
  summary?: Record<string, unknown>;
  parentRunId?: string | null;
}

export interface UpsertStepInput {
  stepId: string;
  seq?: number;
  name?: string;
  status?: RunStepStatus;
  attempt?: number;
  output?: unknown;
  error?: string | null;
  clearError?: boolean;
  durationMs?: number | null;
}

export interface RecordEventInput {
  scope?: string | null;
  stepId: string;
  status: RunEventStatus;
  attempt?: number | null;
  durationMs?: number | null;
  message: string;
}

export interface FinalizeHookContext {
  runId: string;
  ts: string;
  requestedStatus?: RunStatus;
  error?: string | null;
  message?: string;
  cancelIncomplete: boolean;
  reason: string;
  isReap?: boolean;
}

export interface FinalizeHookResult {
  inferredStatus?: RunStatus;
  summaryPatch?: Record<string, unknown>;
  defaultMessage?: string;
}

export type RunFinalizeHook = (
  ctx: FinalizeHookContext,
) => FinalizeHookResult | void;

interface RawRunRow {
  run_id: string;
  workflow_id: string;
  trigger_source: string;
  params_json: string | null;
  status: string;
  current_step: string | null;
  summary_json: string | null;
  error: string | null;
  parent_run_id: string | null;
  queued_at: string;
  started_at: string | null;
  updated_at: string;
  finished_at: string | null;
}

interface RawStepRow {
  run_id: string;
  step_id: string;
  seq: number;
  name: string;
  status: string;
  attempt: number;
  output_json: string | null;
  error: string | null;
  duration_ms: number | null;
  started_at: string | null;
  finished_at: string | null;
  updated_at: string;
}

interface RawEventRow {
  id: number;
  run_id: string;
  scope: string | null;
  step_id: string;
  status: string;
  attempt: number | null;
  duration_ms: number | null;
  message: string;
  created_at: string;
}

const DEFAULT_DB_PATH = resolve(process.cwd(), ".runs", "task-pilot.sqlite");

export function nowIso(): string {
  return new Date().toISOString();
}

function safeParseJsonObject(raw: string | null | undefined): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return {};
  } catch {
    return {};
  }
}

function safeParseJsonValue(raw: string | null | undefined): unknown {
  if (raw === null || raw === undefined) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function mapRunRow(row: RawRunRow): RunRecord {
  return {
    runId: row.run_id,
    workflowId: row.workflow_id || "generic",
    triggerSource: row.trigger_source || "api",
    params: safeParseJsonObject(row.params_json),
    status: row.status as RunStatus,
    currentStep: row.current_step,
    summary: safeParseJsonObject(row.summary_json),
    error: row.error,
    parentRunId: row.parent_run_id,
    queuedAt: row.queued_at,
    startedAt: row.started_at,
    updatedAt: row.updated_at,
    finishedAt: row.finished_at,
  };
}

function mapStepRow(row: RawStepRow): RunStepRecord {
  return {
    runId: row.run_id,
    stepId: row.step_id,
    seq: row.seq,
    name: row.name,
    status: row.status as RunStepStatus,
    attempt: row.attempt,
    output: safeParseJsonValue(row.output_json),
    error: row.error,
    durationMs: row.duration_ms,
    startedAt: row.started_at,
    finishedAt: row.finished_at,
    updatedAt: row.updated_at,
  };
}

function mapEventRow(row: RawEventRow): RunEventRecord {
  return {
    id: row.id,
    runId: row.run_id,
    scope: row.scope,
    stepId: row.step_id,
    status: row.status as RunEventStatus,
    attempt: row.attempt,
    durationMs: row.duration_ms,
    message: row.message,
    createdAt: row.created_at,
  };
}

/**
 * Business-agnostic run ledger backed by SQLite.
 * Manages `runs`, `run_steps`, `run_events`, `run_sequences`, SSE subscriptions,
 * activity tracking, and AbortController-based cancellation.
 */
export class RunsStore {
  private readonly db: Database;
  private readonly snapshotListeners = new Map<string, Set<RunSnapshotListener>>();
  private readonly changeListeners = new Set<RunChangeListener>();
  private readonly finalizeHooks = new Set<RunFinalizeHook>();
  private readonly activeRunCounts = new Map<string, number>();
  private readonly runControllers = new Map<string, Set<AbortController>>();

  constructor(dbPath: string = DEFAULT_DB_PATH) {
    if (dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new Database(dbPath, { create: true });
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.initSchema();
  }

  getDatabase(): Database {
    return this.db;
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS runs (
        run_id TEXT PRIMARY KEY,
        workflow_id TEXT NOT NULL DEFAULT 'generic',
        trigger_source TEXT NOT NULL DEFAULT 'api',
        params_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'running',
        current_step TEXT,
        summary_json TEXT NOT NULL DEFAULT '{}',
        error TEXT,
        parent_run_id TEXT,
        queued_at TEXT NOT NULL,
        started_at TEXT,
        updated_at TEXT NOT NULL,
        finished_at TEXT
      );

      CREATE TABLE IF NOT EXISTS run_steps (
        run_id TEXT NOT NULL,
        step_id TEXT NOT NULL,
        seq INTEGER NOT NULL DEFAULT 0,
        name TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        attempt INTEGER NOT NULL DEFAULT 0,
        output_json TEXT,
        error TEXT,
        duration_ms INTEGER,
        started_at TEXT,
        finished_at TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (run_id, step_id),
        FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS run_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        scope TEXT,
        step_id TEXT NOT NULL,
        status TEXT NOT NULL,
        attempt INTEGER,
        duration_ms INTEGER,
        message TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS run_sequences (
        name TEXT PRIMARY KEY,
        value INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_runs_updated_at ON runs(updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_runs_status_queued ON runs(status, queued_at ASC);
      CREATE INDEX IF NOT EXISTS idx_run_steps_run_seq ON run_steps(run_id, seq ASC);
      CREATE INDEX IF NOT EXISTS idx_run_events_run_id ON run_events(run_id, id ASC);
    `);
  }

  registerFinalizeHook(hook: RunFinalizeHook): () => void {
    this.finalizeHooks.add(hook);
    return () => {
      this.finalizeHooks.delete(hook);
    };
  }

  /**
   * Allocates the next monotonically increasing sequential runId (e.g. `run-1`, `run-2`, ...).
   * Persisted in SQLite `run_sequences` so IDs survive server restarts and never collide
   * with existing rows in `runs`.
   */
  allocateRunId(prefix = "run"): string {
    const safePrefix =
      prefix.replace(/[^a-zA-Z0-9_-]/g, "").trim() || "run";

    const tx = this.db.transaction((): string => {
      const existingSeq = this.db
        .query("SELECT value FROM run_sequences WHERE name = 'global'")
        .get() as { value: number } | null;

      let current = existingSeq?.value ?? 0;
      if (!existingSeq) {
        const existingRows = this.db
          .query("SELECT run_id FROM runs")
          .all() as Array<{ run_id: string }>;
        for (const row of existingRows) {
          const match = /-(\d+)$/.exec(row.run_id);
          if (match) {
            const num = Number.parseInt(match[1]!, 10);
            if (Number.isSafeInteger(num) && num > current) {
              current = num;
            }
          }
        }
        this.db
          .query(
            "INSERT INTO run_sequences (name, value) VALUES ('global', ?)",
          )
          .run(current);
      }

      const checkExists = this.db.query(
        "SELECT 1 FROM runs WHERE run_id = ? LIMIT 1",
      );
      let candidate: string;
      do {
        current += 1;
        candidate = `${safePrefix}-${current}`;
      } while (checkExists.get(candidate));

      this.db
        .query("UPDATE run_sequences SET value = ? WHERE name = 'global'")
        .run(current);

      return candidate;
    });

    return tx();
  }

  close(): void {
    this.snapshotListeners.clear();
    this.changeListeners.clear();
    this.finalizeHooks.clear();
    this.activeRunCounts.clear();
    for (const controllers of this.runControllers.values()) {
      for (const ctrl of controllers) {
        if (!ctrl.signal.aborted) {
          ctrl.abort(new Error("RunsStore closed"));
        }
      }
    }
    this.runControllers.clear();
    this.db.close();
  }

  isRunCancelled(runId: string): boolean {
    const row = this.db
      .query("SELECT status FROM runs WHERE run_id = ?")
      .get(runId) as { status: string } | null;
    return row?.status === "cancelled";
  }

  createRunAbortSignal(
    runId: string,
    requestSignal?: AbortSignal,
  ): { signal: AbortSignal; cleanup: () => void } {
    const controller = new AbortController();
    let set = this.runControllers.get(runId);
    if (!set) {
      set = new Set();
      this.runControllers.set(runId, set);
    }
    set.add(controller);

    const onRequestAbort = () => {
      if (!controller.signal.aborted) {
        if (process.env.NODE_ENV !== "test") {
          process.stderr.write(
            `[cancel] HTTP client disconnected for run ${runId}; aborting active tasks\n`,
          );
        }
        controller.abort(
          requestSignal?.reason ?? new Error("Client disconnected"),
        );
      }
    };

    if (this.isRunCancelled(runId)) {
      controller.abort(new Error("Run already cancelled"));
    } else if (requestSignal) {
      if (requestSignal.aborted) {
        onRequestAbort();
      } else {
        requestSignal.addEventListener("abort", onRequestAbort, { once: true });
      }
    }

    let cleaned = false;
    return {
      signal: controller.signal,
      cleanup: () => {
        if (cleaned) return;
        cleaned = true;
        if (requestSignal) {
          requestSignal.removeEventListener("abort", onRequestAbort);
        }
        const current = this.runControllers.get(runId);
        if (current) {
          current.delete(controller);
          if (current.size === 0) {
            this.runControllers.delete(runId);
          }
        }
      },
    };
  }

  abortRunControllers(runId: string, reason = "Run cancelled"): number {
    const controllers = this.runControllers.get(runId);
    if (!controllers || controllers.size === 0) return 0;
    let abortedCount = 0;
    const err = new Error(reason);
    for (const ctrl of [...controllers]) {
      if (!ctrl.signal.aborted) {
        ctrl.abort(err);
        abortedCount++;
      }
    }
    if (abortedCount > 0 && process.env.NODE_ENV !== "test") {
      process.stderr.write(
        `[cancel] Aborted ${abortedCount} active task(s) for run ${runId} (${reason})\n`,
      );
    }
    return abortedCount;
  }

  trackRunActivity(runId: string): () => void {
    const prev = this.activeRunCounts.get(runId) ?? 0;
    this.activeRunCounts.set(runId, prev + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const cur = this.activeRunCounts.get(runId) ?? 0;
      if (cur <= 1) {
        this.activeRunCounts.delete(runId);
      } else {
        this.activeRunCounts.set(runId, cur - 1);
      }
    };
  }

  isRunActivelyTracked(runId: string): boolean {
    return (this.activeRunCounts.get(runId) ?? 0) > 0;
  }

  subscribe(runId: string, listener: RunSnapshotListener): () => void {
    let set = this.snapshotListeners.get(runId);
    if (!set) {
      set = new Set();
      this.snapshotListeners.set(runId, set);
    }
    set.add(listener);
    return () => {
      const current = this.snapshotListeners.get(runId);
      if (!current) return;
      current.delete(listener);
      if (current.size === 0) {
        this.snapshotListeners.delete(runId);
      }
    };
  }

  subscribeChanges(listener: RunChangeListener): () => void {
    this.changeListeners.add(listener);
    return () => {
      this.changeListeners.delete(listener);
    };
  }

  notifyRunChanged(runId: string): void {
    const set = this.snapshotListeners.get(runId);
    if (set && set.size > 0) {
      const snapshot = this.getRunSnapshot(runId);
      if (snapshot) {
        for (const listener of set) {
          try {
            listener(snapshot);
          } catch {
            // Ignore broken subscriber callbacks
          }
        }
      }
    }

    if (this.changeListeners.size > 0) {
      for (const listener of this.changeListeners) {
        try {
          listener(runId);
        } catch {
          // Ignore broken subscriber callbacks
        }
      }
    }
  }

  createRun(input: CreateRunInput): RunRecord {
    const runId = input.runId?.trim() || this.allocateRunId(input.runIdPrefix || "run");
    const ts = nowIso();
    const status: RunStatus = input.status ?? "queued";
    const startedAt = status === "running" ? ts : null;

    this.db
      .query(
        `INSERT INTO runs (
           run_id, workflow_id, trigger_source, params_json, status,
           current_step, summary_json, parent_run_id, queued_at, started_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        runId,
        input.workflowId.trim() || "generic",
        input.triggerSource ?? "api",
        JSON.stringify(input.params ?? {}),
        status,
        input.currentStep ?? null,
        JSON.stringify(input.summary ?? {}),
        input.parentRunId ?? null,
        ts,
        startedAt,
        ts,
      );

    this.notifyRunChanged(runId);
    return this.getRun(runId)!;
  }

  ensureRunInTx(
    runId: string,
    opts: EnsureRunOptions = {},
    ts: string = nowIso(),
  ): void {
    const existing = this.db
      .query("SELECT run_id, workflow_id, summary_json FROM runs WHERE run_id = ?")
      .get(runId) as {
      run_id: string;
      workflow_id: string;
      summary_json: string | null;
    } | null;

    if (!existing) {
      const status: RunStatus = opts.status ?? "running";
      const startedAt = status === "queued" ? null : ts;
      this.db
        .query(
          `INSERT INTO runs (
             run_id, workflow_id, trigger_source, params_json, status,
             current_step, summary_json, parent_run_id, queued_at, started_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          runId,
          opts.workflowId?.trim() || "generic",
          opts.triggerSource?.trim() || "api",
          JSON.stringify(opts.params ?? {}),
          status,
          opts.currentStep ?? null,
          JSON.stringify(opts.summary ?? {}),
          opts.parentRunId ?? null,
          ts,
          startedAt,
          ts,
        );
      return;
    }

    const mergedSummary = opts.summary
      ? JSON.stringify({
          ...safeParseJsonObject(existing.summary_json),
          ...opts.summary,
        })
      : existing.summary_json ?? "{}";

    const nextWorkflowId =
      opts.workflowId?.trim() &&
      (existing.workflow_id === "generic" || !existing.workflow_id)
        ? opts.workflowId.trim()
        : opts.workflowId?.trim() || existing.workflow_id;

    this.db
      .query(
        `UPDATE runs
         SET workflow_id = ?,
             trigger_source = COALESCE(?, trigger_source),
             params_json = COALESCE(?, params_json),
             current_step = COALESCE(?, current_step),
             summary_json = ?,
             updated_at = ?
         WHERE run_id = ?`,
      )
      .run(
        nextWorkflowId,
        opts.triggerSource?.trim() || null,
        opts.params ? JSON.stringify(opts.params) : null,
        opts.currentStep ?? null,
        mergedSummary,
        ts,
        runId,
      );
  }

  ensureRun(runId: string, opts: EnsureRunOptions = {}): void {
    this.ensureRunInTx(runId, opts);
  }

  markRunStarted(runId: string, currentStep?: string | null): void {
    const ts = nowIso();
    this.db
      .query(
        `UPDATE runs
         SET status = 'running',
             current_step = COALESCE(?, current_step),
             started_at = COALESCE(started_at, ?),
             finished_at = NULL,
             updated_at = ?
         WHERE run_id = ?`,
      )
      .run(currentStep ?? null, ts, ts, runId);
    this.notifyRunChanged(runId);
  }

  mergeSummaryInTx(
    runId: string,
    patch: Record<string, unknown>,
    opts: {
      workflowId?: string | null;
      status?: RunStatus;
      currentStep?: string | null;
      error?: string | null;
      finishedAt?: string | null;
      clearFinishedAt?: boolean;
      ts?: string;
    } = {},
  ): void {
    const ts = opts.ts ?? nowIso();
    this.ensureRunInTx(
      runId,
      {
        workflowId: opts.workflowId,
        currentStep: opts.currentStep,
      },
      ts,
    );

    const row = this.db
      .query("SELECT summary_json, status, finished_at FROM runs WHERE run_id = ?")
      .get(runId) as {
      summary_json: string | null;
      status: string;
      finished_at: string | null;
    } | null;
    const merged = {
      ...safeParseJsonObject(row?.summary_json),
      ...patch,
    };

    const nextStatus = opts.status ?? (row?.status as RunStatus | undefined) ?? "running";
    const nextFinishedAt = opts.clearFinishedAt
      ? null
      : opts.finishedAt !== undefined
        ? opts.finishedAt
        : isTerminalRunStatus(nextStatus)
          ? (row?.finished_at ?? ts)
          : (row?.finished_at ?? null);

    this.db
      .query(
        `UPDATE runs
         SET summary_json = ?,
             status = ?,
             current_step = COALESCE(?, current_step),
             error = COALESCE(?, error),
             started_at = COALESCE(started_at, CASE WHEN ? = 'running' THEN ? ELSE NULL END),
             finished_at = ?,
             updated_at = ?
         WHERE run_id = ?`,
      )
      .run(
        JSON.stringify(merged),
        nextStatus,
        opts.currentStep ?? null,
        opts.error ?? null,
        nextStatus,
        ts,
        nextFinishedAt,
        ts,
        runId,
      );
  }

  updateSummary(
    runId: string,
    patch: Record<string, unknown>,
    opts: {
      workflowId?: string | null;
      status?: RunStatus;
      currentStep?: string | null;
      error?: string | null;
    } = {},
  ): void {
    const ts = nowIso();
    this.db.transaction(() => {
      this.mergeSummaryInTx(runId, patch, { ...opts, ts });
    })();
    this.notifyRunChanged(runId);
  }

  upsertStep(runId: string, input: UpsertStepInput): void {
    const ts = nowIso();
    this.db.transaction(() => {
      this.ensureRunInTx(runId, { currentStep: input.stepId }, ts);

      const existing = this.db
        .query("SELECT * FROM run_steps WHERE run_id = ? AND step_id = ?")
        .get(runId, input.stepId) as RawStepRow | null;

      const nextStatus: RunStepStatus =
        input.status ?? (existing?.status as RunStepStatus | undefined) ?? "pending";
      const startedAt =
        existing?.started_at ?? (nextStatus !== "pending" ? ts : null);
      const finishedAt = isTerminalStepStatus(nextStatus)
        ? (existing?.finished_at ?? ts)
        : null;
      const nextDurationMs =
        input.durationMs !== undefined
          ? input.durationMs
          : existing?.duration_ms ??
            (finishedAt && startedAt
              ? Math.max(0, Date.parse(finishedAt) - Date.parse(startedAt))
              : null);

      if (!existing) {
        const nextSeq =
          input.seq ??
          ((
            this.db
              .query(
                "SELECT COALESCE(MAX(seq), -1) + 1 AS next_seq FROM run_steps WHERE run_id = ?",
              )
              .get(runId) as { next_seq: number } | null
          )?.next_seq ?? 0);

        this.db
          .query(
            `INSERT INTO run_steps (
               run_id, step_id, seq, name, status, attempt,
               output_json, error, duration_ms, started_at, finished_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            runId,
            input.stepId,
            nextSeq,
            input.name ?? input.stepId,
            nextStatus,
            input.attempt ?? (nextStatus === "running" ? 1 : 0),
            input.output !== undefined ? JSON.stringify(input.output) : null,
            input.clearError ? null : (input.error ?? null),
            nextDurationMs,
            startedAt,
            finishedAt,
            ts,
          );
      } else {
        this.db
          .query(
            `UPDATE run_steps
             SET seq = ?,
                 name = ?,
                 status = ?,
                 attempt = ?,
                 output_json = ?,
                 error = ?,
                 duration_ms = ?,
                 started_at = ?,
                 finished_at = ?,
                 updated_at = ?
             WHERE run_id = ? AND step_id = ?`,
          )
          .run(
            input.seq ?? existing.seq,
            input.name ?? existing.name,
            nextStatus,
            input.attempt ?? existing.attempt,
            input.output !== undefined
              ? JSON.stringify(input.output)
              : existing.output_json,
            input.clearError
              ? null
              : input.error !== undefined
                ? input.error
                : existing.error,
            nextDurationMs,
            startedAt,
            finishedAt,
            ts,
            runId,
            input.stepId,
          );
      }

      this.db
        .query("UPDATE runs SET current_step = ?, updated_at = ? WHERE run_id = ?")
        .run(input.stepId, ts, runId);
    })();

    this.notifyRunChanged(runId);
  }

  insertEventInTx(
    runId: string,
    event: RecordEventInput,
    ts: string = nowIso(),
  ): void {
    this.db
      .query(
        `INSERT INTO run_events (run_id, scope, step_id, status, attempt, duration_ms, message, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        runId,
        event.scope ?? null,
        event.stepId,
        event.status,
        event.attempt ?? null,
        event.durationMs ?? null,
        event.message,
        ts,
      );
  }

  recordEvent(runId: string, event: RecordEventInput): void {
    const ts = nowIso();
    this.db.transaction(() => {
      this.ensureRunInTx(runId, { currentStep: event.stepId }, ts);
      this.insertEventInTx(runId, event, ts);
      this.db
        .query("UPDATE runs SET updated_at = ? WHERE run_id = ?")
        .run(ts, runId);
    })();
    this.notifyRunChanged(runId);
  }

  finalizeRun(
    runId: string,
    opts: {
      status?: RunStatus;
      error?: string | null;
      message?: string;
      cancelIncomplete?: boolean;
      isReap?: boolean;
    } = {},
  ): void {
    const ts = nowIso();
    const cancelIncomplete = Boolean(
      opts.cancelIncomplete || opts.status === "cancelled",
    );
    const trimmedError = opts.error?.trim();
    const trimmedMessage = opts.message?.trim();
    const reason =
      trimmedError ||
      (opts.status === "cancelled" && trimmedMessage
        ? trimmedMessage
        : trimmedMessage
          ? `Run finalized before step completed (${trimmedMessage})`
          : "Run stopped before completion");

    this.db.transaction(() => {
      this.ensureRunInTx(runId, { currentStep: "finalize" }, ts);

      if (cancelIncomplete) {
        this.db
          .query(
            `UPDATE run_steps
             SET status = 'cancelled',
                 error = COALESCE(error, ?),
                 updated_at = ?,
                 finished_at = COALESCE(finished_at, ?)
             WHERE run_id = ?
               AND status NOT IN ('completed', 'failed', 'skipped', 'cancelled')`,
          )
          .run(reason, ts, ts, runId);
      }

      let inferredStatus: RunStatus | undefined;
      let mergedSummaryPatch: Record<string, unknown> = {};
      let hookDefaultMessage: string | undefined;

      for (const hook of this.finalizeHooks) {
        const res = hook({
          runId,
          ts,
          requestedStatus: opts.status,
          error: opts.error,
          message: opts.message,
          cancelIncomplete,
          reason,
          isReap: opts.isReap,
        });
        if (!res) continue;
        if (res.inferredStatus && !inferredStatus) {
          inferredStatus = res.inferredStatus;
        }
        if (res.summaryPatch) {
          mergedSummaryPatch = { ...mergedSummaryPatch, ...res.summaryPatch };
        }
        if (res.defaultMessage && !hookDefaultMessage) {
          hookDefaultMessage = res.defaultMessage;
        }
      }

      const finalStatus: RunStatus =
        opts.status ?? inferredStatus ?? (opts.error ? "failed" : "completed");

      const existing = this.db
        .query("SELECT summary_json FROM runs WHERE run_id = ?")
        .get(runId) as { summary_json: string | null } | null;
      const nextSummary =
        Object.keys(mergedSummaryPatch).length > 0
          ? JSON.stringify({
              ...safeParseJsonObject(existing?.summary_json),
              ...mergedSummaryPatch,
            })
          : existing?.summary_json ?? "{}";

      this.db
        .query(
          `UPDATE runs
           SET status = ?,
               current_step = 'done',
               summary_json = ?,
               error = COALESCE(?, error),
               updated_at = ?,
               finished_at = COALESCE(finished_at, ?)
           WHERE run_id = ?`,
        )
        .run(finalStatus, nextSummary, opts.error ?? null, ts, ts, runId);

      this.insertEventInTx(
        runId,
        {
          stepId: "finalize",
          status: finalStatus === "completed" ? "succeeded" : "failed",
          message:
            opts.message ??
            hookDefaultMessage ??
            `Run finished with status "${finalStatus}"`,
        },
        ts,
      );
    })();

    this.notifyRunChanged(runId);
  }

  cancelRun(
    runId: string,
    opts: {
      reason?: string | null;
      status?: "cancelled" | "failed" | "partial_failed";
    } = {},
  ): boolean {
    const reason = opts.reason?.trim() || "Run manually stopped";
    const abortedCount = this.abortRunControllers(runId, reason);

    const existing = this.db
      .query("SELECT status FROM runs WHERE run_id = ?")
      .get(runId) as { status: string } | null;
    if (!existing) return abortedCount > 0;
    if (existing.status !== "running" && existing.status !== "queued") {
      return abortedCount > 0;
    }

    this.finalizeRun(runId, {
      status: opts.status ?? "cancelled",
      error: reason,
      message: reason,
      cancelIncomplete: true,
    });
    return true;
  }

  reapStaleRuns(
    staleAfterMs: number,
    activeRunIds?: ReadonlySet<string>,
    nowMs: number = Date.now(),
  ): string[] {
    if (staleAfterMs <= 0) return [];
    const cutoffIso = new Date(nowMs - staleAfterMs).toISOString();
    const rows = this.db
      .query(
        `SELECT run_id, updated_at
         FROM runs
         WHERE status = 'running' AND updated_at < ?`,
      )
      .all(cutoffIso) as Array<{ run_id: string; updated_at: string }>;

    const reaped: string[] = [];
    const minutes = Math.max(1, Math.round(staleAfterMs / 60_000));

    for (const row of rows) {
      if (activeRunIds?.has(row.run_id) || this.isRunActivelyTracked(row.run_id)) {
        continue;
      }
      const reason = `Marked stopped after ${minutes}m of inactivity (orchestrator stopped or disconnected)`;
      this.finalizeRun(row.run_id, {
        error: reason,
        message: reason,
        cancelIncomplete: true,
        isReap: true,
      });
      reaped.push(row.run_id);
    }

    return reaped;
  }

  interruptInFlightRuns(reason = "Interrupted by server restart"): string[] {
    const rows = this.db
      .query("SELECT run_id FROM runs WHERE status IN ('running', 'queued')")
      .all() as Array<{ run_id: string }>;
    const interrupted: string[] = [];
    for (const row of rows) {
      this.finalizeRun(row.run_id, {
        status: "failed",
        error: reason,
        message: reason,
        cancelIncomplete: true,
      });
      interrupted.push(row.run_id);
    }
    return interrupted;
  }

  getRun(runId: string): RunRecord | null {
    const row = this.db
      .query("SELECT * FROM runs WHERE run_id = ?")
      .get(runId) as RawRunRow | null;
    return row ? mapRunRow(row) : null;
  }

  listRuns(limit = 50): RunRecord[] {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const rows = this.db
      .query("SELECT * FROM runs ORDER BY updated_at DESC LIMIT ?")
      .all(safeLimit) as RawRunRow[];
    return rows.map(mapRunRow);
  }

  listQueuedRuns(limit = 50): RunRecord[] {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const rows = this.db
      .query(
        "SELECT * FROM runs WHERE status = 'queued' ORDER BY queued_at ASC LIMIT ?",
      )
      .all(safeLimit) as RawRunRow[];
    return rows.map(mapRunRow);
  }

  listSteps(runId: string): RunStepRecord[] {
    const rows = this.db
      .query("SELECT * FROM run_steps WHERE run_id = ? ORDER BY seq ASC")
      .all(runId) as RawStepRow[];
    return rows.map(mapStepRow);
  }

  listEvents(runId: string, limit = 500): RunEventRecord[] {
    const safeLimit = Math.max(1, Math.min(2000, Math.floor(limit)));
    const rows = this.db
      .query("SELECT * FROM run_events WHERE run_id = ? ORDER BY id ASC LIMIT ?")
      .all(runId, safeLimit) as RawEventRow[];
    return rows.map(mapEventRow);
  }

  getRunSnapshot(runId: string): RunSnapshot | null {
    const run = this.getRun(runId);
    if (!run) return null;
    return {
      run,
      steps: this.listSteps(runId),
      events: this.listEvents(runId),
    };
  }

  getLatestUpdatedAt(): string | null {
    const row = this.db
      .query("SELECT MAX(updated_at) AS latest FROM runs")
      .get() as { latest: string | null } | null;
    return row?.latest ?? null;
  }

  getRunUpdatedAt(runId: string): string | null {
    const row = this.db
      .query("SELECT updated_at FROM runs WHERE run_id = ?")
      .get(runId) as { updated_at: string } | null;
    return row?.updated_at ?? null;
  }
}
