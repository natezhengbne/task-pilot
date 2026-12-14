import {
  isTerminalRunStatus,
  type RunRecord,
  type RunsStore,
} from "../db/runs-store.ts";
import { isRunCancelledError, RunCancelledError } from "../shared/exec.ts";
import { WorkflowRegistry, WorkflowValidationError } from "./registry.ts";
import type {
  EndpointCallOptions,
  EndpointCallResult,
  EndpointInvoker,
  StepRunOptions,
  TriggerWorkflowInput,
  TriggerWorkflowResult,
  WorkflowContext,
  WorkflowDefinition,
  WorkflowMetadata,
} from "./types.ts";

export interface WorkflowEngineConfig {
  runsStore: RunsStore;
  registry?: WorkflowRegistry;
  /** Invoker used for relative `/api/...` endpoint calls (typically Hono `app.fetch`). */
  invokeEndpoint: EndpointInvoker;
  /** Optional API Bearer token automatically attached to internal `/api/*` calls. */
  apiToken?: string;
  /** Maximum number of concurrently running workflow executions (default: 1). */
  maxConcurrentRuns?: number;
  /** Enable stderr lifecycle logging (defaults to true outside tests). */
  enableLogging?: boolean;
}

export class EndpointCallError extends Error {
  readonly status: number;
  readonly pathOrUrl: string;
  readonly data: unknown;

  constructor(pathOrUrl: string, status: number, message: string, data?: unknown) {
    super(message);
    this.name = "EndpointCallError";
    this.status = status;
    this.pathOrUrl = pathOrUrl;
    this.data = data;
  }
}

interface QueuedExecution {
  runId: string;
  definition: WorkflowDefinition;
  params: Record<string, unknown>;
}

const INTERNAL_ORIGIN = "http://taskpilot.internal";

function summarizeOutput(value: unknown): unknown {
  if (value === undefined) return null;
  try {
    const serialized = JSON.stringify(value);
    if (serialized.length <= 16_384) {
      return value;
    }
    return {
      _truncated: true,
      bytes: serialized.length,
      preview: serialized.slice(0, 512),
    };
  } catch {
    return String(value);
  }
}

function extractErrorMessage(data: unknown, rawText: string, status: number): string {
  if (data && typeof data === "object" && !Array.isArray(data)) {
    const rec = data as Record<string, unknown>;
    if (typeof rec.error === "string" && rec.error.trim()) {
      return rec.error.trim();
    }
    if (typeof rec.message === "string" && rec.message.trim()) {
      return rec.message.trim();
    }
  }
  const trimmed = rawText.trim();
  if (trimmed) {
    return trimmed.length > 300 ? `${trimmed.slice(0, 300)}...` : trimmed;
  }
  return `Endpoint returned HTTP ${status}`;
}

/**
 * Business-agnostic embedded workflow runner.
 * Orchestrates workflows purely via HTTP endpoint calls (`invokeEndpoint`) and
 * tracks execution/step state in `RunsStore`.
 */
export class WorkflowEngine {
  readonly registry: WorkflowRegistry;
  private readonly runsStore: RunsStore;
  private readonly invokeEndpoint: EndpointInvoker;
  private readonly apiToken?: string;
  private readonly maxConcurrentRuns: number;
  private readonly enableLogging: boolean;

  private readonly queue: QueuedExecution[] = [];
  private readonly activeRunIds = new Set<string>();
  private readonly executionPromises = new Map<string, Promise<void>>();
  private draining = false;

  constructor(config: WorkflowEngineConfig) {
    this.runsStore = config.runsStore;
    this.registry = config.registry ?? new WorkflowRegistry();
    this.invokeEndpoint = config.invokeEndpoint;
    this.apiToken = config.apiToken;
    this.maxConcurrentRuns = Math.max(1, Math.floor(config.maxConcurrentRuns ?? 1));
    this.enableLogging = config.enableLogging ?? process.env.NODE_ENV !== "test";
  }

  register<TParams extends Record<string, unknown>>(
    definition: WorkflowDefinition<TParams>,
  ): void {
    this.registry.register(definition);
  }

  listWorkflows(): WorkflowMetadata[] {
    return this.registry.list();
  }

  getWorkflow(id: string): WorkflowDefinition | undefined {
    return this.registry.get(id);
  }

  getQueueDepth(): number {
    return this.queue.length;
  }

  getActiveCount(): number {
    return this.activeRunIds.size;
  }

  /**
   * Wait until a specific execution finishes (useful in tests and CLI scripts).
   */
  async waitForRun(runId: string): Promise<RunRecord | null> {
    const pending = this.executionPromises.get(runId);
    if (pending) {
      await pending;
    }
    return this.runsStore.getRun(runId);
  }

  /**
   * Validates parameters, persists a `queued` run + initial `pending` steps in SQLite,
   * and schedules background execution via the FIFO queue.
   */
  trigger(input: TriggerWorkflowInput): TriggerWorkflowResult {
    const definition = this.registry.get(input.workflowId);
    if (!definition) {
      throw new WorkflowValidationError(
        `Workflow "${input.workflowId}" not found.`,
      );
    }

    const params = this.registry.validateAndNormalizeParams(
      definition,
      input.params ?? {},
    );

    const run = this.runsStore.createRun({
      runId: input.runId,
      runIdPrefix: definition.runIdPrefix ?? "run",
      workflowId: definition.id,
      triggerSource: input.triggerSource ?? "api",
      params,
      status: "queued",
      parentRunId: input.parentRunId ?? null,
    });

    // Pre-register declared steps as `pending` so UI can render the full pipeline immediately
    for (let i = 0; i < definition.steps.length; i++) {
      const spec = definition.steps[i]!;
      this.runsStore.upsertStep(run.runId, {
        stepId: spec.id,
        seq: i,
        name: spec.name,
        status: "pending",
      });
    }

    const queuedItem: QueuedExecution = {
      runId: run.runId,
      definition,
      params,
    };
    this.queue.push(queuedItem);
    const queuePosition = this.queue.length;

    let resolveExec!: () => void;
    const donePromise = new Promise<void>((resolve) => {
      resolveExec = resolve;
    });
    this.executionPromises.set(run.runId, donePromise);
    (queuedItem as QueuedExecution & { _resolve?: () => void })._resolve =
      resolveExec;

    if (this.enableLogging) {
      process.stderr.write(
        `[workflow] queued ${definition.id} (${run.runId}, queuePosition=${queuePosition})\n`,
      );
    }

    // Drain asynchronously on next microtask so trigger() returns immediately
    queueMicrotask(() => {
      this.drainQueue();
    });

    return { run, queuePosition };
  }

  private drainQueue(): void {
    if (this.draining) return;
    this.draining = true;
    try {
      while (
        this.activeRunIds.size < this.maxConcurrentRuns &&
        this.queue.length > 0
      ) {
        const next = this.queue.shift() as
          | (QueuedExecution & { _resolve?: () => void })
          | undefined;
        if (!next) break;

        // If cancelled while waiting in queue, resolve immediately and move on
        if (this.runsStore.isRunCancelled(next.runId)) {
          this.executionPromises.delete(next.runId);
          next._resolve?.();
          continue;
        }

        this.activeRunIds.add(next.runId);
        void this.executeQueued(next)
          .catch(() => {
            // Errors are persisted inside executeQueued
          })
          .finally(() => {
            this.activeRunIds.delete(next.runId);
            this.executionPromises.delete(next.runId);
            next._resolve?.();
            this.drainQueue();
          });
      }
    } finally {
      this.draining = false;
    }
  }

  private async executeQueued(item: QueuedExecution): Promise<void> {
    const { runId, definition, params } = item;
    const releaseActivity = this.runsStore.trackRunActivity(runId);
    const abortScope = this.runsStore.createRunAbortSignal(runId);
    const stepMap = new Map(definition.steps.map((s, idx) => [s.id, { spec: s, seq: idx }]));

    const throwIfCancelled = () => {
      if (abortScope.signal.aborted || this.runsStore.isRunCancelled(runId)) {
        throw new RunCancelledError(
          abortScope.signal.reason ?? "Workflow run was cancelled",
        );
      }
    };

    const callEndpoint = async <T = Record<string, unknown>>(
      pathOrUrl: string,
      opts: EndpointCallOptions = {},
    ): Promise<EndpointCallResult<T>> => {
      throwIfCancelled();

      const isExternal = /^https?:\/\//i.test(pathOrUrl);
      const url = isExternal
        ? pathOrUrl
        : `${INTERNAL_ORIGIN}${pathOrUrl.startsWith("/") ? pathOrUrl : `/${pathOrUrl}`}`;

      const method = opts.method ?? "POST";
      const headers = new Headers(opts.headers);
      if (opts.body !== undefined && !headers.has("content-type")) {
        headers.set("content-type", "application/json");
      }
      if (!isExternal && this.apiToken && !headers.has("authorization")) {
        headers.set("authorization", `Bearer ${this.apiToken}`);
      }

      const callController = new AbortController();
      const onParentAbort = () => {
        callController.abort(abortScope.signal.reason ?? new Error("Run cancelled"));
      };
      if (abortScope.signal.aborted) {
        onParentAbort();
      } else {
        abortScope.signal.addEventListener("abort", onParentAbort, { once: true });
      }

      let timeoutTimer: ReturnType<typeof setTimeout> | null = null;
      if (opts.timeoutMs && opts.timeoutMs > 0) {
        timeoutTimer = setTimeout(() => {
          callController.abort(
            new Error(`Endpoint call timed out after ${opts.timeoutMs}ms: ${pathOrUrl}`),
          );
        }, opts.timeoutMs);
      }

      try {
        const reqInit: RequestInit = {
          method,
          headers,
          signal: callController.signal,
        };
        if (opts.body !== undefined && method !== "GET") {
          reqInit.body =
            typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body);
        }

        const request = new Request(url, reqInit);
        const response = isExternal
          ? await fetch(request)
          : await this.invokeEndpoint(request);

        const rawText = await response.text();
        let data: unknown = null;
        if (rawText.trim()) {
          try {
            data = JSON.parse(rawText);
          } catch {
            data = rawText;
          }
        }

        if (response.status === 409 && data && typeof data === "object" && (data as Record<string, unknown>).cancelled === true) {
          throw new RunCancelledError(
            extractErrorMessage(data, rawText, response.status),
          );
        }

        if (!response.ok && !opts.allowErrorStatus) {
          throw new EndpointCallError(
            pathOrUrl,
            response.status,
            extractErrorMessage(data, rawText, response.status),
            data,
          );
        }

        return {
          ok: response.ok,
          status: response.status,
          data: data as T,
          rawText,
        };
      } catch (err) {
        if (abortScope.signal.aborted || this.runsStore.isRunCancelled(runId)) {
          throw new RunCancelledError(
            abortScope.signal.reason ?? "Workflow run was cancelled",
          );
        }
        throw err;
      } finally {
        if (timeoutTimer) clearTimeout(timeoutTimer);
        abortScope.signal.removeEventListener("abort", onParentAbort);
      }
    };

    const ctx: WorkflowContext = {
      runId,
      workflowId: definition.id,
      signal: abortScope.signal,
      throwIfCancelled,
      step: async <T>(
        stepId: string,
        fn: () => Promise<T>,
        opts: StepRunOptions = {},
      ): Promise<T | undefined> => {
        const meta = stepMap.get(stepId);
        const stepName = meta?.spec.name ?? stepId;
        const seq = meta?.seq;

        if (opts.when === false) {
          this.runsStore.upsertStep(runId, {
            stepId,
            seq,
            name: stepName,
            status: "skipped",
            output: opts.skipReason ? { skipped: true, reason: opts.skipReason } : { skipped: true },
            durationMs: 0,
          });
          return undefined;
        }

        throwIfCancelled();

        const startMs = performance.now();
        this.runsStore.upsertStep(runId, {
          stepId,
          seq,
          name: stepName,
          status: "running",
          attempt: 1,
          clearError: true,
        });

        try {
          const result = await fn();
          const durationMs = Math.round(performance.now() - startMs);
          this.runsStore.upsertStep(runId, {
            stepId,
            seq,
            name: stepName,
            status: "completed",
            output: summarizeOutput(result),
            durationMs,
          });
          return result;
        } catch (err) {
          const durationMs = Math.round(performance.now() - startMs);
          if (
            isRunCancelledError(err) ||
            abortScope.signal.aborted ||
            this.runsStore.isRunCancelled(runId)
          ) {
            this.runsStore.upsertStep(runId, {
              stepId,
              seq,
              name: stepName,
              status: "cancelled",
              error: err instanceof Error ? err.message : String(err),
              durationMs,
            });
            throw new RunCancelledError(
              err instanceof Error ? err.message : String(err),
            );
          }

          const message = err instanceof Error ? err.message : String(err);
          this.runsStore.upsertStep(runId, {
            stepId,
            seq,
            name: stepName,
            status: "failed",
            error: message,
            durationMs,
          });

          if (opts.continueOnError) {
            return undefined;
          }
          throw err;
        }
      },
      skipStep: (stepId: string, reason?: string) => {
        const meta = stepMap.get(stepId);
        this.runsStore.upsertStep(runId, {
          stepId,
          seq: meta?.seq,
          name: meta?.spec.name ?? stepId,
          status: "skipped",
          output: reason ? { skipped: true, reason } : { skipped: true },
          durationMs: 0,
        });
      },
      log: (stepId, message, opts) => {
        this.runsStore.recordEvent(runId, {
          stepId,
          scope: opts?.scope ?? null,
          status: opts?.status ?? "info",
          durationMs: opts?.durationMs ?? null,
          message,
        });
      },
      setSummary: (patch) => {
        this.runsStore.updateSummary(runId, patch);
      },
      callEndpoint,
    };

    try {
      throwIfCancelled();
      this.runsStore.markRunStarted(runId, definition.steps[0]?.id ?? null);

      if (this.enableLogging) {
        process.stderr.write(`[workflow] --> start ${definition.id} (${runId})\n`);
      }

      await definition.execute(ctx, params);

      const current = this.runsStore.getRun(runId);
      if (current && !isTerminalRunStatus(current.status)) {
        this.runsStore.finalizeRun(runId, {
          status: "completed",
          message: `Workflow "${definition.id}" completed`,
        });
      }

      if (this.enableLogging) {
        const finalRun = this.runsStore.getRun(runId);
        process.stderr.write(
          `[workflow] <-- done ${definition.id} (${runId}, status=${finalRun?.status ?? "completed"})\n`,
        );
      }
    } catch (err) {
      if (
        isRunCancelledError(err) ||
        abortScope.signal.aborted ||
        this.runsStore.isRunCancelled(runId)
      ) {
        const reason = err instanceof Error ? err.message : "Workflow cancelled";
        if (definition.onAbort) {
          try {
            await definition.onAbort(ctx, reason);
          } catch {
            // Ignore abort hook errors
          }
        }
        if (!this.runsStore.isRunCancelled(runId)) {
          this.runsStore.cancelRun(runId, { reason });
        }
        if (this.enableLogging) {
          process.stderr.write(
            `[workflow] <-- cancelled ${definition.id} (${runId}: ${reason})\n`,
          );
        }
        return;
      }

      const message = err instanceof Error ? err.message : String(err);
      const current = this.runsStore.getRun(runId);
      if (!current || !isTerminalRunStatus(current.status)) {
        this.runsStore.finalizeRun(runId, {
          status: "failed",
          error: message,
          message: `Workflow "${definition.id}" failed: ${message}`,
          cancelIncomplete: true,
        });
      }
      if (this.enableLogging) {
        process.stderr.write(
          `[workflow] <-- failed ${definition.id} (${runId}: ${message})\n`,
        );
      }
    } finally {
      abortScope.cleanup();
      releaseActivity();
    }
  }
}
