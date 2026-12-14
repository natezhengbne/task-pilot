import type { RunRecord, RunStepStatus, TriggerSource } from "../db/runs-store.ts";

export type WorkflowParamType =
  | "string"
  | "integer"
  | "number"
  | "boolean"
  | "enum"
  | "upload-file";

export interface WorkflowParamSpec {
  name: string;
  label?: string;
  type: WorkflowParamType;
  required?: boolean;
  default?: string | number | boolean;
  options?: string[];
  description?: string;
  placeholder?: string;
  advanced?: boolean;
  min?: number;
  max?: number;
}

export interface WorkflowStepSpec {
  id: string;
  name: string;
  description?: string;
  dependsOn?: string[];
}

export interface EndpointCallOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  headers?: Record<string, string>;
  body?: unknown;
  timeoutMs?: number;
  /** When true, non-2xx responses return `{ ok: false, status, data }` instead of throwing. */
  allowErrorStatus?: boolean;
}

export interface EndpointCallResult<T = unknown> {
  ok: boolean;
  status: number;
  data: T;
  rawText: string;
}

export interface StepRunOptions {
  /** Optional condition; when false, the step is recorded as `skipped` and `fn` is not executed. */
  when?: boolean;
  /** Optional reason recorded when skipped. */
  skipReason?: string;
  /** When true, errors are recorded on the step but swallowed instead of aborting the workflow. */
  continueOnError?: boolean;
}

export interface WorkflowContext {
  readonly runId: string;
  readonly workflowId: string;
  readonly signal: AbortSignal;

  /** Throws RunCancelledError if the run has been cancelled or aborted. */
  throwIfCancelled(): void;

  /**
   * Executes a named workflow step, recording `pending -> running -> completed/failed/skipped/cancelled`
   * in `run_steps` with duration and optional lightweight output summary.
   */
  step<T>(
    stepId: string,
    fn: () => Promise<T>,
    opts?: StepRunOptions,
  ): Promise<T | undefined>;

  /** Marks a step as skipped explicitly. */
  skipStep(stepId: string, reason?: string): void;

  /** Records a generic event in `run_events`. */
  log(
    stepId: string,
    message: string,
    opts?: {
      scope?: string | null;
      status?: "started" | "succeeded" | "failed" | "info";
      durationMs?: number | null;
    },
  ): void;

  /** Updates lightweight metadata in `runs.summary_json` (e.g. a link to an external detail page). */
  setSummary(patch: Record<string, unknown>): void;

  /**
   * Calls an internal TaskPilot endpoint (relative path like `/api/...`) via in-process Hono `app.fetch`
   * or an external HTTP endpoint (absolute `http(s)://...` URL) via `fetch`, automatically forwarding
   * the run's `AbortSignal` and Bearer token for internal calls.
   */
  callEndpoint<T = Record<string, unknown>>(
    pathOrUrl: string,
    opts?: EndpointCallOptions,
  ): Promise<EndpointCallResult<T>>;
}

export interface WorkflowDefinition<
  TParams extends Record<string, unknown> = Record<string, unknown>,
> {
  id: string;
  name: string;
  description: string;
  runIdPrefix?: string;
  params: WorkflowParamSpec[];
  steps: WorkflowStepSpec[];
  execute(ctx: WorkflowContext, params: TParams): Promise<void>;
  /** Optional abort hook invoked when the run is cancelled while executing. */
  onAbort?: (ctx: WorkflowContext, reason: string) => Promise<void>;
}

export interface WorkflowMetadata {
  id: string;
  name: string;
  description: string;
  params: WorkflowParamSpec[];
  steps: WorkflowStepSpec[];
}

export interface TriggerWorkflowInput {
  workflowId: string;
  params?: Record<string, unknown>;
  triggerSource?: TriggerSource;
  runId?: string;
  parentRunId?: string | null;
}

export interface TriggerWorkflowResult {
  run: RunRecord;
  queuePosition: number;
}

export type EndpointInvoker = (request: Request) => Promise<Response>;

export interface StepStateUpdate {
  stepId: string;
  status: RunStepStatus;
  output?: unknown;
  error?: string | null;
}
