import { RunCancelledError, runCommand } from "../../shared/exec.ts";
import type { CommandRunner } from "./workspace.ts";

export type PrCiStatus =
  | "passed"
  | "failed"
  | "no_checks"
  | "timed_out"
  | "error";

export type NormalizedCheckState = "passed" | "failed" | "pending";

export interface PrCiCheckItem {
  name: string;
  workflowName: string | null;
  state: NormalizedCheckState;
  rawStatus: string;
  rawConclusion: string | null;
  detailsUrl: string | null;
  runId: string | null;
}

export interface CheckPrCiInput {
  targetRepo: string;
  prUrl: string;
  commitSha?: string | null;
  workspacePath?: string;
  /** Max total wait time for checks to complete (default: 10 minutes). */
  timeoutMs?: number;
  /** Interval between `gh pr view` polls (default: 15 seconds). */
  pollIntervalMs?: number;
  /**
   * Grace window when no checks are registered yet (default: 30 seconds).
   * If no checks appear within this window, returns `status: "no_checks"`.
   */
  noChecksGraceMs?: number;
  signal?: AbortSignal;
}

export interface CheckPrCiResult {
  ok: boolean;
  status: PrCiStatus;
  prUrl: string;
  commitSha: string | null;
  headRefOid: string | null;
  durationMs: number;
  checks: PrCiCheckItem[];
  failedChecks: PrCiCheckItem[];
  failedLogs: string | null;
  failureSummary: string | null;
}

const DEFAULT_CI_TIMEOUT_MS = 10 * 60_000;
const DEFAULT_CI_POLL_INTERVAL_MS = 15_000;
const DEFAULT_NO_CHECKS_GRACE_MS = 30_000;

const PASSING_CONCLUSIONS = new Set(["SUCCESS", "NEUTRAL", "SKIPPED"]);
const FAILING_CONCLUSIONS = new Set([
  "FAILURE",
  "TIMED_OUT",
  "ACTION_REQUIRED",
  "STARTUP_FAILURE",
  "CANCELLED",
  "STALE",
]);

interface RawStatusCheckRollupItem {
  __typename?: string;
  name?: string;
  workflowName?: string | null;
  status?: string;
  conclusion?: string | null;
  detailsUrl?: string | null;
  context?: string;
  state?: string;
  targetUrl?: string | null;
}

export function extractActionsRunId(url: string | null | undefined): string | null {
  if (!url) return null;
  const match = url.match(/\/actions\/runs\/(\d+)/i);
  return match?.[1] ?? null;
}

export function normalizeStatusCheckRollup(
  rollup: unknown,
): PrCiCheckItem[] {
  if (!Array.isArray(rollup)) return [];
  const items: PrCiCheckItem[] = [];

  for (const raw of rollup) {
    if (!raw || typeof raw !== "object") continue;
    const item = raw as RawStatusCheckRollupItem;

    // Legacy StatusContext
    if (
      item.__typename === "StatusContext" ||
      (typeof item.context === "string" && typeof item.state === "string")
    ) {
      const rawState = String(item.state ?? "").toUpperCase();
      let state: NormalizedCheckState = "pending";
      if (rawState === "SUCCESS") {
        state = "passed";
      } else if (rawState === "FAILURE" || rawState === "ERROR") {
        state = "failed";
      }
      const detailsUrl =
        typeof item.targetUrl === "string" && item.targetUrl.trim()
          ? item.targetUrl.trim()
          : null;
      items.push({
        name: item.context?.trim() || "status-check",
        workflowName: null,
        state,
        rawStatus: rawState || "PENDING",
        rawConclusion: rawState || null,
        detailsUrl,
        runId: extractActionsRunId(detailsUrl),
      });
      continue;
    }

    // GitHub Actions / CheckRun
    const rawStatus = String(item.status ?? "").toUpperCase();
    const rawConclusion = item.conclusion
      ? String(item.conclusion).toUpperCase()
      : null;
    let state: NormalizedCheckState = "pending";
    if (rawStatus === "COMPLETED") {
      if (rawConclusion && PASSING_CONCLUSIONS.has(rawConclusion)) {
        state = "passed";
      } else if (rawConclusion && FAILING_CONCLUSIONS.has(rawConclusion)) {
        state = "failed";
      } else {
        state = "failed";
      }
    }
    const detailsUrl =
      typeof item.detailsUrl === "string" && item.detailsUrl.trim()
        ? item.detailsUrl.trim()
        : null;
    items.push({
      name: item.name?.trim() || "check-run",
      workflowName:
        typeof item.workflowName === "string" && item.workflowName.trim()
          ? item.workflowName.trim()
          : null,
      state,
      rawStatus: rawStatus || "UNKNOWN",
      rawConclusion,
      detailsUrl,
      runId: extractActionsRunId(detailsUrl),
    });
  }

  return items;
}

function stripAnsi(text: string): string {
  return text.replace(/\x1b\[[0-9;]*m/g, "");
}

function tail(text: string, maxChars = 6000): string {
  const trimmed = stripAnsi(text).trim();
  if (trimmed.length <= maxChars) return trimmed;
  return `...${trimmed.slice(-maxChars)}`;
}

async function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return;
  if (signal?.aborted) {
    throw new RunCancelledError(signal.reason ?? "Run was cancelled");
  }
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new RunCancelledError(signal?.reason ?? "Run was cancelled"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function getDefaultCiTimeoutMs(): number {
  const raw = process.env.TASKPILOT_CI_TIMEOUT_MS?.trim();
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.floor(parsed);
    }
  }
  return DEFAULT_CI_TIMEOUT_MS;
}

async function fetchFailedActionLogs(
  targetRepo: string,
  failedChecks: PrCiCheckItem[],
  workspacePath: string | undefined,
  exec: CommandRunner,
): Promise<string | null> {
  const runIds = [
    ...new Set(
      failedChecks
        .map((c) => c.runId)
        .filter((id): id is string => Boolean(id)),
    ),
  ].slice(0, 3);

  if (runIds.length === 0) return null;

  const sections: string[] = [];
  for (const runId of runIds) {
    const res = await exec(
      ["gh", "run", "view", runId, "--repo", targetRepo, "--log-failed"],
      {
        ...(workspacePath ? { cwd: workspacePath } : {}),
        timeoutMs: 30_000,
      },
    );
    const combined = (res.stdout || res.stderr).trim();
    if (res.exitCode === 0 && !res.timedOut && combined) {
      sections.push(`=== GitHub Actions Run ${runId} (--log-failed) ===\n${tail(combined, 4500)}`);
    }
  }

  return sections.length > 0 ? sections.join("\n\n") : null;
}

/**
 * Polls GitHub PR checks (`gh pr view --json statusCheckRollup,headRefOid`)
 * to verify whether any GitHub Actions / status checks ran on the PR and passed.
 *
 * - If no checks appear within `noChecksGraceMs`, returns `status: "no_checks"` (`ok: true`).
 * - If all checks complete with passing conclusions, returns `status: "passed"` (`ok: true`).
 * - If any check fails once all checks finish, fetches `--log-failed` for up to 3 failed
 *   Actions runs and returns `status: "failed"` (`ok: false`) with a structured summary
 *   suitable for passing directly to Copilot CI rescue.
 */
export async function checkPrCiActions(
  input: CheckPrCiInput,
  exec: CommandRunner = runCommand,
): Promise<CheckPrCiResult> {
  const targetRepo = input.targetRepo.trim().replace(/^\/+|\/+$/g, "");
  const prUrl = input.prUrl.trim();
  const expectedSha = input.commitSha?.trim() || null;
  const timeoutMs = input.timeoutMs ?? getDefaultCiTimeoutMs();
  const pollIntervalMs = input.pollIntervalMs ?? DEFAULT_CI_POLL_INTERVAL_MS;
  const noChecksGraceMs = input.noChecksGraceMs ?? DEFAULT_NO_CHECKS_GRACE_MS;

  const startMs = performance.now();
  let lastChecks: PrCiCheckItem[] = [];
  let lastHeadRefOid: string | null = null;

  while (true) {
    if (input.signal?.aborted) {
      throw new RunCancelledError(input.signal.reason ?? "Run was cancelled");
    }

    const viewRes = await exec(
      [
        "gh",
        "pr",
        "view",
        prUrl,
        "--repo",
        targetRepo,
        "--json",
        "statusCheckRollup,headRefOid",
      ],
      {
        ...(input.workspacePath ? { cwd: input.workspacePath } : {}),
        timeoutMs: 30_000,
      },
    );

    const elapsedMs = Math.round(performance.now() - startMs);

    if (viewRes.exitCode !== 0 || viewRes.timedOut) {
      const detail = tail(viewRes.stderr || viewRes.stdout, 1500);
      return {
        ok: false,
        status: "error",
        prUrl,
        commitSha: expectedSha,
        headRefOid: lastHeadRefOid,
        durationMs: elapsedMs,
        checks: lastChecks,
        failedChecks: [],
        failedLogs: null,
        failureSummary: `Failed to query PR CI checks for ${prUrl}: ${detail || `exit ${viewRes.exitCode}`}`,
      };
    }

    let parsed: { statusCheckRollup?: unknown; headRefOid?: unknown } = {};
    try {
      parsed = viewRes.stdout.trim()
        ? (JSON.parse(viewRes.stdout) as {
            statusCheckRollup?: unknown;
            headRefOid?: unknown;
          })
        : {};
    } catch {
      return {
        ok: false,
        status: "error",
        prUrl,
        commitSha: expectedSha,
        headRefOid: lastHeadRefOid,
        durationMs: elapsedMs,
        checks: lastChecks,
        failedChecks: [],
        failedLogs: null,
        failureSummary: `Failed to parse \`gh pr view\` JSON output for ${prUrl}.`,
      };
    }

    const headRefOid =
      typeof parsed.headRefOid === "string" && parsed.headRefOid.trim()
        ? parsed.headRefOid.trim()
        : null;
    lastHeadRefOid = headRefOid;

    // If we just pushed a new commitSha and GitHub hasn't updated headRefOid yet,
    // wait within the grace window before evaluating checks.
    const waitingForNewCommit =
      Boolean(expectedSha) &&
      Boolean(headRefOid) &&
      headRefOid !== expectedSha &&
      elapsedMs < noChecksGraceMs;

    const checks = normalizeStatusCheckRollup(parsed.statusCheckRollup);
    lastChecks = checks;

    if (!waitingForNewCommit) {
      if (checks.length === 0) {
        if (elapsedMs >= noChecksGraceMs) {
          return {
            ok: true,
            status: "no_checks",
            prUrl,
            commitSha: expectedSha,
            headRefOid,
            durationMs: elapsedMs,
            checks: [],
            failedChecks: [],
            failedLogs: null,
            failureSummary: null,
          };
        }
      } else {
        const pendingChecks = checks.filter((c) => c.state === "pending");
        const failedChecks = checks.filter((c) => c.state === "failed");

        if (pendingChecks.length === 0) {
          if (failedChecks.length === 0) {
            return {
              ok: true,
              status: "passed",
              prUrl,
              commitSha: expectedSha,
              headRefOid,
              durationMs: elapsedMs,
              checks,
              failedChecks: [],
              failedLogs: null,
              failureSummary: null,
            };
          }

          const failedLogs = await fetchFailedActionLogs(
            targetRepo,
            failedChecks,
            input.workspacePath,
            exec,
          );
          const checkSummaryLines = failedChecks.map((c) => {
            const label = c.workflowName ? `${c.workflowName} / ${c.name}` : c.name;
            const conclusion = c.rawConclusion || c.rawStatus;
            return `- ${label}: ${conclusion}${c.detailsUrl ? ` (${c.detailsUrl})` : ""}`;
          });
          const summaryParts = [
            `GitHub Actions / PR CI checks failed on ${prUrl}:`,
            checkSummaryLines.join("\n"),
            ...(failedLogs ? ["", failedLogs] : []),
          ];

          return {
            ok: false,
            status: "failed",
            prUrl,
            commitSha: expectedSha,
            headRefOid,
            durationMs: Math.round(performance.now() - startMs),
            checks,
            failedChecks,
            failedLogs,
            failureSummary: summaryParts.join("\n"),
          };
        }
      }
    }

    if (elapsedMs >= timeoutMs) {
      const pendingNames = checks
        .filter((c) => c.state === "pending")
        .map((c) => c.name)
        .join(", ");
      return {
        ok: false,
        status: "timed_out",
        prUrl,
        commitSha: expectedSha,
        headRefOid,
        durationMs: elapsedMs,
        checks,
        failedChecks: checks.filter((c) => c.state === "failed"),
        failedLogs: null,
        failureSummary: `Timed out after ${Math.round(timeoutMs / 1000)}s waiting for PR CI checks on ${prUrl}${pendingNames ? ` (still pending: ${pendingNames})` : ""}.`,
      };
    }

    const remainingMs = Math.max(0, timeoutMs - elapsedMs);
    const waitMs =
      checks.length === 0 || waitingForNewCommit
        ? Math.min(pollIntervalMs, Math.max(10, noChecksGraceMs - elapsedMs), remainingMs)
        : Math.min(pollIntervalMs, remainingMs);
    await sleepAbortable(waitMs, input.signal);
  }
}
