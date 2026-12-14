import { Hono } from "hono";
import { RemediationStore } from "../db/remediation-store.ts";
import { RunsStore } from "../db/runs-store.ts";
import {
  GitHubClientError,
  type GitHubRepoClient,
} from "../services/github/client.ts";
import { createAiRoute } from "./routes/ai.ts";
import { createCancelRoute } from "./routes/cancel.ts";
import { createDashboardRoute } from "./routes/dashboard.ts";
import { createGitHubRoute } from "./routes/github.ts";
import { createPreflightRoute } from "./routes/preflight.ts";
import { createRemediationRoute } from "./routes/remediation.ts";
import { createUploadsRoute } from "./routes/uploads.ts";
import { createVulnerabilitiesRoute } from "./routes/vulnerabilities.ts";
import { createWorkflowsApiRoute } from "./routes/workflows-api.ts";
import { createWorkflowsUiRoute } from "./routes/workflows-ui.ts";
import type { CommandRunner } from "../services/remediation/workspace.ts";
import { isRunCancelledError } from "../shared/exec.ts";
import { wizRemediationWorkflow } from "../workflow/definitions/wiz-remediation.ts";
import { WorkflowEngine } from "../workflow/engine.ts";

export interface AppConfig {
  apiToken?: string;
  createGitHubClient?: () => GitHubRepoClient;
  exec?: CommandRunner;
  runsStore?: RunsStore;
  remediationStore?: RemediationStore;
  workflowEngine?: WorkflowEngine;
  maxConcurrentWorkflows?: number;
  runsDbPath?: string;
  uploadsDir?: string;
  /** Enables request/response logging to stderr (defaults to true outside tests). */
  enableLogging?: boolean;
  /**
   * Automatically marks orphaned "running" runs (with no active in-flight HTTP request
   * and no DB updates for longer than this threshold) as stopped/failed.
   * Defaults to 5 minutes outside tests (0 disables).
   */
  staleRunTimeoutMs?: number;
}

function summarizeBody(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "(empty)";
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    const summary: Record<string, unknown> = {};
    for (const key of [
      "ok",
      "code",
      "error",
      "hint",
      "runId",
      "source",
      "useGitHub",
      "strictGitHub",
      "targetRepo",
      "remediationBranch",
      "cacheHit",
      "depsInstalled",
      "preparedCount",
      "cacheHits",
      "attempt",
      "creditsUsed",
      "creditBudget",
      "passed",
      "dryRun",
      "prUrl",
    ]) {
      if (parsed[key] !== undefined) summary[key] = parsed[key];
    }
    if (Array.isArray(parsed.findings)) summary.findingsCount = parsed.findings.length;
    if (Array.isArray(parsed.plans)) summary.plansCount = parsed.plans.length;
    if (parsed.summary && typeof parsed.summary === "object") summary.summary = parsed.summary;
    if (Object.keys(summary).length > 0) {
      return JSON.stringify(summary);
    }
  } catch {
    // fall through to truncated raw text
  }
  return trimmed.length > 300 ? `${trimmed.slice(0, 300)}... (${trimmed.length} bytes)` : trimmed;
}

export function createApp(config: AppConfig = {}): Hono {
  const app = new Hono();
  const apiToken = config.apiToken ?? process.env.TASKPILOT_API_TOKEN;
  const enableLogging =
    config.enableLogging ?? process.env.NODE_ENV !== "test";
  const runsStore =
    config.runsStore ??
    new RunsStore(
      config.runsDbPath ??
        (process.env.NODE_ENV === "test" ? ":memory:" : undefined),
    );
  const remediationStore =
    config.remediationStore ?? new RemediationStore(runsStore);
  const workflowEngine =
    config.workflowEngine ??
    (() => {
      const engine = new WorkflowEngine({
        runsStore,
        invokeEndpoint: (req) => Promise.resolve(app.fetch(req)),
        apiToken,
        maxConcurrentRuns: config.maxConcurrentWorkflows ?? 1,
        enableLogging,
      });
      engine.register(wizRemediationWorkflow);
      return engine;
    })();

  const envStaleMs = Number(process.env.TASKPILOT_STALE_RUN_TIMEOUT_MS);
  const staleRunTimeoutMs =
    config.staleRunTimeoutMs ??
    (Number.isFinite(envStaleMs) && envStaleMs >= 0
      ? envStaleMs
      : process.env.NODE_ENV === "test"
        ? 0
        : 5 * 60_000);

  if (staleRunTimeoutMs > 0) {
    const runReaper = () => {
      try {
        const reaped = runsStore.reapStaleRuns(staleRunTimeoutMs);
        if (reaped.length > 0 && enableLogging) {
          process.stderr.write(
            `[runs] reaped ${reaped.length} stale run(s): ${reaped.join(", ")}\n`,
          );
        }
      } catch {
        // Ignore transient SQLite errors in background reaper
      }
    };
    runReaper();
    const reaperTimer = setInterval(
      runReaper,
      Math.max(10_000, Math.min(60_000, Math.floor(staleRunTimeoutMs / 2))),
    );
    if (typeof reaperTimer.unref === "function") {
      reaperTimer.unref();
    }
  }

  if (enableLogging) {
    app.use("*", async (c, next) => {
      const start = performance.now();
      const method = c.req.method;
      const path = c.req.path;

      let reqSummary = "";
      if (method !== "GET" && method !== "HEAD") {
        const reqContentType = c.req.header("content-type") ?? "";
        if (reqContentType.includes("multipart/form-data")) {
          reqSummary = " req=(multipart)";
        } else {
          try {
            const cloned = await c.req.raw.clone().text();
            reqSummary = ` req=${summarizeBody(cloned)}`;
          } catch {
            // ignore body clone error
          }
        }
      }

      process.stderr.write(`[http] --> ${method} ${path}${reqSummary}\n`);
      await next();

      const elapsedMs = Math.round(performance.now() - start);
      const contentType = c.res.headers.get("content-type") ?? "";
      let resSummary = "";
      if (contentType.includes("text/event-stream")) {
        resSummary = " res=(sse-stream)";
      } else if (contentType.includes("text/html")) {
        resSummary = " res=(html)";
      } else {
        try {
          const resText = await c.res.clone().text();
          resSummary = ` res=${summarizeBody(resText)}`;
        } catch {
          // ignore response clone error
        }
      }

      process.stderr.write(
        `[http] <-- ${method} ${path} ${c.res.status} (${elapsedMs}ms)${resSummary}\n`,
      );
    });
  }

  app.get("/", (c) => c.redirect("/runs"));

  app.get("/health", (c) => {
    return c.json({
      ok: true,
      service: "task-pilot",
      timestamp: new Date().toISOString(),
    });
  });

  // Unauthenticated Run Status Dashboard (/runs, /runs/:runId, /runs/:runId/stream)
  app.route("/runs", createDashboardRoute({ runsStore, remediationStore }));

  // Unauthenticated File Uploads UI & API (/uploads, /uploads/files)
  app.route("/uploads", createUploadsRoute({ uploadsDir: config.uploadsDir }));

  // Standalone Workflows Console UI (/workflows)
  app.route(
    "/workflows",
    createWorkflowsUiRoute({ workflowEngine, runsStore }),
  );

  // Optional Bearer token guard for /api/* when TASKPILOT_API_TOKEN is configured
  app.use("/api/*", async (c, next) => {
    if (apiToken) {
      const auth = c.req.header("authorization") ?? "";
      if (auth !== `Bearer ${apiToken}`) {
        return c.json({ ok: false, error: "Unauthorized" }, 401);
      }
    }
    await next();
  });

  app.route("/api/ai", createAiRoute({ exec: config.exec, runsStore }));
  app.route("/api/cancel", createCancelRoute({ runsStore }));
  app.route("/api/github", createGitHubRoute());
  app.route("/api/preflight", createPreflightRoute({ exec: config.exec }));
  app.route(
    "/api/remediation",
    createRemediationRoute({ exec: config.exec, runsStore, remediationStore }),
  );
  app.route(
    "/api/vulnerabilities",
    createVulnerabilitiesRoute({
      createGitHubClient: config.createGitHubClient,
      runsStore,
      remediationStore,
      uploadsDir: config.uploadsDir,
    }),
  );
  app.route(
    "/api/workflows",
    createWorkflowsApiRoute({ workflowEngine, runsStore }),
  );

  app.notFound((c) => {
    return c.json(
      { ok: false, error: `Route not found: ${c.req.method} ${c.req.path}` },
      404,
    );
  });

  app.onError((err, c) => {
    if (isRunCancelledError(err)) {
      return c.json(
        {
          ok: false,
          cancelled: true,
          code: err.code,
          error: err.message,
        },
        409,
      );
    }

    if (err instanceof GitHubClientError) {
      return c.json(
        {
          ok: false,
          code: err.code,
          error: err.message,
          hint: err.hint,
        },
        err.httpStatus,
      );
    }

    const message = err instanceof Error ? err.message : String(err);
    const status =
      message.startsWith("Invalid JSON") ||
      message.startsWith("Could not locate") ||
      message.startsWith("Expected a JSON")
        ? 400
        : 500;
    return c.json({ ok: false, error: message }, status);
  });

  return app;
}
