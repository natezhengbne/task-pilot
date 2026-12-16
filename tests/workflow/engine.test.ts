import { describe, expect, test } from "bun:test";
import { RunsStore } from "../../src/db/runs-store.ts";
import { createApp } from "../../src/http/app.ts";
import { wizRemediationWorkflow } from "../../src/workflow/definitions/wiz-remediation.ts";
import { WorkflowEngine } from "../../src/workflow/engine.ts";
import { WorkflowValidationError } from "../../src/workflow/registry.ts";
import type { EndpointInvoker, WorkflowDefinition } from "../../src/workflow/types.ts";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("workflow/engine & wiz-remediation", () => {
  test("executes wiz-remediation Phase 3 purely via endpoints, continues on single-repo failure, and runs finalize", async () => {
    const runsStore = new RunsStore(":memory:");
    const calls: Array<{ path: string; auth: string | null; body: Record<string, unknown> }> = [];

    const mockInvoker: EndpointInvoker = async (req) => {
      const url = new URL(req.url);
      const body = (await req.json()) as Record<string, unknown>;
      calls.push({
        path: url.pathname,
        auth: req.headers.get("authorization"),
        body,
      });

      if (url.pathname === "/api/vulnerabilities/ingest") {
        return jsonResponse({ ok: true, runId: body.runId, findings: [{ id: "f1" }, { id: "f2" }] });
      }
      if (url.pathname === "/api/vulnerabilities/plan") {
        return jsonResponse({
          ok: true,
          runId: body.runId,
          targetRepos: ["acme/lib-a", "acme/app-b"],
          summary: { planCount: 2 },
        });
      }
      if (url.pathname === "/api/preflight") {
        return jsonResponse({ ok: true, passed: true });
      }
      if (url.pathname === "/api/remediation/workspaces/prepare") {
        return jsonResponse({
          ok: true,
          runId: body.runId,
          preparedCount: 2,
          targetRepos: ["acme/lib-a", "acme/app-b"],
        });
      }
      if (url.pathname === "/api/remediation/run-repo") {
        if (body.targetRepo === "acme/lib-a") {
          return jsonResponse({ ok: false, error: "build failed" }, 500);
        }
        return jsonResponse({ ok: true, targetRepo: body.targetRepo, prUrl: "https://github.com/acme/app-b/pull/1" });
      }
      if (url.pathname === "/api/remediation/check-ci") {
        return jsonResponse({
          ok: true,
          targetRepo: body.targetRepo,
          prUrl: body.prUrl,
          ciChecks: { status: "passed", ok: true },
          ciRepairAttempts: 0,
        });
      }
      if (url.pathname === "/api/remediation/finalize") {
        return jsonResponse({ ok: true, runId: body.runId, status: "partial_failed" });
      }
      return jsonResponse({ ok: false, error: "unexpected" }, 404);
    };

    try {
      const engine = new WorkflowEngine({
        runsStore,
        invokeEndpoint: mockInvoker,
        apiToken: "internal-secret",
        enableLogging: false,
      });
      engine.register(wizRemediationWorkflow);

      const { run } = engine.trigger({
        workflowId: "wiz-remediation",
        triggerSource: "ui",
        params: {
          report_path: "202612.11.json",
          phase: "Phase 3 - Full Remediation + Draft PR",
        },
      });

      expect(run.status).toBe("queued");
      const finalRun = await engine.waitForRun(run.runId);
      expect(finalRun?.status).toBe("completed");

      // Verify exact sequence of endpoints called & Bearer token forwarded
      expect(calls.map((c) => c.path)).toEqual([
        "/api/vulnerabilities/ingest",
        "/api/vulnerabilities/plan",
        "/api/preflight",
        "/api/remediation/workspaces/prepare",
        "/api/remediation/run-repo",
        "/api/remediation/run-repo",
        "/api/remediation/check-ci",
        "/api/remediation/finalize",
      ]);
      expect(calls.every((c) => c.auth === "Bearer internal-secret")).toBe(true);
      expect(calls[0]?.body.runId).toBe(run.runId);
      expect(calls[4]?.body.targetRepo).toBe("acme/lib-a");
      expect(calls[4]?.body.checkPrCi).toBe(false);
      expect(calls[5]?.body.targetRepo).toBe("acme/app-b");
      expect(calls[6]?.body.targetRepo).toBe("acme/app-b");
      expect(calls[6]?.body.prUrl).toBe("https://github.com/acme/app-b/pull/1");

      const snap = runsStore.getRunSnapshot(run.runId)!;
      expect(snap.steps.map((s) => [s.stepId, s.status])).toEqual([
        ["ingest_vulnerabilities", "completed"],
        ["plan_remediation", "completed"],
        ["preflight_check", "completed"],
        ["prepare_workspaces", "completed"],
        ["remediate_repos", "completed"],
        ["verify_pr_ci", "completed"],
        ["finalize_run", "completed"],
      ]);
      expect(snap.steps[4]?.output).toMatchObject({
        total: 2,
        succeeded: 1,
        failed: 1,
        createdPrCount: 1,
      });
      expect(snap.steps[5]?.output).toMatchObject({
        total: 1,
        passed: 1,
        failed: 0,
      });
    } finally {
      runsStore.close();
    }
  });

  test("Phase 1 skips preflight, prepare, and remediate steps and still finalizes", async () => {
    const runsStore = new RunsStore(":memory:");
    const calledPaths: string[] = [];

    const mockInvoker: EndpointInvoker = async (req) => {
      const path = new URL(req.url).pathname;
      calledPaths.push(path);
      if (path === "/api/vulnerabilities/ingest") {
        return jsonResponse({ ok: true, findings: [{ id: "f1" }] });
      }
      if (path === "/api/vulnerabilities/plan") {
        return jsonResponse({ ok: true, targetRepos: ["acme/lib-a"], summary: { planCount: 1 } });
      }
      if (path === "/api/remediation/finalize") {
        return jsonResponse({ ok: true, status: "completed" });
      }
      return jsonResponse({ ok: false }, 500);
    };

    try {
      const engine = new WorkflowEngine({
        runsStore,
        invokeEndpoint: mockInvoker,
        enableLogging: false,
      });
      engine.register(wizRemediationWorkflow);

      const { run } = engine.trigger({
        workflowId: "wiz-remediation",
        params: {
          report_path: "report.json",
          phase: "Phase 1 - Analysis Only",
        },
      });

      await engine.waitForRun(run.runId);
      expect(calledPaths).toEqual([
        "/api/vulnerabilities/ingest",
        "/api/vulnerabilities/plan",
        "/api/remediation/finalize",
      ]);

      const snap = runsStore.getRunSnapshot(run.runId)!;
      expect(snap.steps.map((s) => [s.stepId, s.status])).toEqual([
        ["ingest_vulnerabilities", "completed"],
        ["plan_remediation", "completed"],
        ["preflight_check", "skipped"],
        ["prepare_workspaces", "skipped"],
        ["remediate_repos", "skipped"],
        ["verify_pr_ci", "skipped"],
        ["finalize_run", "completed"],
      ]);
    } finally {
      runsStore.close();
    }
  });

  test("serializes queued runs (maxConcurrentRuns=1) and propagates AbortSignal on cancel", async () => {
    const runsStore = new RunsStore(":memory:");
    const order: string[] = [];
    let releaseFirst!: () => void;
    let firstStarted!: () => void;
    const firstStartedPromise = new Promise<void>((r) => {
      firstStarted = r;
    });

    const slowWorkflow: WorkflowDefinition<{ label: string }> = {
      id: "slow-test",
      name: "Slow Test",
      description: "Test queue and cancellation",
      params: [{ name: "label", type: "string", required: true }],
      steps: [{ id: "work", name: "Work" }],
      async execute(ctx, params) {
        await ctx.step("work", async () => {
          order.push(`start:${params.label}`);
          if (params.label === "first") {
            firstStarted();
            await new Promise<void>((resolve, reject) => {
              releaseFirst = resolve;
              ctx.signal.addEventListener(
                "abort",
                () => reject(new Error("aborted in step")),
                { once: true },
              );
            });
          }
          order.push(`end:${params.label}`);
          return { label: params.label };
        });
      },
    };

    try {
      const engine = new WorkflowEngine({
        runsStore,
        invokeEndpoint: async () => jsonResponse({ ok: true }),
        maxConcurrentRuns: 1,
        enableLogging: false,
      });
      engine.register(slowWorkflow);

      const first = engine.trigger({ workflowId: "slow-test", params: { label: "first" } });
      const second = engine.trigger({ workflowId: "slow-test", params: { label: "second" } });
      const third = engine.trigger({ workflowId: "slow-test", params: { label: "third" } });

      await firstStartedPromise;
      expect(order).toEqual(["start:first"]);

      // Cancel the queued second run before it ever starts
      expect(runsStore.cancelRun(second.run.runId, { reason: "Cancelled while queued" })).toBe(true);
      // Cancel the actively running first run
      expect(runsStore.cancelRun(first.run.runId, { reason: "Cancelled while running" })).toBe(true);
      void releaseFirst;

      const [r1, r2, r3] = await Promise.all([
        engine.waitForRun(first.run.runId),
        engine.waitForRun(second.run.runId),
        engine.waitForRun(third.run.runId),
      ]);

      expect(r1?.status).toBe("cancelled");
      expect(r2?.status).toBe("cancelled");
      expect(r3?.status).toBe("completed");
      // Second never ran; third ran after first aborted
      expect(order).toEqual(["start:first", "start:third", "end:third"]);
    } finally {
      runsStore.close();
    }
  });

  test("validates required and typed workflow parameters", () => {
    const runsStore = new RunsStore(":memory:");
    try {
      const engine = new WorkflowEngine({
        runsStore,
        invokeEndpoint: async () => jsonResponse({ ok: true }),
        enableLogging: false,
      });
      engine.register(wizRemediationWorkflow);

      expect(() =>
        engine.trigger({ workflowId: "wiz-remediation", params: {} }),
      ).toThrow(WorkflowValidationError);

      expect(() =>
        engine.trigger({
          workflowId: "wiz-remediation",
          params: { report_path: "a.json", min_severity: "INVALID" },
        }),
      ).toThrow(WorkflowValidationError);

      expect(() =>
        engine.trigger({
          workflowId: "wiz-remediation",
          params: { report_path: "a.json", max_retries: 99 },
        }),
      ).toThrow(WorkflowValidationError);
    } finally {
      runsStore.close();
    }
  });

  test("HTTP routes expose /workflows UI without Bearer token and protect /api/workflows with Bearer token", async () => {
    const runsStore = new RunsStore(":memory:");
    const engine = new WorkflowEngine({
      runsStore,
      invokeEndpoint: async () => jsonResponse({ ok: true }),
      enableLogging: false,
    });
    engine.register({
      id: "echo-wf",
      name: "Echo Workflow",
      description: "Simple test workflow",
      params: [{ name: "msg", type: "string", default: "hello" }],
      steps: [{ id: "echo", name: "Echo" }],
      async execute(ctx, params) {
        await ctx.step("echo", async () => ({ echoed: params.msg }));
      },
    });

    try {
      const app = createApp({
        apiToken: "top-secret",
        runsStore,
        workflowEngine: engine,
        enableLogging: false,
      });

      // Standalone UI requires no Bearer token
      const uiRes = await app.request("/workflows");
      expect(uiRes.status).toBe(200);
      const html = await uiRes.text();
      expect(html).toContain("TaskPilot Workflows");
      expect(html).toContain("Steps Pipeline");
      const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
      expect(scriptMatch?.[1]).toBeTruthy();
      expect(() => new Function(scriptMatch![1]!)).not.toThrow();

      // /api/workflows enforces Bearer token
      const unauth = await app.request("/api/workflows");
      expect(unauth.status).toBe(401);

      const listRes = await app.request("/api/workflows", {
        headers: { Authorization: "Bearer top-secret" },
      });
      expect(listRes.status).toBe(200);
      const listData = (await listRes.json()) as {
        ok: boolean;
        workflows: Array<{ id: string }>;
      };
      expect(listData.ok).toBe(true);
      expect(listData.workflows.map((w) => w.id)).toContain("echo-wf");

      // Trigger via API
      const trigRes = await app.request("/api/workflows/echo-wf/trigger", {
        method: "POST",
        headers: {
          Authorization: "Bearer top-secret",
          "content-type": "application/json",
        },
        body: JSON.stringify({ params: { msg: "world" } }),
      });
      expect(trigRes.status).toBe(202);
      const trigData = (await trigRes.json()) as { ok: boolean; runId: string };
      expect(trigData.ok).toBe(true);

      await engine.waitForRun(trigData.runId);

      // Inspect run via generic /api/workflows/runs/:runId
      const snapRes = await app.request(`/api/workflows/runs/${trigData.runId}`, {
        headers: { Authorization: "Bearer top-secret" },
      });
      expect(snapRes.status).toBe(200);
      const snapData = (await snapRes.json()) as {
        run: { status: string };
        steps: Array<{ stepId: string; status: string; output: { echoed: string } }>;
      };
      expect(snapData.run.status).toBe("completed");
      expect(snapData.steps[0]?.stepId).toBe("echo");
      expect(snapData.steps[0]?.output).toEqual({ echoed: "world" });

      // Standalone UI one-shot snapshot endpoint requires no Bearer token
      const uiSnapRes = await app.request(`/workflows/api/runs/${trigData.runId}`);
      expect(uiSnapRes.status).toBe(200);
      const uiSnapData = (await uiSnapRes.json()) as {
        ok: boolean;
        run: { runId: string; status: string };
        steps: Array<{ stepId: string }>;
      };
      expect(uiSnapData.ok).toBe(true);
      expect(uiSnapData.run.runId).toBe(trigData.runId);
      expect(uiSnapData.run.status).toBe("completed");
      expect(uiSnapData.steps[0]?.stepId).toBe("echo");

      const uiMissingRes = await app.request("/workflows/api/runs/does-not-exist");
      expect(uiMissingRes.status).toBe(404);

      // Guard against SSE `done` -> `loadData(true)` reconnect loop on finished runs
      expect(scriptMatch![1]).toContain("loadData(true, { reconnect: false })");
      expect(scriptMatch![1]).toContain("/workflows/api/runs/");
    } finally {
      runsStore.close();
    }
  });

  test("wiz-remediation enqueues deferred consumer fallbacks once after all owned libraries finish", async () => {
    const runsStore = new RunsStore(":memory:");
    const runRepoCalls: Array<{ targetRepo: unknown; deferConsumerFallbacks: unknown }> = [];

    const mockInvoker: EndpointInvoker = async (req) => {
      const url = new URL(req.url);
      const body = (await req.json()) as Record<string, unknown>;

      if (url.pathname === "/api/vulnerabilities/ingest") {
        return jsonResponse({ ok: true, runId: body.runId, findings: [{ id: "f1" }] });
      }
      if (url.pathname === "/api/vulnerabilities/plan") {
        return jsonResponse({
          ok: true,
          runId: body.runId,
          targetRepos: ["acme/ux-core", "acme/ux-shell"],
          summary: { planCount: 2 },
        });
      }
      if (url.pathname === "/api/preflight") {
        return jsonResponse({ ok: true, passed: true });
      }
      if (url.pathname === "/api/remediation/workspaces/prepare") {
        return jsonResponse({
          ok: true,
          runId: body.runId,
          preparedCount: 2,
          targetRepos: ["acme/ux-core", "acme/ux-shell"],
        });
      }
      if (url.pathname === "/api/remediation/run-repo") {
        runRepoCalls.push({
          targetRepo: body.targetRepo,
          deferConsumerFallbacks: body.deferConsumerFallbacks,
        });
        if (body.targetRepo === "acme/ux-core" || body.targetRepo === "acme/ux-shell") {
          return jsonResponse({
            ok: true,
            targetRepo: body.targetRepo,
            results: [
              {
                ok: true,
                status: "deferred_to_consumer",
                targetRepo: "acme/ux-embedded-guidance-settings",
                mergedFromUpstream: body.targetRepo,
              },
            ],
          });
        }
        return jsonResponse({
          ok: true,
          targetRepo: body.targetRepo,
          prUrl: "https://github.com/acme/ux-embedded-guidance-settings/pull/101",
        });
      }
      if (url.pathname === "/api/remediation/check-ci") {
        return jsonResponse({
          ok: true,
          targetRepo: body.targetRepo,
          prUrl: body.prUrl,
          ciChecks: { status: "passed", ok: true },
          ciRepairAttempts: 0,
        });
      }
      if (url.pathname === "/api/remediation/finalize") {
        return jsonResponse({ ok: true, runId: body.runId, status: "completed" });
      }
      return jsonResponse({ ok: false, error: "unexpected" }, 404);
    };

    try {
      const engine = new WorkflowEngine({
        runsStore,
        invokeEndpoint: mockInvoker,
        enableLogging: false,
      });
      engine.register(wizRemediationWorkflow);

      const { run } = engine.trigger({
        workflowId: "wiz-remediation",
        triggerSource: "ui",
        params: {
          report_path: "202612.16.json",
          phase: "Phase 3 - Full Remediation + Draft PR",
        },
      });

      const finalRun = await engine.waitForRun(run.runId);
      expect(finalRun?.status).toBe("completed");

      // Both owned libraries defer to the same consumer, which is executed exactly ONCE at the end
      expect(runRepoCalls).toEqual([
        { targetRepo: "acme/ux-core", deferConsumerFallbacks: true },
        { targetRepo: "acme/ux-shell", deferConsumerFallbacks: true },
        { targetRepo: "acme/ux-embedded-guidance-settings", deferConsumerFallbacks: true },
      ]);
    } finally {
      runsStore.close();
    }
  });
});
