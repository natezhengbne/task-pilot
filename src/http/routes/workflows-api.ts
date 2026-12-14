import { Hono } from "hono";
import type { RunsStore } from "../../db/runs-store.ts";
import type { WorkflowEngine } from "../../workflow/engine.ts";
import { WorkflowValidationError } from "../../workflow/registry.ts";

export interface WorkflowsApiRouteDeps {
  workflowEngine: WorkflowEngine;
  runsStore: RunsStore;
}

async function parseOptionalJsonObject(
  raw: string,
): Promise<Record<string, unknown>> {
  if (!raw.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSON body: ${msg}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Expected a JSON object body.");
  }
  return parsed as Record<string, unknown>;
}

/**
 * Authenticated Workflow REST API mounted at `/api/workflows`.
 * Business-agnostic: interacts only with `WorkflowEngine` and generic `RunsStore`.
 */
export function createWorkflowsApiRoute(deps: WorkflowsApiRouteDeps): Hono {
  const route = new Hono();
  const { workflowEngine, runsStore } = deps;

  route.get("/", (c) => {
    return c.json({
      ok: true,
      workflows: workflowEngine.listWorkflows(),
      queueDepth: workflowEngine.getQueueDepth(),
      activeCount: workflowEngine.getActiveCount(),
    });
  });

  route.get("/runs/:runId", (c) => {
    const runId = c.req.param("runId").trim();
    const snapshot = runsStore.getRunSnapshot(runId);
    if (!snapshot) {
      return c.json({ ok: false, error: `Run '${runId}' not found.` }, 404);
    }
    return c.json({
      ok: true,
      ...snapshot,
    });
  });

  route.post("/runs/:runId/cancel", async (c) => {
    const runId = c.req.param("runId").trim();
    const body = await parseOptionalJsonObject(await c.req.text());
    const reason =
      typeof body.reason === "string" && body.reason.trim()
        ? body.reason.trim()
        : "Cancelled via workflows API";

    const cancelled = runsStore.cancelRun(runId, { reason });
    const snapshot = runsStore.getRunSnapshot(runId);
    if (!snapshot && !cancelled) {
      return c.json({ ok: false, error: `Run '${runId}' not found.` }, 404);
    }

    return c.json({
      ok: true,
      runId,
      cancelled,
      status: snapshot?.run.status ?? "cancelled",
    });
  });

  route.get("/:id", (c) => {
    const id = c.req.param("id").trim();
    const workflow = workflowEngine.listWorkflows().find((w) => w.id === id);
    if (!workflow) {
      return c.json({ ok: false, error: `Workflow '${id}' not found.` }, 404);
    }
    const recentRuns = runsStore
      .listRuns(50)
      .filter((r) => r.workflowId === id)
      .slice(0, 20);
    return c.json({
      ok: true,
      workflow,
      recentRuns,
    });
  });

  route.post("/:id/trigger", async (c) => {
    const id = c.req.param("id").trim();
    const body = await parseOptionalJsonObject(await c.req.text());
    const params =
      body.params && typeof body.params === "object" && !Array.isArray(body.params)
        ? (body.params as Record<string, unknown>)
        : body;

    try {
      const result = workflowEngine.trigger({
        workflowId: id,
        params,
        triggerSource:
          typeof body.triggerSource === "string" && body.triggerSource.trim()
            ? body.triggerSource.trim()
            : "api",
        runId: typeof body.runId === "string" ? body.runId : undefined,
        parentRunId:
          typeof body.parentRunId === "string" ? body.parentRunId : null,
      });

      return c.json(
        {
          ok: true,
          runId: result.run.runId,
          workflowId: result.run.workflowId,
          status: result.run.status,
          queuePosition: result.queuePosition,
          workflowUrl: `/workflows?workflow=${encodeURIComponent(result.run.workflowId)}&run=${encodeURIComponent(result.run.runId)}`,
        },
        202,
      );
    } catch (err) {
      if (err instanceof WorkflowValidationError) {
        const status = err.message.includes("not found") ? 404 : 400;
        return c.json({ ok: false, error: err.message }, status);
      }
      throw err;
    }
  });

  return route;
}
