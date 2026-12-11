import { describe, expect, test } from "bun:test";
import { RemediationStore } from "../../src/db/remediation-store.ts";
import { RunsStore, type RunSnapshot } from "../../src/db/runs-store.ts";
import type { RemediationPlan } from "../../src/domain/remediation-plan.ts";

function makePlan(
  targetRepo: string,
  severity: "CRITICAL" | "HIGH" = "HIGH",
): RemediationPlan {
  return {
    dedupKey: `remediate:${targetRepo}:pkg@1.0.0`,
    targetRepo,
    branch: "main",
    ownership: "owned-library",
    maxSeverity: severity,
    packageCount: 1,
    cveCount: 2,
    findingCount: 2,
    consumers: ["acme-org/web-app"],
    rootComponents: [targetRepo],
    packages: [],
    cves: ["CVE-2026-0001", "CVE-2026-0002"],
    cveDetails: [],
    findingIds: ["f-1", "f-2"],
  };
}

describe("db/runs-store (generic core)", () => {
  test("manages business-agnostic queued runs, steps, events, and server-restart interruption", () => {
    const store = new RunsStore(":memory:");
    try {
      const created = store.createRun({
        workflowId: "release-check",
        triggerSource: "ui",
        params: { env: "staging", dryRun: true },
        status: "queued",
      });
      expect(created.runId).toBe("run-1");
      expect(created.workflowId).toBe("release-check");
      expect(created.triggerSource).toBe("ui");
      expect(created.params).toEqual({ env: "staging", dryRun: true });
      expect(created.status).toBe("queued");
      expect(created.startedAt).toBeNull();
      expect(store.listQueuedRuns()).toHaveLength(1);

      store.markRunStarted(created.runId, "build");
      store.upsertStep(created.runId, {
        stepId: "build",
        seq: 0,
        name: "Build Artifacts",
        status: "running",
      });
      store.upsertStep(created.runId, {
        stepId: "build",
        status: "completed",
        output: { artifacts: 3 },
        durationMs: 420,
      });
      store.upsertStep(created.runId, {
        stepId: "deploy",
        seq: 1,
        name: "Deploy Staging",
        status: "running",
      });
      store.recordEvent(created.runId, {
        scope: "staging",
        stepId: "deploy",
        status: "info",
        message: "Uploading bundle",
      });
      store.updateSummary(created.runId, { artifacts: 3, env: "staging" });

      const midSnap = store.getRunSnapshot(created.runId)!;
      expect(midSnap.run.status).toBe("running");
      expect(midSnap.run.startedAt).not.toBeNull();
      expect(midSnap.run.summary).toEqual({ artifacts: 3, env: "staging" });
      expect(midSnap.steps).toHaveLength(2);
      expect(midSnap.steps[0]?.status).toBe("completed");
      expect(midSnap.steps[0]?.output).toEqual({ artifacts: 3 });
      expect(midSnap.steps[1]?.status).toBe("running");
      expect(midSnap.events).toHaveLength(1);
      expect(midSnap.events[0]?.scope).toBe("staging");

      const interrupted = store.interruptInFlightRuns("Interrupted by server restart");
      expect(interrupted).toEqual([created.runId]);

      const afterSnap = store.getRunSnapshot(created.runId)!;
      expect(afterSnap.run.status).toBe("failed");
      expect(afterSnap.run.error).toBe("Interrupted by server restart");
      expect(afterSnap.steps[0]?.status).toBe("completed");
      expect(afterSnap.steps[1]?.status).toBe("cancelled");
    } finally {
      store.close();
    }
  });

  test("allocateRunId generates sequential IDs, seeds from existing runs, and skips collisions", () => {
    const store = new RunsStore(":memory:");
    try {
      expect(store.allocateRunId()).toBe("run-1");
      expect(store.allocateRunId()).toBe("run-2");
      expect(store.allocateRunId()).toBe("run-3");

      // Manually insert run-4 so next allocation skips it
      store.ensureRun("run-4");
      expect(store.allocateRunId()).toBe("run-5");
    } finally {
      store.close();
    }

    // Seeding from existing numeric-suffixed runs in a legacy DB (e.g. n8n-7)
    const seeded = new RunsStore(":memory:");
    try {
      seeded.ensureRun("n8n-7");
      seeded.ensureRun("wmill-82c5b56a");
      expect(seeded.allocateRunId()).toBe("run-8");
      expect(seeded.allocateRunId()).toBe("run-9");
    } finally {
      seeded.close();
    }
  });
});

describe("db/remediation-store", () => {
  test("tracks a multi-repo run from ingest through plan, remediation stages, and auto-finalization", () => {
    const runsStore = new RunsStore(":memory:");
    const remediationStore = new RemediationStore(runsStore);
    try {
      const updates: RunSnapshot[] = [];
      const unsubscribe = runsStore.subscribe("n8n-42", (snap) => {
        updates.push(snap);
      });

      remediationStore.recordIngest("n8n-42", {
        source: "wiz-graphql",
        totalFindings: 6,
      });

      remediationStore.recordPlans("n8n-42", [
        makePlan("acme-org/lib-a", "CRITICAL"),
        makePlan("acme-org/lib-b", "HIGH"),
        makePlan("acme-org/lib-c", "HIGH"),
      ]);

      let snap = remediationStore.getDashboardRunSnapshot("n8n-42")!;
      expect(snap.run.status).toBe("running");
      expect(snap.run.totalFindings).toBe(6);
      expect(snap.run.totalRepos).toBe(3);
      expect(snap.run.completedRepos).toBe(0);
      expect(snap.repos).toHaveLength(3);
      expect(snap.repos.every((r) => r.status === "pending")).toBe(true);

      // Repo 1 succeeds through all stages
      remediationStore.updateRepo("n8n-42", "acme-org/lib-a", {
        status: "preparing",
        currentStep: "prepare",
      });
      remediationStore.updateRepo("n8n-42", "acme-org/lib-a", {
        status: "prepared",
        remediationBranch: "fix/vuln-lib-a",
        cacheHit: true,
        currentStep: "prepare",
      });
      remediationStore.updateRepo("n8n-42", "acme-org/lib-a", {
        status: "patching",
        attempt: 1,
        maxRetries: 3,
        creditsUsed: 3,
        creditBudget: 30,
        currentStep: "patch",
      });
      remediationStore.updateRepo("n8n-42", "acme-org/lib-a", {
        status: "completed",
        prUrl: "https://github.com/acme-org/lib-a/pull/10",
        dryRun: false,
        currentStep: "pr",
        autoFinalize: true,
      });

      snap = remediationStore.getDashboardRunSnapshot("n8n-42")!;
      expect(snap.run.status).toBe("running");
      expect(snap.run.completedRepos).toBe(1);

      // Repo 2 completes as dryRun
      remediationStore.updateRepo("n8n-42", "acme-org/lib-b", {
        status: "completed",
        dryRun: true,
        currentStep: "pr",
        autoFinalize: true,
      });

      // Repo 3 fails after exhausting retries -> all 3 repos terminal -> auto partial_failed
      remediationStore.markRepoFailed("n8n-42", "acme-org/lib-c", {
        reason: "Verification failed after 3 attempts",
        attempt: 3,
        creditsUsed: 9,
        creditBudget: 30,
      });

      snap = remediationStore.getDashboardRunSnapshot("n8n-42")!;
      expect(snap.run.status).toBe("partial_failed");
      expect(snap.run.completedRepos).toBe(2);
      expect(snap.run.failedRepos).toBe(1);
      expect(snap.run.finishedAt).not.toBeNull();
      expect(updates.length).toBeGreaterThanOrEqual(7);

      const libC = snap.repos.find((r) => r.targetRepo === "acme-org/lib-c");
      expect(libC?.status).toBe("failed");
      expect(libC?.lastError).toBe("Verification failed after 3 attempts");

      unsubscribe();
      expect(runsStore.listRuns(10)).toHaveLength(1);
    } finally {
      runsStore.close();
    }
  });

  test("finalizeRun handles Phase 1 runs with zero repos or explicit completion", () => {
    const runsStore = new RunsStore(":memory:");
    const remediationStore = new RemediationStore(runsStore);
    try {
      remediationStore.recordIngest("n8n-phase1", {
        source: "wiz-graphql",
        totalFindings: 2,
      });
      remediationStore.recordPlans("n8n-phase1", []);
      runsStore.finalizeRun("n8n-phase1", {
        message: "Phase 1 analysis complete",
      });

      const snap = remediationStore.getDashboardRunSnapshot("n8n-phase1")!;
      expect(snap.run.status).toBe("completed");
      expect(snap.run.currentStep).toBe("done");
      expect(snap.run.finishedAt).not.toBeNull();
      expect(snap.events.at(-1)?.message).toBe("Phase 1 analysis complete");
    } finally {
      runsStore.close();
    }
  });

  test("persists package/CVE details, computes listDashboardRuns, and emits to subscribeChanges", () => {
    const runsStore = new RunsStore(":memory:");
    const remediationStore = new RemediationStore(runsStore);
    try {
      const changedIds: string[] = [];
      const unsubscribeChanges = runsStore.subscribeChanges((runId) => {
        changedIds.push(runId);
      });

      const richPlan: RemediationPlan = {
        ...makePlan("acme-org/ux-utilities", "CRITICAL"),
        packageCount: 2,
        cveCount: 3,
        consumers: ["acme-org/web-app-bar"],
        rootComponents: ["@acme-org/ux-utilities"],
        packages: [
          {
            component: "shell-quote",
            version: "1.8.4",
            fixVersion: "1.11.0",
            filePath: "/package-lock.json",
            severity: "CRITICAL",
            upgradeKind: "minor",
            strategy: "upgrade_upstream",
            attributionSource: "lockfile",
            paths: [],
            consumers: ["acme-org/web-app-bar"],
            rootComponents: ["@acme-org/ux-utilities"],
            cves: ["CVE-2026-102422", "CVE-2026-13311"],
            cveDetails: [
              { name: "CVE-2026-102422", severity: "CRITICAL" },
              { name: "CVE-2026-13311", severity: "HIGH" },
            ],
            findingIds: ["f-1", "f-2"],
          },
          {
            component: "adm-zip",
            version: "0.5.10",
            fixVersion: "0.6.1",
            filePath: "/package-lock.json",
            severity: "HIGH",
            upgradeKind: "minor",
            strategy: "upgrade_upstream",
            attributionSource: "lockfile",
            paths: [],
            consumers: ["acme-org/web-app-bar"],
            rootComponents: ["@acme-org/ux-utilities"],
            cves: ["CVE-2026-102282"],
            cveDetails: [{ name: "CVE-2026-102282", severity: "HIGH" }],
            findingIds: ["f-3"],
          },
        ],
      };

      remediationStore.recordIngest("n8n-rich", {
        source: "wiz-graphql",
        totalFindings: 3,
      });
      remediationStore.recordPlans("n8n-rich", [richPlan]);
      remediationStore.updateRepo("n8n-rich", "acme-org/ux-utilities", {
        status: "patching",
        currentStep: "patch",
      });

      const snap = remediationStore.getDashboardRunSnapshot("n8n-rich")!;
      expect(snap.run.workflowId).toBe("wiz-remediation");
      expect(snap.repos[0]?.consumers).toEqual(["acme-org/web-app-bar"]);
      expect(snap.repos[0]?.rootComponents).toEqual(["@acme-org/ux-utilities"]);
      expect(snap.repos[0]?.packages).toHaveLength(2);
      expect(snap.repos[0]?.packages[0]?.component).toBe("shell-quote");
      expect(snap.repos[0]?.packages[0]?.fixVersion).toBe("1.11.0");
      expect(snap.repos[0]?.packages[0]?.cveDetails).toEqual([
        { name: "CVE-2026-102422", severity: "CRITICAL" },
        { name: "CVE-2026-13311", severity: "HIGH" },
      ]);

      const summaries = remediationStore.listDashboardRuns(10);
      expect(summaries).toHaveLength(1);
      expect(summaries[0]?.activeRepos).toBe(1);
      expect(summaries[0]?.totalPackages).toBe(2);
      expect(summaries[0]?.severityCounts).toEqual({ CRITICAL: 1, HIGH: 2 });
      expect(summaries[0]?.activeTargets[0]?.targetRepo).toBe("acme-org/ux-utilities");
      expect(summaries[0]?.activeTargets[0]?.packagesPreview).toEqual([
        "shell-quote",
        "adm-zip",
      ]);
      expect(summaries[0]?.repos).toHaveLength(1);
      expect(summaries[0]?.repos[0]?.targetRepo).toBe("acme-org/ux-utilities");
      expect(summaries[0]?.repos[0]?.packages).toHaveLength(2);
      expect(summaries[0]?.repos[0]?.packages[0]?.fixVersion).toBe("1.11.0");
      expect(summaries[0]?.repos[0]?.packages[0]?.cveDetails[0]).toEqual({
        name: "CVE-2026-102422",
        severity: "CRITICAL",
      });

      expect(changedIds.length).toBeGreaterThanOrEqual(3);
      unsubscribeChanges();
    } finally {
      runsStore.close();
    }
  });

  test("cancelRun stops a running run, marks non-terminal repos cancelled, and zeroes activeRepos", () => {
    const runsStore = new RunsStore(":memory:");
    const remediationStore = new RemediationStore(runsStore);
    try {
      remediationStore.recordIngest("n8n-14", { source: "wiz-graphql", totalFindings: 5 });
      remediationStore.recordPlans("n8n-14", [
        makePlan("acme-org/repo-a", "CRITICAL"),
        makePlan("acme-org/repo-b", "HIGH"),
        makePlan("acme-org/repo-c", "HIGH"),
      ]);
      remediationStore.updateRepo("n8n-14", "acme-org/repo-a", {
        status: "patching",
        currentStep: "patch",
      });
      remediationStore.updateRepo("n8n-14", "acme-org/repo-b", {
        status: "prepared",
        currentStep: "prepare",
      });
      remediationStore.markRepoFailed("n8n-14", "acme-org/repo-c", {
        reason: "Prepare failed",
        autoFinalize: false,
      });

      // Only repo-a (patching) should be active, not repo-b (prepared)
      const before = remediationStore.listDashboardRuns(10)[0]!;
      expect(before.activeRepos).toBe(1);
      expect(before.pendingRepos).toBe(1);
      expect(before.failedRepos).toBe(1);

      const ok = runsStore.cancelRun("n8n-14", { reason: "Stopped in n8n" });
      expect(ok).toBe(true);

      const snap = remediationStore.getDashboardRunSnapshot("n8n-14")!;
      expect(snap.run.status).toBe("cancelled");
      expect(snap.run.finishedAt).not.toBeNull();
      expect(snap.repos.find((r) => r.targetRepo === "acme-org/repo-a")?.status).toBe("cancelled");
      expect(snap.repos.find((r) => r.targetRepo === "acme-org/repo-b")?.status).toBe("cancelled");
      expect(snap.repos.find((r) => r.targetRepo === "acme-org/repo-c")?.status).toBe("failed");

      const after = remediationStore.listDashboardRuns(10)[0]!;
      expect(after.activeRepos).toBe(0);
    } finally {
      runsStore.close();
    }
  });

  test("reapStaleRuns finalizes inactive orphaned runs while sparing actively tracked runs", () => {
    const runsStore = new RunsStore(":memory:");
    const remediationStore = new RemediationStore(runsStore);
    try {
      remediationStore.recordIngest("n8n-stale", { source: "wiz-graphql", totalFindings: 2 });
      remediationStore.recordPlans("n8n-stale", [
        makePlan("acme-org/repo-1", "CRITICAL"),
        makePlan("acme-org/repo-2", "HIGH"),
      ]);
      remediationStore.updateRepo("n8n-stale", "acme-org/repo-1", {
        status: "patching",
        currentStep: "patch",
      });
      remediationStore.markRepoFailed("n8n-stale", "acme-org/repo-2", {
        reason: "Failed earlier",
        autoFinalize: false,
      });

      remediationStore.recordIngest("n8n-busy", { source: "wiz-graphql", totalFindings: 1 });
      remediationStore.recordPlans("n8n-busy", [makePlan("acme-org/repo-busy", "HIGH")]);
      remediationStore.updateRepo("n8n-busy", "acme-org/repo-busy", {
        status: "patching",
        currentStep: "patch",
      });

      const releaseBusy = runsStore.trackRunActivity("n8n-busy");
      try {
        // Simulate 10 minutes later with 5 minute stale timeout
        const futureNow = Date.now() + 10 * 60_000;
        const reaped = runsStore.reapStaleRuns(5 * 60_000, undefined, futureNow);
        expect(reaped).toEqual(["n8n-stale"]);

        const staleSnap = remediationStore.getDashboardRunSnapshot("n8n-stale")!;
        expect(staleSnap.run.status).toBe("failed");
        expect(staleSnap.run.finishedAt).not.toBeNull();
        expect(staleSnap.repos.find((r) => r.targetRepo === "acme-org/repo-1")?.status).toBe("cancelled");

        const busySnap = remediationStore.getDashboardRunSnapshot("n8n-busy")!;
        expect(busySnap.run.status).toBe("running");
      } finally {
        releaseBusy();
      }
    } finally {
      runsStore.close();
    }
  });

  test("tracks multiple monorepo subdirectory plans independently without overwriting each other", () => {
    const runsStore = new RunsStore(":memory:");
    const remediationStore = new RemediationStore(runsStore);
    try {
      const rootNpmPlan: RemediationPlan = {
        ...makePlan("acme-org/demo-monorepo", "HIGH"),
        ecosystem: "npm",
        manifestDir: "",
      };
      const goSubPlan: RemediationPlan = {
        ...makePlan("acme-org/demo-monorepo", "HIGH"),
        ecosystem: "go",
        manifestDir: "services/mock-api",
      };

      remediationStore.recordPlans("monorepo-1", [rootNpmPlan, goSubPlan]);
      remediationStore.updateRepo("monorepo-1", "acme-org/demo-monorepo", {
        plan: goSubPlan,
        status: "completed",
        prUrl: "https://github.com/acme-org/demo-monorepo/pull/99",
        currentStep: "pr",
      });

      const snap = remediationStore.getDashboardRunSnapshot("monorepo-1")!;
      expect(snap.repos).toHaveLength(2);
      const rootRow = snap.repos.find(
        (r) => r.targetRepo === "acme-org/demo-monorepo",
      );
      const subRow = snap.repos.find(
        (r) => r.targetRepo === "acme-org/demo-monorepo (services/mock-api)",
      );
      expect(rootRow?.status).toBe("pending");
      expect(rootRow?.prUrl).toBeNull();
      expect(subRow?.status).toBe("completed");
      expect(subRow?.prUrl).toBe("https://github.com/acme-org/demo-monorepo/pull/99");
    } finally {
      runsStore.close();
    }
  });
});
