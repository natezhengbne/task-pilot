# TaskPilot

TaskPilot picks up where a vulnerability scanner leaves off. Given a report about an npm dependency, it answers two questions: **Which repository should fix it, and how do we know the fix worked?**

## From finding to pull request

1. **Find where the fix belongs.** Several apps may inherit the same vulnerable dependency from one internal library. TaskPilot uses the Wiz report, dependency paths in `package-lock.json`, and package ownership rules to plan one fix in that library rather than a separate patch for each app.
2. **Patch and verify.** TaskPilot prepares a workspace for the target repository, calls Copilot CLI to update the dependency, then checks the lockfile and runs project checks. If verification fails, it can retry within the configured attempt and credit limits.
3. **Leave the merge to maintainers.** The workflow can stop after planning or verification. The full workflow opens a draft pull request for a verified patch so a maintainer can review it.

By default, verification requires an npm v2/v3 `package-lock.json`. A package passes if it is absent from that lockfile or every installed copy meets the minimum fixed version (a prerelease is below the corresponding stable release). A missing or unsupported lockfile, or a version that cannot be compared for a package still present, is reported as `unverifiable` and does not qualify the patch for an automatic PR.

## Why separate orchestration from execution?

The workflow decides **when** each step runs; TaskPilot handles **how** it runs. The [Dagu](./workflows/dagu/wiz-remediation.yaml), [n8n](./workflows/n8n/wiz-remediation.workflow.json), and [Windmill](./workflows/windmill/f/taskpilot/wiz_remediation.flow/flow.yaml) workflows call the same HTTP API rather than each implementing dependency analysis, patching, and verification.

TaskPilot runs natively as a Bun + Hono service so it can use the host's `gh`, Copilot CLI, Git, and npm. It stores reports, plans, and verification results under `.runs/`, keyed by `runId`. Later steps can refer to the run and target repository instead of passing the whole report around.

## Shared workspaces: one active run per repository

TaskPilot reuses one checkout per target repository so later runs can reuse `node_modules`. **Wait until the current run finishes before preparing the same repository again**, even if the runs target different branches. Prepare resets the checkout and removes untracked files: a second run can erase the first run's uncommitted patch or leave it verifying the wrong branch.

The [Dagu workflow](./workflows/dagu/wiz-remediation.yaml) processes one repository at a time (`max_concurrent: 1`). With no queue override, [Dagu's default local queue](https://docs.dagu.sh/writing-workflows/queues#behavior-without-a-queue) also runs only one instance of that DAG at a time. This is not a TaskPilot lock: if another orchestrator or a direct API call uses the same workspace, serialize those runs too.

Treat TaskPilot's generated PR branches as automation-owned. Publishing uses `git push --force`, so a later run can overwrite commits added to the same remote branch, even when the runs are sequential. Keep manual follow-up commits on a separate branch.

## Run locally

On the machine where the CLI tools are configured, run `bun install`, then `bun run dev`. The API listens at `http://127.0.0.1:3456` by default. Use `/uploads` to upload a report and `/runs` to track progress and results.

Start the orchestrator separately using the [Compose configurations](./scripts). For Dagu, only Dagu runs in Docker. If it runs on another machine, bind TaskPilot to a reachable private address with `TASKPILOT_HOST`, set `TASKPILOT_API_URL` on Dagu, and configure the same `TASKPILOT_API_TOKEN` on both.
