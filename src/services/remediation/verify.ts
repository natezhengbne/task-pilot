import { existsSync } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { formatPlanArtifactSlug, resolvePlanManifest } from "../../domain/manifest.ts";
import {
  buildConsumerFallbackPlans,
  type RemediationPlan,
} from "../../domain/remediation-plan.ts";
import {
  inferImpactScope,
  parseStructuredRemediationOutput,
  type DownstreamVerificationResult,
  type ImpactScope,
  type LockfilePackageVerification,
  type RemediationCommandResult,
  type RemediationNextAction,
  type RemediationOutcomeStatus,
  type RemediationVerificationResult,
  type StructuredRemediationOutput,
} from "../../domain/remediation.ts";
import { checkPackageSatisfiedInGoMod, parseGoMod } from "../go/gomod.ts";
import { checkPackageSatisfiedInLockfile, indexLockfilePackageVersions } from "../npm/lockfile.ts";
import { runCommand } from "../../shared/exec.ts";
import { loadDefaultOwnershipRules } from "../../shared/ownership-config.ts";
import { ensureRunDir, saveRunArtifact } from "../../shared/runs.ts";
import { getCopilotBinary, getDefaultCopilotModel } from "./copilot.ts";
import {
  getWorkspaceGitChanges,
  inspectGoModule,
  inspectPackageScripts,
  type CommandRunner,
} from "./workspace.ts";

export interface VerifyRemediationInput {
  runId: string;
  workspacePath: string;
  plan: RemediationPlan;
  commands?: string[];
  requireChanges?: boolean;
  verifyLockfile?: boolean;
  /**
   * When true for npm workspaces with a `package-lock.json`, runs `npm ci --no-audit --no-fund`
   * before verification commands if `node_modules/.package-lock.json` is missing, ensuring
   * every tarball in the lockfile is actually fetched against the active registry.
   */
  ensureDepsInstalled?: boolean;
  verifyDownstream?: boolean;
  downstreamRepos?: string[];
  copilotOutput?: string | null;
  copilotStructuredOutput?: StructuredRemediationOutput | null;
  commandTimeoutMs?: number;
  persist?: boolean;
}

function shellCommand(command: string): string[] {
  return process.platform === "win32"
    ? ["cmd", "/c", command]
    : ["sh", "-c", command];
}

function tail(text: string, maxChars = 2000): string {
  const trimmed = text.trim();
  if (trimmed.length <= maxChars) return trimmed;
  return `...${trimmed.slice(-maxChars)}`;
}

/**
 * Inspects a workspace's `package-lock.json` to confirm that every vulnerable
 * package in the plan is either removed or resolved to `>= fixVersion`.
 */
export function verifyLockfileContent(
  lockfileText: string | null,
  plan: RemediationPlan,
): LockfilePackageVerification[] {
  const index = lockfileText === null ? null : indexLockfilePackageVersions(lockfileText);
  return plan.packages.map((pkg) => {
    const expectedFixVersion = pkg.fixVersion?.trim() || null;
    if (!index) {
      return {
        component: pkg.component,
        expectedFixVersion,
        resolvedVersions: [],
        status: "unverifiable",
        satisfied: false,
        note: lockfileText === null
          ? "Missing package-lock.json."
          : "Invalid or unsupported package-lock.json; expected an npm v2/v3 lockfile with a packages map.",
      };
    }
    return {
      component: pkg.component,
      expectedFixVersion,
      ...checkPackageSatisfiedInLockfile(index, pkg.component, expectedFixVersion),
    };
  });
}

/**
 * Inspects a Go module's `go.mod` to confirm that every vulnerable module in the
 * plan is either removed or resolved to `>= fixVersion`.
 */
export function verifyGoModContent(
  goModText: string | null,
  plan: RemediationPlan,
): LockfilePackageVerification[] {
  const doc = goModText === null ? null : parseGoMod(goModText);
  return plan.packages.map((pkg) => {
    const expectedFixVersion = pkg.fixVersion?.trim() || null;
    if (!doc) {
      return {
        component: pkg.component,
        expectedFixVersion,
        resolvedVersions: [],
        status: "unverifiable",
        satisfied: false,
        note: goModText === null
          ? "Missing go.mod."
          : "Invalid or unsupported go.mod; missing `module` directive.",
      };
    }
    return {
      component: pkg.component,
      expectedFixVersion,
      ...checkPackageSatisfiedInGoMod(doc, pkg.component, expectedFixVersion),
    };
  });
}

function stripAnsi(text: string): string {
  return text.replace(/\x1b\[[0-9;]*m/g, "");
}

/**
 * Detects silent bundler/compiler failures where a build wrapper (e.g. a custom
 * webpack JS API script) prints compilation errors but still exits with code 0.
 */
export function detectSilentCommandFailure(
  stdout: string,
  stderr: string,
): string | null {
  const combined = stripAnsi(`${stdout}\n${stderr}`);
  const webpackErrMatch = combined.match(/compiled with ([1-9]\d*) errors?\b/i);
  if (webpackErrMatch) {
    return `Bundler reported ${webpackErrMatch[1]} compilation error(s) despite exit code 0.`;
  }
  return null;
}

const SUSPICIOUS_ZERO_EXIT_RE =
  /(?:^|\n)\s*(?:ERROR in |Build failed|Compilation failed|SyntaxError:|TypeError:|ReferenceError:|FAIL\s+\S+|.*error TS\d{4}:|UnhandledPromiseRejection)/m;

export function hasSuspiciousZeroExitOutput(
  stdout: string,
  stderr: string,
): boolean {
  const combined = stripAnsi(`${stdout}\n${stderr}`);
  if (!SUSPICIOUS_ZERO_EXIT_RE.test(combined)) {
    return false;
  }
  // Jest unit tests frequently assert on expected console.error/TypeError logs
  // while reporting all suites passed cleanly.
  if (
    /Test Suites:\s+\d+\s+passed,\s+\d+\s+total/i.test(combined) &&
    !/Test Suites:.*\d+\s+failed/i.test(combined)
  ) {
    return false;
  }
  return true;
}

async function reviewSilentFailureWithAi(
  command: string,
  stdout: string,
  stderr: string,
  cwd: string,
  exec: CommandRunner,
): Promise<string | null> {
  const combined = stripAnsi(`${stdout}\n${stderr}`).trim();
  const excerpt = combined.length > 4000 ? combined.slice(-4000) : combined;
  const prompt = [
    `Command \`${command}\` exited with code 0, but its output contains error-like lines.`,
    "Determine whether the command actually suffered a silent build/compile/test failure (true) or succeeded normally with harmless warnings/expected test logs (false).",
    `Output tail:\n\`\`\`\n${excerpt}\n\`\`\``,
    'Return ONLY a JSON object: {"failed": true|false, "reason": "short explanation"}',
  ].join("\n\n");

  try {
    const res = await exec(
      [
        getCopilotBinary(),
        "--model",
        getDefaultCopilotModel(),
        "-p",
        prompt,
        "-s",
        "--no-custom-instructions",
      ],
      { cwd, timeoutMs: 30_000 },
    );
    if (res.exitCode !== 0 || res.timedOut) return null;
    const match =
      res.stdout.match(/```json\s*([\s\S]*?)```/i) ??
      res.stdout.match(/(\{[\s\S]*\})/);
    if (!match?.[1]) return null;
    const parsed = JSON.parse(match[1]) as { failed?: unknown; reason?: unknown };
    if (parsed.failed === true) {
      const reason =
        typeof parsed.reason === "string" && parsed.reason.trim()
          ? parsed.reason.trim()
          : "AI review detected silent build/test failure despite exit code 0.";
      return `AI silent-failure review: ${reason}`;
    }
    return null;
  } catch {
    return null;
  }
}

async function execShellStep(
  command: string,
  cwd: string,
  timeoutMs: number,
  exec: CommandRunner,
): Promise<RemediationCommandResult> {
  const start = performance.now();
  const res = await exec(shellCommand(command), { cwd, timeoutMs });
  const durationMs = Math.round(performance.now() - start);
  let silentFailure =
    !res.timedOut && res.exitCode === 0
      ? detectSilentCommandFailure(res.stdout, res.stderr)
      : null;
  if (
    !silentFailure &&
    !res.timedOut &&
    res.exitCode === 0 &&
    hasSuspiciousZeroExitOutput(res.stdout, res.stderr)
  ) {
    silentFailure = await reviewSilentFailureWithAi(
      command,
      res.stdout,
      res.stderr,
      cwd,
      exec,
    );
  }
  const passed = !res.timedOut && res.exitCode === 0 && !silentFailure;
  const rawStderrTail = tail(res.stderr);
  const stderrTail = silentFailure
    ? rawStderrTail
      ? `[silent-failure] ${silentFailure}\n${rawStderrTail}`
      : `[silent-failure] ${silentFailure}`
    : rawStderrTail;
  return {
    command,
    cwd,
    exitCode: res.exitCode,
    passed,
    timedOut: res.timedOut,
    durationMs,
    stdoutTail: tail(res.stdout),
    stderrTail,
  };
}

async function runDownstreamVerification(
  input: VerifyRemediationInput,
  exec: CommandRunner,
): Promise<DownstreamVerificationResult[]> {
  const targetLower = input.plan.targetRepo.toLowerCase();
  const consumers = (
    input.downstreamRepos && input.downstreamRepos.length > 0
      ? input.downstreamRepos
      : input.plan.consumers
  ).filter((c) => c.toLowerCase() !== targetLower);

  if (consumers.length === 0) return [];

  const timeoutMs = input.commandTimeoutMs ?? 180_000;
  const packRes = await execShellStep("npm pack --silent", input.workspacePath, timeoutMs, exec);
  const tarballName = packRes.stdoutTail.split(/\r?\n/).filter(Boolean).pop()?.trim();

  if (!packRes.passed || !tarballName) {
    return consumers.map((consumerRepo) => ({
      consumerRepo,
      branch: input.plan.branch || "main",
      workspacePath: "",
      passed: false,
      commands: [packRes],
      error: `Failed to pack upstream candidate tarball: ${packRes.stderrTail || packRes.stdoutTail || "unknown error"}`,
    }));
  }

  const tarballPath = join(input.workspacePath, tarballName);
  const runDir = await ensureRunDir(input.runId);
  const workspacesRoot = join(runDir, "workspaces");
  await mkdir(workspacesRoot, { recursive: true });

  const results: DownstreamVerificationResult[] = [];
  for (const consumerRepo of consumers) {
    const branch = input.plan.branch || "main";
    const slug = consumerRepo.replace(/[^a-zA-Z0-9._-]+/g, "__");
    const consumerDir = join(workspacesRoot, `downstream-${slug}`);
    if (existsSync(consumerDir)) {
      await rm(consumerDir, { recursive: true, force: true });
    }

    const cloneRes = await exec(
      [
        "gh",
        "repo",
        "clone",
        consumerRepo,
        consumerDir,
        "--",
        "--branch",
        branch,
        "--single-branch",
      ],
      { timeoutMs: 120_000 },
    );

    if (cloneRes.exitCode !== 0 || cloneRes.timedOut) {
      results.push({
        consumerRepo,
        branch,
        workspacePath: consumerDir,
        passed: false,
        commands: [],
        error: `Failed to clone downstream consumer ${consumerRepo}: ${tail(cloneRes.stderr || cloneRes.stdout)}`,
      });
      continue;
    }

    const commands: RemediationCommandResult[] = [];
    const installStep = await execShellStep(
      `npm install --no-audit --no-fund "${tarballPath}"`,
      consumerDir,
      timeoutMs,
      exec,
    );
    commands.push(installStep);

    let allPassed = installStep.passed;
    if (allPassed) {
      const pkgInfo = await inspectPackageScripts(consumerDir);
      for (const cmd of pkgInfo.recommendedVerifyCommands) {
        const step = await execShellStep(cmd, consumerDir, timeoutMs, exec);
        commands.push(step);
        if (!step.passed) {
          allPassed = false;
          break;
        }
      }
    }

    const failedCmd = commands.find((c) => !c.passed);
    results.push({
      consumerRepo,
      branch,
      workspacePath: consumerDir,
      passed: allPassed,
      commands,
      ...(failedCmd
        ? {
            error: `Command '${failedCmd.command}' failed (exit ${failedCmd.exitCode}): ${failedCmd.stderrTail || failedCmd.stdoutTail}`,
          }
        : {}),
    });
  }

  return results;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stableStringMapEquals(a: unknown, b: unknown): boolean {
  const mapA = isRecord(a) ? a : {};
  const mapB = isRecord(b) ? b : {};
  const keysA = Object.keys(mapA).sort();
  const keysB = Object.keys(mapB).sort();
  if (keysA.length !== keysB.length) return false;
  for (let i = 0; i < keysA.length; i += 1) {
    const k = keysA[i]!;
    if (k !== keysB[i]) return false;
    if (mapA[k] !== mapB[k]) return false;
  }
  return true;
}

function collectOverrideTargets(
  overrides: unknown,
  out = new Map<string, string>(),
): Map<string, string> {
  if (!isRecord(overrides)) return out;
  for (const [rawKey, value] of Object.entries(overrides)) {
    // Strip optional version specifier in npm override keys, e.g. "shell-quote@1.8.4" -> "shell-quote"
    const key = rawKey.startsWith("@")
      ? rawKey.replace(/^(@[^/]+\/[^@]+)@.+$/, "$1")
      : rawKey.replace(/^([^@]+)@.+$/, "$1");
    if (typeof value === "string") {
      const prev = out.get(key);
      out.set(key, prev ? `${prev}|${value}` : value);
    } else if (isRecord(value)) {
      collectOverrideTargets(value, out);
    }
  }
  return out;
}

function hasPackageInRuntimeDeps(
  pkg: Record<string, unknown>,
  pkgName: string,
): boolean {
  for (const field of [
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
  ] as const) {
    const map = pkg[field];
    if (isRecord(map) && typeof map[pkgName] === "string") {
      return true;
    }
  }
  return false;
}

export interface OwnedLibraryChangeEvaluation {
  downstreamEffective: boolean;
  reason: string | null;
}

/**
 * Evaluates whether `package.json` changes in an `owned-library` repo will
 * propagate cleanly to downstream consumers. Returns `downstreamEffective: false` if:
 * 1. A transitive target vulnerable package was newly added directly into runtime
 *    dependencies (phantom direct dependency injection), OR
 * 2. Runtime dependency maps (`dependencies`, `optionalDependencies`, `peerDependencies`)
 *    were untouched (e.g. patched only via npm `overrides`, `devDependencies`, or lockfile).
 */
export function evaluateOwnedLibraryPackageJsonChange(
  basePkgText: string | null,
  currentPkgText: string | null,
  plan: RemediationPlan,
  impactScope?: ImpactScope,
): OwnedLibraryChangeEvaluation {
  const scope = impactScope ?? inferImpactScope(plan);
  if (plan.ownership !== "owned-library" || scope !== "PUBLISHED_RUNTIME") {
    return { downstreamEffective: true, reason: null };
  }
  if (!basePkgText?.trim() || !currentPkgText?.trim()) {
    return { downstreamEffective: true, reason: null };
  }

  let basePkg: Record<string, unknown>;
  let currentPkg: Record<string, unknown>;
  try {
    const parsedBase = JSON.parse(basePkgText) as unknown;
    const parsedCurrent = JSON.parse(currentPkgText) as unknown;
    if (!isRecord(parsedBase) || !isRecord(parsedCurrent)) {
      return { downstreamEffective: true, reason: null };
    }
    basePkg = parsedBase;
    currentPkg = parsedCurrent;
  } catch {
    return { downstreamEffective: true, reason: null };
  }

  const newlyAddedTargetRuntimeDeps = plan.packages
    .map((p) => p.component)
    .filter(
      (pkgName) =>
        !hasPackageInRuntimeDeps(basePkg, pkgName) &&
        hasPackageInRuntimeDeps(currentPkg, pkgName),
    );

  if (newlyAddedTargetRuntimeDeps.length > 0) {
    const list = newlyAddedTargetRuntimeDeps.map((p) => `\`${p}\``).join(", ");
    return {
      downstreamEffective: false,
      reason: `Owned-library patch added transitive vulnerable package(s) ${list} directly into runtime dependencies instead of upgrading or removing the parent dependency; this pollutes the library's dependency contract and does not reliably fix downstream consumer lockfiles.`,
    };
  }

  const runtimeDepsUnchanged =
    stableStringMapEquals(basePkg.dependencies, currentPkg.dependencies) &&
    stableStringMapEquals(basePkg.optionalDependencies, currentPkg.optionalDependencies) &&
    stableStringMapEquals(basePkg.peerDependencies, currentPkg.peerDependencies);

  if (!runtimeDepsUnchanged) {
    return { downstreamEffective: true, reason: null };
  }

  const baseOverrides = collectOverrideTargets(basePkg.overrides);
  const currentOverrides = collectOverrideTargets(currentPkg.overrides);
  const targetOverridesChanged = plan.packages
    .map((p) => p.component)
    .filter((pkgName) => {
      const cur = currentOverrides.get(pkgName);
      return cur !== undefined && cur !== baseOverrides.get(pkgName);
    });

  if (targetOverridesChanged.length > 0) {
    const list = targetOverridesChanged.map((p) => `\`${p}\``).join(", ");
    return {
      downstreamEffective: false,
      reason: `Owned-library patch only added/updated npm \`overrides\` for ${list} without changing \`dependencies\`; npm \`overrides\` do not propagate to downstream consumers.`,
    };
  }

  return {
    downstreamEffective: false,
    reason:
      "Owned-library patch did not modify `dependencies`, `optionalDependencies`, or `peerDependencies`; changes outside runtime dependencies (such as `overrides`, `devDependencies`, or `package-lock.json`) do not propagate to downstream consumers.",
  };
}

const CLEAN_ABORT_SKIP_COMMANDS_STATUSES = new Set<RemediationOutcomeStatus>([
  "REGISTRY_BLOCKED_UNRELATED",
  "ENVIRONMENT_BLOCKED",
  "NO_UPSTREAM_FIX_AVAILABLE",
  "MANUAL_REVIEW_REQUIRED",
  "RANGE_ALREADY_SATISFIED",
]);

const STOP_BLOCKED_STATUSES = new Set<RemediationOutcomeStatus>([
  "REGISTRY_BLOCKED_UNRELATED",
  "ENVIRONMENT_BLOCKED",
  "NO_UPSTREAM_FIX_AVAILABLE",
  "MANUAL_REVIEW_REQUIRED",
]);

/**
 * Verifies a remediation workspace:
 * 1. Confirms git changes exist.
 * 2. Confirms `package-lock.json` resolves vulnerable packages to `>= fixVersion`.
 * 3. Executes repository verification commands (typecheck/build/test), unless
 *    Copilot cleanly aborted with no workspace changes (e.g. `REGISTRY_BLOCKED_UNRELATED`).
 * 4. Optionally validates downstream consumer repos against a packed candidate tarball.
 */
export async function verifyRemediationWorkspace(
  input: VerifyRemediationInput,
  exec: CommandRunner = runCommand,
): Promise<RemediationVerificationResult & { artifacts?: { verificationPath: string } }> {
  if (!existsSync(input.workspacePath)) {
    throw new Error(`Workspace path does not exist: ${input.workspacePath}`);
  }

  const requireChanges = input.requireChanges ?? true;
  const verifyLockfile = input.verifyLockfile ?? true;
  const verifyDownstream = input.verifyDownstream ?? false;
  const timeoutMs = input.commandTimeoutMs ?? 180_000;
  const persist = input.persist ?? true;

  const structuredOutput: StructuredRemediationOutput | null =
    input.copilotStructuredOutput ??
    (typeof input.copilotOutput === "string" && input.copilotOutput.trim()
      ? parseStructuredRemediationOutput(input.copilotOutput)
      : null);
  const copilotStatus: RemediationOutcomeStatus | null =
    structuredOutput?.status ?? null;
  const copilotReason: string | null =
    typeof structuredOutput?.reason === "string" && structuredOutput.reason.trim()
      ? structuredOutput.reason.trim()
      : null;

  const gitChanges = await getWorkspaceGitChanges(input.workspacePath, exec);
  const failures: string[] = [];

  const isCopilotBlockedAbort =
    copilotStatus !== null && CLEAN_ABORT_SKIP_COMMANDS_STATUSES.has(copilotStatus);
  if (isCopilotBlockedAbort) {
    failures.push(
      copilotReason
        ? `[${copilotStatus}] ${copilotReason}`
        : `[${copilotStatus}] Copilot reported a non-remediable status.`,
    );
  }

  if (requireChanges && !gitChanges.hasChanges) {
    failures.push("No git file changes were detected in the workspace after patch.");
  }

  const manifest = resolvePlanManifest(input.plan);
  const manifestWorkDir = manifest.manifestDir
    ? join(input.workspacePath, manifest.manifestDir)
    : input.workspacePath;
  const packageJsonRelPath = manifest.manifestDir
    ? `${manifest.manifestDir}/package.json`
    : "package.json";

  const impactScope = inferImpactScope(input.plan);
  let downstreamEffective = true;
  let ownedLibraryIneffectiveReason: string | null = null;
  const packageJsonPath = join(manifestWorkDir, "package.json");
  if (
    manifest.ecosystem === "npm" &&
    input.plan.ownership === "owned-library" &&
    impactScope === "PUBLISHED_RUNTIME" &&
    gitChanges.hasChanges
  ) {
    if (!gitChanges.changedFiles.includes(packageJsonRelPath)) {
      downstreamEffective = false;
      ownedLibraryIneffectiveReason =
        "Owned-library patch did not modify `package.json`; lockfile-only changes do not propagate to downstream consumers.";
      failures.push(ownedLibraryIneffectiveReason);
    } else if (existsSync(packageJsonPath)) {
      const basePkgRes = await exec(["git", "show", `HEAD:${packageJsonRelPath}`], {
        cwd: input.workspacePath,
        timeoutMs: 10_000,
      });
      const basePkgText = basePkgRes.exitCode === 0 ? basePkgRes.stdout : null;
      const currentPkgText = await Bun.file(packageJsonPath).text();
      const evalRes = evaluateOwnedLibraryPackageJsonChange(
        basePkgText,
        currentPkgText,
        input.plan,
        impactScope,
      );
      downstreamEffective = evalRes.downstreamEffective;
      ownedLibraryIneffectiveReason = evalRes.reason;
      if (!downstreamEffective && ownedLibraryIneffectiveReason) {
        failures.push(ownedLibraryIneffectiveReason);
      }
    }
  }

  let lockfileChecks: LockfilePackageVerification[] = [];
  let lockfileStatus: RemediationVerificationResult["lockfileStatus"] = "skipped";
  if (verifyLockfile) {
    if (manifest.ecosystem === "go") {
      const goModFile = Bun.file(join(manifestWorkDir, "go.mod"));
      const goModText = await goModFile.exists() ? await goModFile.text() : null;
      lockfileChecks = verifyGoModContent(goModText, input.plan);
    } else if (manifest.ecosystem === "npm") {
      const lockfile = Bun.file(join(manifestWorkDir, "package-lock.json"));
      const lockText = await lockfile.exists() ? await lockfile.text() : null;
      lockfileChecks = verifyLockfileContent(lockText, input.plan);
    } else {
      lockfileChecks = input.plan.packages.map((pkg) => ({
        component: pkg.component,
        expectedFixVersion: pkg.fixVersion?.trim() || null,
        resolvedVersions: [],
        status: "unverifiable",
        satisfied: false,
        note: `Unsupported manifest "${manifest.filePath || "(unknown)"}"; automated verification supports package-lock.json and go.mod only.`,
      }));
    }
    lockfileStatus = "passed";
    if (lockfileChecks.length === 0) {
      lockfileStatus = "unverifiable";
      failures.push("Lockfile check unverifiable: the plan contains no target packages.");
    }
    for (const check of lockfileChecks) {
      if (!check.satisfied) {
        if (lockfileStatus !== "failed") lockfileStatus = check.status;
        failures.push(`Lockfile check ${check.status} for ${check.component}: ${check.note}`);
      }
    }
  }

  const shouldShortCircuitCommands = isCopilotBlockedAbort;

  const commandResults: RemediationCommandResult[] = [];
  if (shouldShortCircuitCommands) {
    process.stderr.write(
      `[verify] skipping repository commands for ${input.plan.targetRepo} (copilotStatus=${copilotStatus}, hasGitChanges=${gitChanges.hasChanges})\n`,
    );
  } else {
    const pkgInfo =
      manifest.ecosystem === "go"
        ? await inspectGoModule(manifestWorkDir)
        : manifest.ecosystem === "npm"
          ? await inspectPackageScripts(manifestWorkDir)
          : {
              packageName: null,
              detectedScripts: [],
              recommendedVerifyCommands: [],
            };
    const baseCommands =
      input.commands !== undefined ? input.commands : pkgInfo.recommendedVerifyCommands;
    const needsCleanInstall =
      Boolean(input.ensureDepsInstalled) &&
      manifest.ecosystem === "npm" &&
      existsSync(join(manifestWorkDir, "package-lock.json")) &&
      !existsSync(join(manifestWorkDir, "node_modules", ".package-lock.json"));
    const commandsToRun = needsCleanInstall
      ? ["npm ci --no-audit --no-fund", ...baseCommands]
      : baseCommands;

    for (const cmd of commandsToRun) {
      const trimmed = cmd.trim();
      if (!trimmed) continue;
      process.stderr.write(
        `[verify] --> ${input.plan.targetRepo}${manifest.manifestDir ? ` (${manifest.manifestDir})` : ""}: ${trimmed}\n`,
      );
      const step = await execShellStep(trimmed, manifestWorkDir, timeoutMs, exec);
      commandResults.push(step);
      process.stderr.write(
        `[verify] <-- ${input.plan.targetRepo}: ${trimmed} exit=${step.exitCode} (${step.durationMs}ms)\n`,
      );
      if (!step.passed) {
        const detail =
          step.exitCode === 0 && !step.timedOut
            ? "exit 0, silent build/compilation error"
            : `exit ${step.exitCode}${step.timedOut ? ", timed out" : ""}`;
        const cleanStderr = stripAnsi(step.stderrTail).trim();
        const cleanStdout = stripAnsi(step.stdoutTail).trim();
        const outputParts: string[] = [];
        if (cleanStderr) outputParts.push(cleanStderr);
        if (cleanStdout && cleanStdout !== cleanStderr) {
          outputParts.push(cleanStderr ? `--- stdout ---\n${cleanStdout}` : cleanStdout);
        }
        failures.push(
          `Command '${trimmed}' failed (${detail}):\n${outputParts.join("\n")}`,
        );
        break;
      }
    }
  }

  let downstreamChecks: DownstreamVerificationResult[] = [];
  if (
    verifyDownstream &&
    failures.length === 0 &&
    input.plan.ownership === "owned-library"
  ) {
    downstreamChecks = await runDownstreamVerification(input, exec);
    for (const dc of downstreamChecks) {
      if (!dc.passed) {
        failures.push(
          `Downstream verification failed for ${dc.consumerRepo}: ${dc.error ?? "unknown error"}`,
        );
      }
    }
  }

  const passed = failures.length === 0;
  const hasConsumers =
    input.plan.ownership === "owned-library" && input.plan.consumers.length > 0;
  const downstreamFailed = downstreamChecks.some((dc) => !dc.passed);

  let fallbackToConsumers = false;
  let fallbackReason: string | null = null;
  if (!passed && hasConsumers) {
    if (!gitChanges.hasChanges || isCopilotBlockedAbort) {
      fallbackToConsumers = true;
      if (copilotStatus === "RANGE_ALREADY_SATISFIED") {
        fallbackReason =
          structuredOutput?.reason?.trim() ||
          "Declared dependency ranges in owned-library already satisfy the patched version; refresh downstream consumer lockfile(s).";
      } else if (copilotStatus === "NO_UPSTREAM_FIX_AVAILABLE") {
        fallbackReason =
          structuredOutput?.reason?.trim() ||
          "No compatible upstream fix is available in owned-library; fall back to consumer remediation.";
      } else if (
        copilotStatus === "REGISTRY_BLOCKED_UNRELATED" ||
        copilotStatus === "ENVIRONMENT_BLOCKED"
      ) {
        fallbackReason =
          structuredOutput?.reason?.trim() ||
          `Upstream owned-library remediation blocked (${copilotStatus}); fall back to consumer remediation.`;
      } else {
        fallbackReason =
          structuredOutput?.reason?.trim() ||
          "No upstream dependency changes were made in owned-library (parent upgrade unavailable or reverted); fall back to consumer remediation.";
      }
    } else if (!downstreamEffective) {
      fallbackToConsumers = true;
      fallbackReason = ownedLibraryIneffectiveReason;
    } else if (downstreamFailed) {
      fallbackToConsumers = true;
      fallbackReason =
        "Downstream consumer validation failed after owned-library upgrade; fall back to consumer remediation.";
    }
  }

  const isTerminalBlocked =
    !passed &&
    !fallbackToConsumers &&
    copilotStatus !== null &&
    STOP_BLOCKED_STATUSES.has(copilotStatus);

  // Surface Copilot's structured blocker/failure diagnosis cleanly at the top of
  // failureSummary so operators immediately see the root cause in the Dashboard.
  let failureSummary: string | null = null;
  if (!passed) {
    const reasonText = structuredOutput?.reason?.trim() ?? "";
    const blockedList =
      structuredOutput?.blockedPackages &&
      structuredOutput.blockedPackages.length > 0
        ? `Blocked packages: ${structuredOutput.blockedPackages.join(", ")}`
        : "";

    if (isTerminalBlocked) {
      const parts = [
        reasonText
          ? `[${copilotStatus}] ${reasonText}`
          : `[${copilotStatus}] Remediation stopped cleanly without workspace changes.`,
        ...(blockedList ? [blockedList] : []),
      ];
      failureSummary = parts.join("\n");
    } else {
      if (
        copilotStatus &&
        (copilotStatus === "REGISTRY_BLOCKED_UNRELATED" ||
          copilotStatus === "ENVIRONMENT_BLOCKED" ||
          copilotStatus === "MANUAL_REVIEW_REQUIRED" ||
          copilotStatus === "VALIDATION_FAILED") &&
        reasonText &&
        !failures.some((f) => f.startsWith(`[${copilotStatus}]`))
      ) {
        failures.unshift(
          blockedList
            ? `[${copilotStatus}] ${reasonText}\n${blockedList}`
            : `[${copilotStatus}] ${reasonText}`,
        );
      }
      failureSummary = failures.join("\n\n");
    }
  }

  let fallbackPlans: RemediationPlan[] = [];
  if (fallbackToConsumers) {
    const defaultRules = await loadDefaultOwnershipRules().catch(
      () => ({ repoBaseBranches: undefined }),
    );
    fallbackPlans = buildConsumerFallbackPlans(
      input.plan,
      defaultRules.repoBaseBranches,
    );
  }

  const nextAction: RemediationNextAction = passed
    ? "create_pr"
    : fallbackToConsumers
      ? "fallback_to_consumers"
      : isTerminalBlocked
        ? "stop_blocked"
        : "retry_patch";

  const downstreamUpdateRequired = passed && impactScope === "PUBLISHED_RUNTIME";

  const result: RemediationVerificationResult = {
    passed,
    hasGitChanges: gitChanges.hasChanges,
    changedFiles: gitChanges.changedFiles,
    lockfileChecks,
    lockfileStatus,
    lockfilePassed: lockfileStatus === "passed",
    commands: commandResults,
    downstreamChecks,
    downstreamEffective,
    downstreamUpdateRequired,
    copilotStatus,
    copilotReason,
    fallbackToConsumers,
    fallbackReason,
    fallbackPlans,
    nextAction,
    failureSummary,
  };

  let artifacts: { verificationPath: string } | undefined;
  if (persist) {
    const slug = formatPlanArtifactSlug(input.plan);
    const verificationPath = await saveRunArtifact(
      input.runId,
      `verification-${slug}.json`,
      `${JSON.stringify(result, null, 2)}\n`,
    );
    artifacts = { verificationPath };
  }

  return {
    ...result,
    ...(artifacts ? { artifacts } : {}),
  };
}
