---
name: go-remediation
description: "Guide Go module (go.mod) security vulnerability remediation by upgrading vulnerable modules in the target module directory and verifying with go mod tidy, go build, and go test."
---

# Go Module Vulnerability Remediation Skill

Fix the vulnerability in the target Go module (`go.mod` / `go.sum`) with the smallest safe upgrade, working inside the exact `workingDirectory` specified in `# Task Brief` (which may be a subdirectory such as `services/mock-api`), and verify with real Go builds and tests.

## Task Brief Input Contract

`# Task Brief` provides `repository`, `ownershipRole`, `packageManager` (`go`), `manifestPath` (e.g. `/services/mock-api/go.mod`), `workingDirectory` (e.g. `services/mock-api` or `.`), `vulnerabilities` (target Go module, `advisories`, patched version), and `verificationScripts`.

## Remediation Guidance (Prefer Earlier Options)

Confirm a clean worktree (`git status --short`; if dirty, report `ENVIRONMENT_BLOCKED`), change into `workingDirectory`, and inspect `go.mod` and `go mod why -m <target-module>`. Then choose the cleanest fix:

1. **Upgrade the vulnerable Go module directly (preferred for same-major / minor / patch)**
   - Run `go get <module>@v<fixVersion>` (ensure the version has the `v` prefix required by Go modules) inside `workingDirectory`.
   - Run `go mod tidy` to keep `go.mod` and `go.sum` consistent.
   - If the module is indirect and upgrading a direct parent module cleanly pulls in the patched version without breaking APIs, upgrading the direct parent (`UPSTREAM_PARENT_UPGRADED`) is also valid.
   - If `go.mod` is updated via `go get` + `go mod tidy`, report `LOCKFILE_REFRESHED` (for indirect dependency bump) or `UPSTREAM_PARENT_UPGRADED` (for direct dependency bump).

2. **Cross-major Go module upgrade (e.g. `v1` -> `v2`)**
   - In Go, major versions `v2+` change the import path (e.g. `/v2`). Only perform a cross-major upgrade if all imports and callers compile and pass tests cleanly; otherwise revert your edits and report `MANUAL_REVIEW_REQUIRED`.

3. **Private module / proxy / Go toolchain failures**
   - If `go get` fails due to `GOPROXY`, `GOPRIVATE`, auth, missing `go` binary, or required Go toolchain version mismatch, do **not** hand-edit `go.mod` / `go.sum` with fake checksums — revert incomplete edits and report `ENVIRONMENT_BLOCKED`.

## Hard Rules

- Work strictly inside `workingDirectory` (`manifestPath`'s directory). Do **not** modify unrelated modules or files outside the target module directory.
- Never hand-edit `go.sum` or disable, skip, or delete existing tests.
- Keep `go.mod` and `go.sum` tidy via `go mod tidy`.

## Prove It Works

1. Inspect `git status --short`, `git diff --check`, and `git diff` to ensure minimal, clean changes limited to `go.mod`, `go.sum`, and any required code adjustments.
2. Run `go list -m <target-module>` inside `workingDirectory` to confirm the resolved version is `>= v<fixVersion>` (or the module is no longer required).
3. Run `go build ./...` and `go test ./...` inside `workingDirectory` and inspect actual output.

## Required Final Output

End with a concise factual summary (changes, rationale, verification results), followed by this fenced `json` block:

```json
{
  "status": "LOCKFILE_REFRESHED",
  "impactScope": "UNKNOWN",
  "repository": "org/repo",
  "vulnerablePackage": "golang.org/x/net",
  "advisories": ["CVE-YYYY-NNNNN"],
  "changedFiles": ["services/mock-api/go.mod", "services/mock-api/go.sum"],
  "validation": {
    "build": "passed",
    "lint": "not_configured",
    "tests": "passed",
    "dependencyCheck": "passed"
  },
  "downstreamUpdateRequired": false,
  "prReady": true,
  "reason": "Short factual explanation of the decision and evidence."
}
```

Field contract:
- `status`: `UPSTREAM_PARENT_UPGRADED` | `LOCKFILE_REFRESHED` | `NO_UPSTREAM_FIX_AVAILABLE` | `ENVIRONMENT_BLOCKED` | `MANUAL_REVIEW_REQUIRED` | `VALIDATION_FAILED`
- `impactScope`: `PUBLISHED_RUNTIME` | `BUILD_OR_DEV` | `UNKNOWN`
- `validation.*`: `passed` | `failed` | `not_configured` | `not_run`
- `prReady`: advisory boolean (`true` only when valid changes exist and no configured check is `failed` or `not_run`).
