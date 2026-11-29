# CI

`.github/workflows/ci.yml` calls the maintainer's reusable workflows, each pinned by a full commit with a version comment. It runs on pushes to
`main`, on pull requests, and weekly.

* `python-ci.yml` runs the test matrix (Python 3.11 and 3.13) with `python3 -B -W error::ResourceWarning -m unittest discover`, a byte-compile
  check in place of a linter (no linter is configured yet), a smoke test of the installed `fml-local-models version`, and a lint of the workflow files.
* `security.yml` runs CodeQL (Python and the workflow files), a gitleaks secret scan, Semgrep, and on pull requests dependency review. Snyk and Scorecard
  stay off. The pip audit is switched off (`pip-audit-requirements: ""`) because the package is standard library only and has no requirements file.
* `ci-gate.yml` provides the final job named `CI green`, green only when both the CI job and the security job succeeded. Require that check in branch protection.

The workflow holds no secret and passes none. Permissions: the top level grants nothing; each caller job grants only what the reusable workflow's jobs request.
* CI job: `contents: read`, `pull-requests: read` (GYST v1.41.0 classify jobs read the changed-file list) and `id-token: write` (its coverage job declares `id-token`; no Codecov or Doppler is configured).
* Security job: `actions: read` (read-only; Semgrep and CodeQL read their own workflow run through the Actions API and fail with "Resource not accessible by integration" without it), `contents: read`, `security-events: write` (the code-scanning uploads), `pull-requests: write` (the dependency-review summary) and `id-token: write`
  (declared by the Snyk and Scorecard jobs, which are off here; a called workflow that asks for more than its caller grants fails to start).
* Gate job: no permissions.

Accepted residual: over-granted permissions. The reusable workflows declare `pull-requests: write` and `id-token: write` on jobs that the caller's inputs switch off
(dependency review while `advanced-security` is `"false"`; the Snyk and Scorecard jobs always), and a caller must grant every permission a called job requests, or
the whole workflow fails to start. So the security job holds two permissions that no enabled job uses. The real fix belongs in the reusable workflows (declare
permissions per job, so a disabled job asks for nothing) and is tracked in the maintainer's own tracker. The trade-off: the scans run, at the cost of those two unused
grants; no secret is passed, the top level grants nothing, and the other three permissions are read-only or needed by the code-scanning upload. `tests/test_repo_hygiene.py` compares
the permission set in `ci.yml` with this list, so any change is a deliberate edit of both.

Needs a public repository or a paid feature: CodeQL and dependency review use GitHub code scanning and dependency graph, which are free for a public repository
and need GitHub Advanced Security for a private one. This repository is public, so the caller passes `advanced-security: "true"` and CodeQL and dependency review run.
If you fork it into a private repository without Advanced Security, change the input to `"false"` (CodeQL and dependency review are then skipped; gitleaks and
Semgrep still run and fail on a finding but do not upload SARIF).

`.gitleaksignore` holds one fingerprint (`commit:file:rule:line`) for a historical test string that is gone from the tree (a synthetic sentence assigned to a
variable named `secret`, which tripped the generic-api-key rule). The tests keep synthetic text in neutrally named variables (`body`, `text`, `sample`) so the scan has nothing to match.

Scanner findings are fixed in the code and no suppression comment is used: a test fails on a Semgrep `nosemgrep` or a gitleaks `gitleaks:allow` comment in any tracked file outside the docs
and the changelog. (Semgrep's insecure-file-permissions rule flagged a fixed `0o700` mode in the output-directory tightening; the call now computes the mode as the existing mode with
the group and other bits cleared, `stat.S_IMODE(st.st_mode) & ~0o077`, so the owner's bits are kept and no bit is ever added.) The one `.gitleaksignore` entry is a historical commit fingerprint, not a comment in the tree.

`.github/dependabot.yml` updates the pinned actions and pip metadata weekly with a 7-day cooldown, so a new release is never merged the day it appears.

A test (`tests/test_repo_hygiene.py`) requires the workflow file, requires every `uses:` to be pinned to a 40-character commit with a version comment,
requires the security job and that the gate depends on it, and forbids any secret reference in a workflow.

Run the same checks locally: `python3 -B -W error::ResourceWarning -m unittest discover`.
