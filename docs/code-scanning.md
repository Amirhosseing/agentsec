# GitHub code scanning, baselines and PR triage

The AgentSec GitHub Action (`Amirhosseing/agentsec@v0.9.2`) wraps `agentsec scan` for CI: it runs the five offline scanners, uploads one merged SARIF 2.1.0 report to GitHub code scanning, emits inline annotations, posts a sticky findings comment on pull requests, and can fail a pull request only on **new** findings by comparing against a baseline report from the default branch.

```yaml
name: agentsec
on: [push, pull_request]

permissions:
  contents: read
  actions: read             # download the baseline artifact on pull requests
  security-events: write    # upload SARIF
  pull-requests: write      # sticky PR comment
  attestations: read        # gh attestation verify of the release bundle

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Amirhosseing/agentsec@v0.9.2
        with:
          fail-on: auto                     # PRs: new findings only (>= high); pushes: high
          policy-file: .agentsec/policy.yml
          upload-baseline: "true"           # default: upload on pushes to the default branch
          upload-sarif: "true"
          comment-pr: "true"
          verify-attestation: "true"
```

`agentsec init` generates this workflow (with the current version) plus a starter policy file.

## Action inputs and outputs (v4)

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Directory to scan, relative to the repository root. |
| `version` | `0.9.2` | AgentSec release whose bundle is downloaded (ignored with `bundle-dir`). |
| `bundle-dir` | — | Use a local extracted bundle instead of downloading (skips checksum, attestation and network steps). |
| `fail-on` | `auto` | `auto` → on pull requests compare **new** findings against a default-branch baseline; `new` → always try the baseline. Both preserve the effective policy threshold (built-in `high` when no policy overrides it). `critical`, `high`, `medium`, `low`, `info`, `none` → explicit floor overriding policy. With a baseline, only **new** findings at/above the effective floor fail. |
| `require-all` | `true` | Fail with exit 1 if any selected scanner is missing; set `false` only for intentionally reduced coverage. |
| `tools` | all | Comma-separated subset: `agent-preflight, preflight, trustgate, preflight-detect, aig`. |
| `policy-file` | — | Path to an `agentsec.policy/v1` file (for example `.agentsec/policy.yml`). See [policy.md](policy.md). |
| `policy-source` | `auto` | Which copy of `policy-file` to enforce. `auto` and `base` use the base commit on pull requests, so a pull request cannot waive its own findings. `head` always uses the checkout. |
| `sarif-file` | `agentsec.sarif` | Output SARIF file. |
| `report-file` | `agentsec-report.json` | Output `agentsec.report/v1` JSON report. |
| `baseline-file` | — | A previous report path, or `auto` to download the baseline artifact (also enables baseline comparison for an explicit `fail-on` value). |
| `baseline-artifact` | `agentsec-baseline` | Name of the baseline workflow artifact. |
| `upload-baseline` | `true` | On pushes to the default branch, upload only full reports without missing or failed scanners as the baseline artifact (retention 30 days, overwritten on each push). |
| `annotations` | `true` | Emit inline `::error` / `::warning` workflow commands. |
| `comment-pr` | `true` | Create/update the sticky PR comment. |
| `upload-sarif` | `true` | Upload SARIF to code scanning. |
| `verify-attestation` | `true` | Verify the downloaded archive with `gh attestation verify` (needs `attestations: read`). |
| `sarif-category` | `agentsec` | SARIF category for `upload-sarif`; use a distinct value per job in a matrix. |
| `fail-on-scan-error` | `true` | Fail the step when the scan exits non-zero (findings or scanner error). |

Outputs: `exit-code`, `sarif-file`, `report-file`, `comment-url`, `baseline-used` (`"true"`/`"false"`).

## How the baseline flow works

1. **Push to the default branch:** the scan runs with `fail-on: auto`, using the effective policy threshold (built-in `high` when no policy overrides it). Even when it exits 2 (findings present), the report is written, and the **Upload baseline report artifact** step stores `agentsec-report.json` as the artifact named by `baseline-artifact` (default `agentsec-baseline`).
2. **Pull request:** with `fail-on: auto` (or `new`, or `baseline-file: auto`) the action lists artifacts named `agentsec-baseline` through the REST API, keeps the newest non-expired artifact produced on the repository's default branch, downloads its zip, extracts it, and passes the contained `agentsec.report/v1` file to `agentsec scan --baseline`.
3. `agentsec scan` matches findings to the baseline by fingerprint and marks matches `existing` and the rest `new`. Each baseline entry covers one finding of the same or lower severity, so an extra identical finding, or one whose severity rose, is `new`; only **new** findings at or above the effective policy threshold can fail the PR. The report contains `baseline: {baseline_findings, new, existing, fixed, unverified, new_*}`; findings whose scanner did not run are `unverified`, not `fixed`. SARIF results carry `partialFingerprints` plus external `suppressions` for existing findings.
4. If no baseline artifact exists yet (first run, expired, or missing `actions: read`), the action logs a notice/warning and continues without a baseline: every finding is treated as new and `fail-on` resolves to `high`.

Baseline fingerprints are stable 32-hex hashes of `tool + rule_id + file + message + title` (line numbers and scanner versions are excluded), so moving code around does not create phantom "new" findings, while changing the message or file does.

## Policy changes in pull requests

On pull requests the action reads `policy-file` from the base commit through the GitHub API, which needs `contents: read`. If the pull request edits the policy, the comment says so and the change takes effect after it is merged. If the base branch has no policy yet, the scan runs without one and says so: no waiver applies and the built-in `high` threshold is used. If GitHub cannot return the policy for another reason, the scan stops with exit code 1.

To accept a finding, merge the waiver in its own pull request first. A pull request that can edit the workflow file can still change these settings, so require review for `.github/workflows/` and `.agentsec/` with CODEOWNERS.

## Inline annotations

When enabled (`annotations: true`, or automatically when `GITHUB_ACTIONS=true` for the CLI), `agentsec scan` writes workflow commands to stderr:

- `::error file=...,line=...,title=<tool> <rule_id>::<message> (fix: ...)` for findings that make the scan fail (`fails: true`);
- `::warning ...` for other non-suppressed findings with severity `medium` or higher;
- findings allowed by an active policy rule are omitted; overridden findings use their effective severity.

`%`, CR/LF, `:` and `,` are escaped so finding text from scanned repositories cannot inject extra workflow commands. CLI flags: `--annotations` forces them on, `--no-annotations` disables them.

## Sticky PR comment

On `pull_request` / `pull_request_target` events the runner creates or updates one bot-authored comment containing the marker `<!-- agentsec-scan -->` (it lists comments — up to 5 pages — and only touches a comment authored by `github-actions[bot]` with that marker). The comment includes the scanner table, severity counts, fail-on and exit code, a policy line (suppressed / overridden / expired), a baseline line (new / existing / fixed and the baseline source), the first 15 findings with `[new]` / `(existing)` markers and `allowed by <rule>` notes, and a link footer. API failures (for example missing `pull-requests: write` on fork PRs) produce a `::warning::` but never fail the job.

## Matrix and parallel jobs

The action can be run per path or per scanner subset. When you do:

- give every job distinct `sarif-file`, `report-file` and `sarif-category` values so both files and code-scanning categories do not collide;
- use `comment-pr: "false"` on all but one job (the sticky comment marker is shared);
- use `upload-baseline: "false"` on the matrix jobs, or upload a single merged baseline from an aggregator job.

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        include:
          - area: app
            path: services/app
          - area: infra
            path: infra
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Amirhosseing/agentsec@v0.9.2
        with:
          path: ${{ matrix.path }}
          fail-on: high
          policy-file: .agentsec/policy.yml
          sarif-file: agentsec-${{ matrix.area }}.sarif
          report-file: agentsec-${{ matrix.area }}.json
          sarif-category: agentsec-${{ matrix.area }}
          upload-baseline: "false"
          comment-pr: "false"
```

## Triaging code-scanning alerts

- **Alert identity:** GitHub tracks alerts by `primaryLocationLineHash`. The upload action derives it from the source line; AgentSec supplies it for findings without a line. `agentsec/v1` is AgentSec's own fingerprint, used for baselines and merging, and GitHub ignores it. Findings that no scanner tied to a file appear under "no file associated with this finding".
- **New vs existing:** in a baseline run, findings already in the baseline are uploaded with a SARIF external suppression (`finding present in the baseline report`), so they do not surface as new PR alerts. The corresponding JSON report marks them `status: "existing"` and `fails: false`.
- **Policy waivers:** findings allowed by an active rule are also uploaded as suppressed (`allowed by policy rule <id> (owner <owner>, expires <date>)`) and stay visible in the JSON report with `policy.action: "allow"`. Prefer waivers with an owner and a short expiry over permanent alert dismissals: when a rule expires it is reported in `policy.expired`, a warning is printed, and the finding fails the scan again.
- **Severity overrides:** a `severity` policy rule lowers/raises the SARIF level and the summary counts, and records `originalSeverity` in SARIF properties for auditors.
- **Code-scanning dismissal:** GitHub's own "dismiss alert" stays separate from AgentSec policies; if you need the reason recorded in the repository, use a policy waiver (committed, reviewed, expires automatically). Do not dismiss alerts without a corresponding waiver/baseline.
- **Review the report:** failed PRs still upload SARIF and (unless the scan could not run) the comment; use the `agentsec-report.json` artifact or the `agentsec web` job diff to compare two runs.
- **Never weaken gates silently:** `--fail-on none` / `fail-on: none` is for demos and reports only; the default `auto` keeps pushes strict (`high`) and limits PR failures to new findings.

## Notes and limits

- Baseline artifact download uses the GitHub REST API with the action-provided `GITHUB_TOKEN`; private repositories need `actions: read` (included in the example). Artifacts are kept for 30 days and only the newest artifact for the default branch is used.
- The bundle is verified on every run, cached or not, against `checksums.txt` and `gh attestation verify` (`verify-attestation: true`), which also requires that AgentSec's release workflow signed it. Only the archive is cached, never extracted binaries; pass `bundle-dir` to run air-gapped or with a pre-extracted bundle.
- Code scanning upload requires GitHub code scanning to be available for the repository and `security-events: write`; SARIF upload runs even when the scan exits 2 on findings, and is skipped when the scan failed to produce a SARIF file.
- The action never executes scanned configuration and makes no network requests from the scanners themselves; only the bundle download, the baseline artifact download and the optional PR comment/attestation verification talk to GitHub.
