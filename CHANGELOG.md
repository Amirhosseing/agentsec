# Changelog

All notable changes to AgentSec are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned

- Scanner adapters, a shared application service layer, bounded parallel scanning and output limits.
- Cross-tool finding correlation, historical reporting and remediation plans.
- Enterprise authentication, workspace isolation and granular authorization.

### Changed

- A severity AgentSec does not know is a scanner error (exit 1) and the finding is reported as high. Previously it became `info` and passed the gate.
- AIG scanning covers 64 snapshots (was 16) and finds the schema anywhere in a file. Skipped snapshots mark the scanner `incomplete` in the report, and `--require-all` turns that into exit 1.
- The Action caches only the release archive and verifies it on every run. Attestation checks also require AgentSec's release workflow as the signer.
- The MCP server answers an unsupported protocol version with the newest one it supports, instead of repeating the request.
- SARIF upload uses CodeQL Action v4, which needs Node.js 24. Self-hosted runners may need an update.
- On pull requests, the Action now enforces the base commit's `policy-file`, so a pull request cannot waive its own findings. Merge a waiver first, or set `policy-source: head` for the previous behaviour.

### Fixed

- A scanner's "nothing to scan" message counts only when it is the whole output, so it cannot hide an error.
- SARIF gives every finding a location, so GitHub shows findings that have no file.
- Very long output lines no longer stall a scanner started from the web GUI or MCP server.
- Web uploads, file previews and MCP resource reads are written to the audit log. File contents are not.
- A baseline no longer hides an extra identical finding in the same file, or a finding whose severity increased. Both now count as new. Report diffs and merged SARIF also keep every copy.

## [0.9.2] - 2027-01-01

### Security

- File previews (`/api/preview`) and MCP `resources/read` no longer return the server's token, TLS key and audit files, `.agentsec/tokens.json` or common credential files. Previously a viewer token could read the operator token when the tokens file was inside the workspace, which is the `agentsec init` default. Rotate operator tokens if viewer tokens were shared.

### Fixed

- `scan --baseline` ignores an expired baseline and reports it in `baseline_expired`; previously it still hid existing findings.
- `scan --changed-only` matches non-ASCII file names and keeps TrustGate findings when a workflow, Terraform or CloudFormation file changed.
- SARIF rules carry `security-severity`, so GitHub code scanning shows the correct severity.
- The Action passes SARIF merge inputs through environment variables instead of interpolating them into a shell script.

## [0.9.1] - 2026-12-28

### Fixed

- `baseline compare --json` returns a report diff. CLI and web comparisons distinguish unverified findings from fixes. An incomplete scan cannot overwrite the stored baseline or publish a replacement baseline artifact.

- GitHub Action `fail-on: auto` and `new` now preserve policy severity thresholds instead of always overriding them with `high`; explicit severity inputs still override policy.
- Baseline findings are marked `unverified`, not `fixed`, when their originating scanner is missing or failed. Added `--require-all` to the CLI and `require_all` to MCP; the Action defaults to `require-all: true`.
- Bundled self-test data is discovered through Homebrew's symlinked executables in the versioned Cellar, with a regression test for that layout.
- Package-manager CI now installs Homebrew through a local tap, uses archive-relative binary paths and installs self-test data beside `bin/` after Homebrew strips the top-level directory, parses winget YAML without an additional Python dependency, and installs Scoop from an absolute manifest path with its shim directory preserved between steps.
- MCP Registry publication verifies the exact returned server name and version instead of treating any successful search response as proof.

### Changed

- Refreshed six bundled tools: Agent Catalog 0.3.0, MCPMap 0.6.0, Agent Identity Graph 0.7.0, AgentIR 0.7.0, TrustGate 0.3.0 and Preflight Detect 0.5.0. Agent Preflight 1.0.1 and Preflight 0.5.1 remain pinned. The pins cover 30 release archives from upstream checksum lists and three source archives.
- Added `scripts/update-tools.py` and a scheduled workflow that opens reviewed, bundle-tested lockfile update PRs.
- Release workflows now publish archives first, build and verify the container second, then publish to MCP Registry. Image ownership annotations are checked on both supported architectures.
- Homebrew CI tests the published archive and a separately generated source-candidate archive; it no longer patches the Cellar after installation.

### Planned

- Single-binary workspace build (compile tool CLIs into one binary) if the tool repos converge on shared library packages.
- Additional recipes (for example AgentIR -> Preflight Detect replay) and native harness parsers for agent gateways and WebUI/agent chats.
- OIDC/SSO front end for the web GUI and images per tool repository.
- Windows arm64 bundle when all tools publish that asset.

## [0.9.0] - 2026-12-27

Baseline management (`agentsec baseline` CLI and GUI baseline endpoints), `fail-on: new`, baseline expiry metadata, inline waivers, Action v4 (baseline TTL, changed-only, merged SARIF from parallel jobs), MCP Registry OIDC publishing, package-manager install CI, community files and docs hub.

### Added

- **Baseline lifecycle management (`agentsec baseline`):**
  - `agentsec baseline create [path] [--output FILE] [--ttl DUR]` runs a scan and writes the baseline report atomically (creates `.agentsec/` as needed); `--ttl` records `created_at`/`expires_at` in the new `baseline_meta` report block.
  - `baseline status` (existence, finding counts, max severity, expiry), `baseline compare` (fresh scan against the stored baseline with `agentsec.report.diff/v1`), `baseline expire --ttl DUR | --clear`, `baseline prune [--keep ID] [--drop ID]`, and `baseline clear`.
  - New report helpers in `internal/scan/baseline_cmd.go` (`LoadBaselineReport`, `SaveBaselineReport`, `InspectBaseline`, `BaselineExpiry`, `SetBaselineExpiry`, `PruneBaseline`, `CompareBaseline`, `BaselineFindingIDs`, `WriteJSONDocument`).
  - New `baseline_meta` block in `agentsec.report/v1` (created_at/expires_at, validated in tests and the published schema).
- **`fail-on: new`**: a first-class threshold (same floor as high) for CLI and MCP `agentsec_scan`; CLI errors unless `--baseline` is given, MCP returns an error result. `--baseline-ttl DUR` also available on `agentsec scan` and `agentsec_scan` (`baseline_ttl`).
- **Web GUI baseline management:** `GET /api/baseline`, `POST /api/baseline/expire` (set/clear expiry), `POST /api/baseline/prune` (keep/drop/clear), `GET /api/baseline/diff?against=<job>` (stored baseline vs a finished scan job) ? operator-only, refused for viewers and in `--read-only`, audited (`baseline_expire` / `baseline_prune`). Baseline status/actions are shown in the **Policy & triage** panel.
- **Action v4 inputs:** `baseline-ttl` (baseline expiry metadata), `changed-only` / `changed-since`, and `merge-sarif` + `merged-sarif-file` + `extra-sarif-dir` for merging SARIF from parallel jobs (`scripts/action/merge_sarif.py` with dedupe of rules/results and `ruleIndex` remapping; `test_merge_sarif.py` in CI).
- **Distribution and CI hardening:**
  - `.github/workflows/publish-mcp.yml` publishes `server.json` to the official MCP Registry on tags and on demand with GitHub OIDC (`id-token: write`) and cosign-verified pinned `mcp-publisher`.
  - `.github/workflows/package-managers.yml` validates manifests (`ruby -c`, JSON/YAML) and runs `brew install` on `macos-15-intel` and `scoop install` on `windows-latest`.
  - `.github/workflows/pages.yml` builds a static stack landing page from `docs/stack.md` (`scripts/build-site.py`) for GitHub Pages.
- **Docs and community:** `docs/stack.md` (stack landing page with lifecycle, install, CI, schema registry and honest limits), `docs/benchmark.md` (reproducible evidence method and current synthetic evidence), `.github/CODEOWNERS`, issue/PR templates, `CITATION.cff`. Repository topics normalized across all seven stack repos.

### Changed

- Version bumped to **0.9.0** (`internal/version/version.go`, `action.yml` default, Dockerfile ARGs, `compose.yaml`, `server.json`, README/docs/integrations tags).
- `agentsec init` workflow template keeps Action defaults (fail-on auto, baseline artifact upload, policy file) and now mentions the baseline workflow explicitly; `schemas/agentsec.report.v1.schema.json` includes `baseline_meta`.

### Notes and limits

- Baseline expiry is metadata: `agentsec scan --baseline` does not silently expire a baseline ? `baseline status` and GUI show it, and the baseline should be recreated after expiry.
- `baseline compare` runs a fresh scan against the stored baseline; it requires the baseline file to exist and prints the diff summary.
- MCP Registry publishing is triggered by the new workflow but requires the registry's preview OIDC flow and ownership of the namespace (validated at publish time by `mcp-publisher`).

## [0.8.0] - 2026-12-27

Policy-as-code scanning (`--policy`), GitHub Action v3 (baseline artifact, `fail-on: auto`, inline annotations, `policy-file`, `sarif-category`), web GUI policy triage and job diffs, `agentsec tui`, shell completions, release packaging (Homebrew/Scoop/winget, MCP Registry `server.json`, cosign signing), CodeQL/Scorecard and a nightly cross-repository stack E2E workflow.

### Added

- **Policy-as-code (`internal/policy`, `agentsec scan --policy FILE`):**
  - New `agentsec.policy/v1` policy format: strict dependency-free YAML subset (block mappings/sequences, scalars, quoted strings, flat flow lists, comments) or JSON; rejects unknown fields, tabs, anchors/tags, flow mappings, duplicate keys, multi-document input, invalid globs and `..`/absolute patterns before any scanner runs. Limits: 1 MiB, 200 rules, 100 path entries.
  - `fail_on` default threshold and `paths[]` per-path thresholds (`pattern`, `fail_on`, optional `tools` filter; first matching entry wins; `pattern: "**"` + `tools` applies to findings without a file path). Explicit `--fail-on` overrides policy thresholds.
  - `rules[]` allowlist / severity overrides (`id`, required `owner` and inclusive `expires` date in UTC, optional `reason`, `tool`, `rule_id` glob, `path` glob, `severity`): first active matching rule wins; findings without `severity` are allowed (suppressed), with `severity` they are overridden and keep the original severity. Expired rules are never applied and are listed in `policy.expired` with warnings in the report, text output and progress lines.
  - Findings gain `policy: {rule_id, action, owner, reason?, expires, original_severity?}` and `fails`; reports gain a top-level `policy` block `{file, version, rules, path_rules, suppressed, overridden, expired[], warnings?}` and summary `suppressed`/`overridden`/`failing`; effective severities feed summary counts, max severity, baseline new counters, SARIF levels, exit codes. Allowed findings get SARIF external suppressions (rule, owner, expiry) and are omitted from annotations; overridden findings carry `properties.originalSeverity`.
  - CLI flags `--policy FILE`, `--annotations`, `--no-annotations` (annotations auto-enable when `GITHUB_ACTIONS=true`); `internal/scan.Annotations` emits escaped GitHub workflow commands (`::error` for failing findings, `::warning` for other non-suppressed medium+ findings). MCP `agentsec_scan` accepts `policy` (workspace-relative path); JSON Schema `schemas/agentsec.report.v1.schema.json` updated and validated in tests (`TestReportMatchesPublishedSchema`).
  - `internal/scan.DiffReports` (`agentsec.report.diff/v1`): new/fixed/changed/unchanged comparison of two reports by fingerprint.
- **GitHub Action v3 (`action.yml`, `scripts/action/scan.mjs`):**
  - `fail-on` default is now `auto`: on pull requests the action downloads the newest non-expired baseline artifact (`baseline-artifact`, default `agentsec-baseline`) produced on the default branch (`actions: read`, REST API, zip extracted with `tar`) and fails only on **new** findings at/above `high`; when no baseline exists it logs a notice and falls back to `high`. `fail-on: new` always tries the baseline; explicit thresholds work with `baseline-file` or `baseline-file: auto`.
  - New inputs `policy-file`, `baseline-artifact`, `upload-baseline` (default true: pushes to the default branch upload the report with `actions/upload-artifact` v7, overwrite, 30 days), `annotations` (default true), `sarif-category` (default `agentsec`, for matrix jobs). New output `baseline-used` and internal `report-written`.
  - Sticky comment and job summary now include the policy line (suppressed/overridden/expired), baseline source, `allowed by <rule>` notes and override arrows; annotations are passed explicitly (`--annotations`/`--no-annotations`).
  - `scripts/action/test-action.py` extended from 3 to **6 scenarios** (explicit baseline file, push with no API calls, PR + downloaded baseline artifact, missing baseline fallback, policy file with allowed findings/annotations) against the mock GitHub API.
- **Web GUI policy triage and job diffs (`internal/webui/triage.go`, static UI):**
  - `GET /api/policy` (exists/valid/policy/rules with active flag/expired/writable), `POST /api/policy/waivers` (add waiver or severity override; validates, creates or updates `.agentsec/policy.yml` atomically in canonical YAML), `DELETE /api/policy/waivers/{id}` (remove). Operator-only, refused with `403` for viewer tokens and in `--read-only` mode, rate-limited, audited (`policy_waiver_add` / `policy_waiver_remove`, actor/role/remote IP, no tokens).
  - `GET /api/jobs/{id}/diff?against={otherId}` compares two finished `agentsec_scan` jobs (`agentsec.report.diff/v1`). New **Policy & triage** section in the SPA lists waivers with active/expired state, provides add/remove controls and a **Compare jobs** control with side-by-side new/fixed/changed lists.
- **CLI:** `agentsec tui [--workspace DIR] [--bin-dir DIR]` line-oriented dashboard (tool availability, active policy summary, menu for tools, doctor, scan and a detailed policy view with active/EXPIRED rules); `agentsec completion bash|zsh|fish|powershell` static completion scripts for commands and scan flags. `agentsec init` now scaffolds `.agentsec/policy.yml` (valid starter with commented examples) and its generated workflow uses Action v3 (`fail-on: auto`, `policy-file`, `upload-baseline`, `actions: read`).
- **Distribution and release supply chain:**
  - In-repo packaging: `Formula/agentsec.rb`, `bucket/agentsec.json` (all nine executables), `packaging/winget/Amirhosseing.Agentsec.yaml`, and `scripts/update_packaging.py` (deterministic, idempotent refresh from release `checksums.txt`); the release workflow runs it after publishing and commits updated manifests to `main`. `docs/distribution.md` documents Homebrew/Scoop/winget, Docker, `go install`, completions, release verification, Marketplace steps and MCP Registry publishing.
  - `server.json` (MCP Registry schema `2025-12-11`, name `io.github.amirhosseing/agentsec`, OCI package `ghcr.io/amirhosseing/agentsec:<version>` with `mcp serve --stdio --read-only`), `glama.json` maintainer claim, and Dockerfile label `io.modelcontextprotocol.server.name` for package ownership. Validated against the fetched registry schema in development; publishing to the registry/Marketplace is a manual step.
  - Release workflow now signs every archive, SBOM and `checksums.txt` with keyless cosign (`sigstore/cosign-installer` v4.1.4, `cosign sign-blob --bundle`) and verifies both `gh attestation verify` and `cosign verify-blob` before publishing.
  - New `.github/workflows/codeql.yml` (CodeQL Go) and `.github/workflows/scorecard.yml` (OpenSSF Scorecard) with SHA-pinned actions; README documents cosign verification.
- **CI reliability and cross-repo E2E:** `.github/workflows/ci.yml` pins `macos-15-intel`, adds top-level `concurrency` and job timeouts, compiles `scripts/update_packaging.py`; new `.github/workflows/stack-e2e.yml` (nightly cron + `workflow_dispatch`) checks out all eight tool repositories plus both demo repositories, builds every tool from `main`, assembles a bundle, runs the bundle smoke test, MCP smoke, Action runner test and scans both demo repos with the source-built bundle, uploading the demo reports.
- **Docs:** new [`docs/policy.md`](docs/policy.md) (policy reference, precedence, report/SARIF/annotation effects, GUI API), [`docs/code-scanning.md`](docs/code-scanning.md) (baseline artifact flow, annotations, PR comments, matrix jobs, code-scanning triage guidance, limits), [`docs/distribution.md`](docs/distribution.md); README and `docs/web.md` updated for v0.8.0.
- **Tests:** policy parser/glob/decision/render unit tests; scan policy integration tests (allow/override/expiry/path thresholds/explicit `--fail-on` override/baseline interaction), annotation escaping, report diff, published JSON Schema validation; CLI tests for `--policy`/annotations, `init` policy, `completion` and `tui`; MCP `agentsec_scan` policy test; webui policy API (validation, viewer/read-only `403`, audit, broken policy) and job diff API tests. `scripts/smoke-test.sh` 18 -> **19 checks** (policy allow-all + partial allowlist with annotations), `scripts/mcp-smoke-test.py` 32 -> **33 checks** (policy mode).

### Changed

- Version bumped to **0.8.0** (`internal/version/version.go`, `action.yml` default version, Dockerfile ARGs, `compose.yaml`, README/docs/integrations tags and SVG pill).
- `agentsec scan` fail-on validation: an empty `--fail-on` no longer pre-normalises to `high`, so a policy `fail_on` can take effect; MCP `agentsec_scan` behaves the same.
- `agentsec init` produces one additional file (`.agentsec/policy.yml`) and a v3 workflow; `.agentsec/README.md` mentions the policy.

### Notes and limits

- Policy YAML is a strict subset (no anchors, tags, block scalars, flow mappings or includes); GUI policy edits rewrite the file in canonical YAML and drop comments.
- Baseline artifacts are per-repository, retained 30 days and overwritten on each default-branch push; matrix jobs need distinct `sarif-file`/`report-file`/`sarif-category` values and should disable `comment-pr`/`upload-baseline` on all but one job.
- `server.json` is schema-validated but not yet published to the MCP Registry; GitHub Marketplace publishing and winget-pkgs submission remain manual steps. `agentsec completion` emits static scripts; `agentsec tui` is line-oriented (no raw-mode full-screen UI).

## [0.7.0] - 2026-12-22

CI-grade scanning (baseline diff, changed-only, fingerprints and SARIF suppressions), GitHub Action v2 (provenance verification, sticky PR comments), `agentsec init`, `agentsec verify`, `--config` files and a `pipeline` recipe.

### Added

- **`agentsec scan` v2 (baseline + changed-only):**
  - Every finding now carries a stable `fingerprint` (32-hex SHA-256 over tool, rule id, file, message and title — line numbers and scanner versions excluded) and, with a baseline, `status: "new" | "existing"`.
  - `--baseline FILE` loads a previous `agentsec.report/v1` JSON report (legacy reports without fingerprints are supported): findings present in it are marked `existing` and only **new** findings can make the scan exit 2. Reports add a `baseline` block (`baseline_findings, new, existing, fixed, new_critical..new_info, new_max_severity`), text output annotates `[new]`/`[existing]` and prints the baseline line, and per-tool finding counts reflect displayed findings.
  - `--changed-only [--since REF]` (default `HEAD`) filters findings to files changed in git since the ref plus untracked files (findings without a file path are always kept); reports add `changed_only: {since, files[], truncated?, dropped_findings}`. `--since` requires `--changed-only`.
  - **SARIF 2.1.0**: results carry `partialFingerprints` (`agentsec/v1`), existing findings get external `suppressions` (`kind: "external"`), and run `properties` record baseline/changed-only counters and exit code. TrustGate findings without a `workflow` field now derive their file from the `workflow:` entry in the `path` chain, improving locations and changed-only filtering.
  - New `internal/scan` baseline/changed-only helpers (`FingerprintOf`, `LoadBaseline`, `GitChangedFiles`, `applyBaseline`, `filterChanged`) and flag validation; CLI/MCP flags `--baseline`, `--changed-only`, `--since` (`baseline`, `changed_only`, `since` on `agentsec_scan`).
- **GitHub Action v2** (`action.yml`, `scripts/action/scan.mjs`):
  - **Provenance verification:** downloaded release archives are verified with `gh attestation verify <archive> --repo Amirhosseing/agentsec` in addition to the `checksums.txt` SHA-256 check (`verify-attestation` input, default `true`; skipped with `bundle-dir`). The action passes `GITHUB_TOKEN: ${{ github.token }}` to the runner (`GH_TOKEN` fallback) and callers grant `attestations: read` alongside `pull-requests: write` for comments; `agentsec init` and the README example include both.
  - **Sticky PR comment:** on `pull_request`/`pull_request_target` events the runner creates or updates (marker `<!-- agentsec-scan -->`, bot-authored) a summary comment with scanner table, severity counts, baseline new/existing/fixed line, top findings (`[new]`/`(existing)` markers) and a link footer via the GitHub REST API (`GITHUB_API_URL`-aware, paginated, PATCH on re-run); `comment-pr` input (default `true`), `comment-url` output, non-fatal `::warning::` on API failure.
  - New inputs `baseline-file` (adds `--baseline`), `verify-attestation`, `comment-pr`; outputs gain `comment-url`. `scripts/action/test-action.py` (3 scenarios against a mock GitHub API: PR POST, baseline re-run PATCH, push skips comments) runs in CI.
- **`agentsec verify [bundle-dir]`:** offline check of the agentsec launcher and all eight tool binaries against `sbom.cdx.json` (SHA-256 + size), failing closed on mismatches, missing files, invalid/unsafe SBOM entries (`../` bundle-binary paths) and malformed SBOMs; `--json` emits `agentsec.verify/v1`, `--sbom FILE` overrides the SBOM path.
- **`agentsec init [dir] [--force]`:** scaffolds `.agentsec/config.json`, `.agentsec/tokens.json` (random `operator` + `ci-viewer` tokens, mode 0600, never printed), `.agentsec/.gitignore`, `.agentsec/README.md` and `.github/workflows/agentsec.yml` (pinned checkout + `Amirhosseing/agentsec@v0.7.0` with SARIF upload, PR comments and attestation verification); refuses to overwrite existing files unless `--force`.
- **`--config FILE` for `agentsec web` and `agentsec mcp serve`:** JSON config (`workspace, listen, http, read_only, tools, token_file, tokens_file, tls_cert, tls_key, timeout, bin_dir, audit_log, rate_limit`) with unknown-key rejection, token/TLS consistency checks and CLI-flag override precedence; `--config` can appear anywhere.
- **`pipeline` recipe:** `agentsec run pipeline <mcpmap-scope> [passive-fixture] --out-dir DIR` chains `mcpmap plan --save-inventory` → `aig build --mcpmap` → `catalog import` → `catalog stats`.
- **Tests and CI:** new `internal/scan/baseline_test.go` (fingerprints, baseline classification/legacy reports/exit policy, SARIF suppressions/partialFingerprints, changed-only filtering with a real temp git repo, trustgate path-chain files, guard against stray filesystem-root git repos); `cmd/agentsec/v070_test.go` (scan CLI baseline/changed-only, verify, init, config precedence + mcp stdio config, pipeline errors); MCP `agentsec_scan` baseline tests; recipe tests; `scripts/mcp-smoke-test.py` 31 → **32 checks** (baseline mode); `scripts/smoke-test.sh` 15 → **18 checks** (baseline re-run, `agentsec verify` 9/9, `pipeline`); CI runs the Action runner integration test.

### Changed

- Version bumped to **0.7.0**; Dockerfile default `VERSION`, `compose.yaml` and docs use `ghcr.io/amirhosseing/agentsec:0.7.0`.
- README updated (scan flags/report/SARIF/exit semantics, Action v2 inputs/outputs/example, `agentsec verify`/`init`/`--config`, pipeline recipe, counts, fixed stale "MCP transport does not terminate TLS" limits bullet); `docs/web.md` documents `--config` and `agentsec init`.

## [0.6.0] - 2026-12-21

Unified offline `agentsec scan` with SARIF 2.1.0 and a GitHub Action, remote-ready hardening (TLS, named viewer/operator role tokens, audit attribution, Prometheus metrics), and MCP/Web GUI depth (progress notifications, resources, prompts, resumable SSE jobs, file preview, fuzzing and official SDK conformance in CI).

### Added

- **`agentsec scan` — one offline assessment across the stack:**
  - Runs every applicable read-only scanner over a directory — `agent-preflight` (agent/MCP configs), `preflight` (self-hosted stack configs, auto adapters), `trustgate` (`.github/workflows` + Terraform/CloudFormation IAM; `--repo` auto-derives from `.git/config` origin, optional `--trustgate-context`), `preflight-detect` (auto-discovered `.jsonl/.ndjson/.json/.log` traces) and `aig` (auto-discovered `agent-identity-graph/v1` snapshot JSON) — with per-scanner timeouts.
  - Normalises findings into `{tool, rule_id, title, severity, message, file, line?, suggestion?}` with unified severities (`error→high`, `warning→medium`, `note→low`) and workspace-relative POSIX paths, and aggregates an `agentsec.report/v1` report (`schema, version, generated_at, root, fail_on, summary{tools_run, tools_no_targets, tools_missing, tools_error, findings, critical..info, max_severity, fail_on, exit_code}, tools[{name, status, exit_code, findings, targets, duration_ms, message}], findings[]`).
  - Renders text, JSON or **SARIF 2.1.0** (single `AgentSec` driver run, rules deduplicated as `<tool>:<rule_id>`, levels `error`/`warning`/`note`, file/line locations, severity properties).
  - Flags: `[path] --format text|json|sarif --output FILE --sarif-output FILE --fail-on critical|high|medium|low|info|none --tools A,B --repo OWNER/REPO --trustgate-context FILE --timeout DUR --bin-dir DIR`. Exit `0` clean/below threshold/`none`, `2` findings at or above `--fail-on` (default `high`), `1` scanner or setup error.
  - Added `internal/scan` (engine, severity mapping, repo detection, AIG snapshot discovery, text/JSON/SARIF renderers) with unit tests using fake scanners, and demo artifacts under `examples/fixtures/scan/` (`agent-trace.jsonl`, `identity-snapshot.json`).
- **MCP tool `agentsec_scan`** (13 tools total: **11 read-only + 2 writing**): `path`, `fail_on`, `format` (`json`/`text`/`sarif`), optional `tools`, `repo`, `context`; JSON report parsed into `structuredContent.report`, exit `2` as a successful findings result, scanner `[scan]` progress lines streamed via `notifications/progress` and web jobs.
- **GitHub Action** (`action.yml` + `scripts/action/scan.mjs`, composite, zero npm deps): downloads the pinned release bundle for the runner (checks `checksums.txt` SHA-256, caches in `RUNNER_TOOL_CACHE`), or uses `bundle-dir`; runs `agentsec scan` with JSON + SARIF outputs; appends a findings table to `GITHUB_STEP_SUMMARY`; uploads SARIF with `github/codeql-action/upload-sarif` even when findings fail the scan step; exposes `exit-code`, `sarif-file`, `report-file` outputs. Inputs: `path`, `version`, `bundle-dir`, `fail-on`, `tools`, `sarif-file`, `report-file`, `upload-sarif`, `fail-on-scan-error`.
- **Remote-ready hardening (`agentsec web` and `agentsec mcp serve --http`):**
  - **TLS:** `--tls-cert FILE --tls-key FILE` serve HTTPS (TLS 1.2+, both required, certificate/key loaded at startup); the web GUI sends `Strict-Transport-Security: max-age=31536000` over TLS; `agentsec web healthcheck --ca FILE` verifies private/self-signed certificates. `mcpserver.LoadTLSConfig` validates the pair.
  - **Named role tokens:** `--tokens-file FILE` JSON `{"tokens":[{"name","role":"viewer"|"operator","token"|"sha256"}]}` (unique names, exactly one secret per entry, plaintext hashed in memory, constant-time comparison over all entries). Viewers only see and call the 11 read-only tools and get `403` for uploads and job cancellation; operators keep full access (subject to `--read-only`/`--tools`). Mutually exclusive with `--token`, `--token-file` and the env token.
  - **Audit attribution:** `--audit-log` entries now include `actor` (token name, `default` for a single token, `anonymous` without auth), `role` and `remote_ip` alongside tool/args/exit/error/duration; tokens and headers are never logged.
  - **Prometheus metrics:** `GET /metrics` on the web server (auth required, never rate-limited) exports `agentsec_build_info`, `agentsec_tool_calls_total{tool,status}`, `agentsec_tool_duration_seconds` histogram (`_bucket/_sum/_count`), `agentsec_rate_limited_total`, `agentsec_jobs_active` and `agentsec_jobs_started_total`, keyed only by tool name/status.
- **MCP protocol depth:**
  - **Progress notifications:** `tools/call` with `params._meta.progressToken` streams `notifications/progress` (`progressToken` echoed, increasing `progress`, `message` = tool/recipe/scan output line) over stdio (JSON-RPC lines before the final response) and Streamable HTTP (when `Accept` includes `text/event-stream`, the POST response is an SSE stream of notification messages followed by the final response; otherwise plain JSON). New `Server.HandleStream(ctx, msg, notify)`.
  - **Resources:** `initialize` advertises `resources`; `resources/list` exposes workspace files as `agentsec://workspace/<path>` (regular files only, no symlinks/VCS dirs, 200-entry cap); `resources/read` returns bounded text (≤ 64 KiB, binary rejected, traversal/escape rejected) through the shared `PreviewFile` helper.
  - **Prompts:** `initialize` advertises `prompts`; `prompts/list` + `prompts/get` for `scan-workspace`, `validate-preflight`, `catalog-merge` and `incident` with required-argument validation and rendered MCP tool instructions.
- **Web GUI v3 (`agentsec web`):**
  - **File preview:** `GET /api/preview?path=FILE` returns `{path, size, truncated, binary, text?}` (≤ 64 KiB; NUL/invalid UTF-8 flagged binary without text; dirs/missing/traversal rejected) and the workspace browser adds a **Preview** panel (text only, never HTML). Symlinks are still never followed.
  - **Resumable SSE + job history:** every job SSE frame now carries `id:` (progress line numbers, `result`, `done`); `Last-Event-ID` resumes exactly after the last received frame (numeric line id, `result` or `done`). The GUI tracks the last event id, reconnects up to 6 times with backoff when the stream drops, shows `reconnecting (n)…`, and avoids duplicate lines. `GET /api/jobs` lists retained jobs and `GET /api/jobs/<id>` returns a snapshot (`status, progress[], result`); a **Recent jobs** strip re-opens finished results or attaches to running jobs after a reload.
  - **Role-aware UI:** `/api/tools` includes `actor` and `role`; the top bar shows `role · actor`, viewers get a `viewer · read-only` badge and cannot upload.
  - **Scan action:** the `agentsec_scan` form runs the unified scan over the workspace with JSON report/download.
- **Tests, fuzzing and CI:**
  - `internal/scan`: 5 tests covering aggregation/normalisation, argument construction, targets, fail-on thresholds, tool subsets, no-targets/missing/error handling, repo detection, snapshot discovery, SARIF dedupe/locations and text output.
  - `internal/mcpserver`: new tests for tokens-file validation + viewer/operator enforcement, `agentsec_scan` (JSON/text/SARIF, args, errors, missing scanners), progress notifications (HandleStream, SSE-over-HTTP, stdio) and role attribution over HTTP, resources/prompts/preview bounds, metrics counters, TLS config validation; fuzz targets `FuzzJSONRPCHandle`, `FuzzCleanRel`, `FuzzParseWorkspaceResourceURI`. Fuzzing found and fixed `cleanRel` normalization edge cases (iterated trim+Clean to a fixed point, reject exposed leading `/`); regression corpus saved under `internal/mcpserver/testdata/fuzz/`.
  - `internal/webui`: tests for SSE resume (`Last-Event-ID` line/result/done), live streams, job list/snapshot, preview (truncation, binary, traversal), viewer/operator role enforcement on every endpoint, metrics output, rate-limit counter, TLS serving with HSTS and plain-HTTP rejection.
  - `cmd/agentsec`: `scan` CLI tests (JSON/text/SARIF, outputs, fail-on, tool subset, scanner error, all flag errors), TLS/tokens flag validation, `healthcheck --ca` against TLS, `resolveAuth` env conflicts.
  - `scripts/mcp-smoke-test.py` extended 26 → **31 checks** (agentsec_scan, resources, prompts, stdio + HTTP SSE progress; `--read-only` lists 11); new `scripts/mcp-sdk-test.py` runs **14 SDK checks** with the official Python MCP SDK 2.4.0 over stdio and Streamable HTTP role tokens (now in CI); `scripts/smoke-test.sh` extended 14 → **15 checks** (unified scan report + SARIF).
  - CI `lint` runs `node --check` on the UI and Action scripts, `py_compile` on all Python scripts, and 10s bounded fuzz runs; `bundle-demo` Linux leg runs the SDK conformance test and a local-bundle GitHub Action smoke test; `docker` workflow runs a second container with TLS + viewer/operator tokens (HTTP rejected on TLS port, viewer 11 tools + upload 403, operator 13 tools, `healthcheck --ca`).
- **Docs:** README (`agentsec scan`, GitHub Action, TLS/roles/metrics, new MCP features, updated counts/checks), rewritten `docs/web.md` (role tokens, TLS, `/metrics`, preview, SSE resume, jobs API, limits), refreshed `docs/web-ui.png`, updated `SECURITY.md`/`CONTRIBUTING.md`/integration guides and architecture version pill.

### Changed

- Version bumped to **0.6.0**; Dockerfile default `VERSION`, `compose.yaml` and docs use `ghcr.io/amirhosseing/agentsec:0.6.0`.
- `mcpserver.Server` exposes `HandleStream`, `WithPrincipal`/`PrincipalFrom`, `WithRemoteAddr`, `WithNotifier`, `ToolDefsFor`/`ToolsFor`, `IsReadOnlyTool`, `PreviewFile`, `ListWorkspaceFiles`, `NewSingleToken`, `LoadTokensFile`, `MetricsText`, `LoadTLSConfig`, `HTTPHandlerAuth`/`ServeHTTPWithOptions`; `webui` adds `HandlerAuth`/`ServeWithOptions`.
- `cleanRel` now reaches a fixed point under trim+Clean (fuzz-discovered edge cases with trailing spaces/separators).

## [0.5.0] - 2026-12-20

Web GUI v2 (live streamed progress, run cancellation, workspace browser/upload, report downloads), three new read-only MCP tools (12 tools total), optional audit logging and rate limiting, and concurrent read-only execution.

### Added

- **Three new read-only MCP tools** (shared by MCP stdio, MCP HTTP and the web API; **12 tools total: 10 read-only + 2 writing**, so all eight bundled tools now have at least one MCP action):
  - `agentsec_preflight_check` — offline self-hosted stack config preflight (`preflight check -path <dir> -format json|text -fail-on none [-adapter NAME]`; `path` must exist inside the workspace, `adapter` is validated as a plain name). JSON reports are parsed into `structuredContent.report`.
  - `agentsec_catalog_list` — query an existing agent catalog (`agent-catalog list --catalog <file> --out json|text`; optional `kind`, `text`, `source`, `exposed`, `limit` 0–1000) with parsed `report`.
  - `agentsec_catalog_diff` — compare two catalog JSON files (`agent-catalog diff <old> <new> --out json|text`); exit code 2 (differences) is a successful result with `report`.
- **Web GUI v2 (`agentsec web`)**:
  - **Async jobs + live progress + cancel:** `POST /api/jobs {"tool","arguments"}` returns `202 {"id"}`; `GET /api/jobs/<id>/events` is a Server-Sent Events stream (`event: progress` with each JSON-encoded output line, `event: result` with the MCP `CallResult`, `event: done`), replaying lines for late subscribers; `DELETE /api/jobs/<id>` cancels the job's context (tool exits `124`, `canceled`, and the stream still ends with a result). In-memory store bounded to 32 jobs (oldest evicted/canceled) and 2000 lines per job; 128-bit random hex ids. The GUI streams with `fetch` + `ReadableStream` so the bearer token stays in the `Authorization` header, shows child tool/recipe output while running, and offers a **Cancel** button; synchronous `POST /api/tool/<name>` remains as a compatibility fallback.
  - **Workspace browser + upload:** `GET /api/workspace?path=DIR` lists workspace directories (dirs first, hidden files included, symlinks reported but never followed, 1000-entry cap, `truncated` flag) through `mcpserver.ListWorkspace`; `POST /api/upload?path=FILE[&overwrite=1]` accepts a raw `application/octet-stream` body up to 2 MiB, requires an existing parent inside the workspace, refuses existing files unless `overwrite=1`, never follows or overwrites symlinks/directories (`mcpserver.PrepareUpload`), and returns `403` in `--read-only` mode. The GUI adds a read-only file browser with copy-path and an upload control.
  - **Downloads:** result panel adds **Download output** (`.txt`) and **Download report JSON** (`.json`) client-side Blob downloads alongside copy; new action forms are generated from the schemas of the three new tools.
- **Operations (`agentsec mcp serve` and `agentsec web`)**:
  - `--audit-log FILE` appends one JSON line per tool call (`{time, tool, args (≤ 512 bytes), exit_code, is_error, duration_ms}`) to a file created with mode `0600`. Logging happens in `CallTool`, so stdio, Streamable HTTP and web calls are all covered; tokens and headers are never logged.
  - `--rate-limit N` enables a token bucket (capacity `max(1, N)`, refill `N` tokens/second) on tool-call requests: MCP HTTP `POST /mcp` and the web `POST /api/tool/<name>`, `POST /api/jobs`, `DELETE /api/jobs/<id>` and `POST /api/upload`. Rejections drain the body and answer `429` with `Retry-After: 1`; metadata/listing/SSE GET requests are not throttled.
  - **Concurrency:** `mcpserver.Server` now uses a `sync.RWMutex`; the ten read-only tools take the shared read lock and can run concurrently, while the two writing tools (`agentsec_run_catalog`, `agentsec_run_incident`) take the exclusive lock.
  - **Streaming execution + shared API:** `toolset.CaptureContextStream` streams child stdout/stderr lines to a mutex-serialized emitter and still returns exit `124` on timeout/cancel; `mcpserver` exports `WithProgress(ctx, emit)`, `ToolDefs()`, `CallTool()`, `AllowRequest()`, `ListWorkspace()` and `PrepareUpload()`, and its MCP `tools/call` dispatch routes through `CallTool` so audit/progress/error mapping are shared.
- **Tests and CI:**
  - `internal/mcpserver`: tests for the three new tools (argument construction, JSON report parsing, exit 2 handling, validation failures, missing binaries), audit log JSONL records, rate limiting (`AllowRequest` + HTTP `429`/`Retry-After`), progress streaming (recipe step lines + child output from `WithProgress`), workspace listing/upload confinement.
  - `internal/webui`: tests for `POST /api/jobs` (auth, validation, unknown/disabled tools, read-only rejection), SSE event delivery (`progress`/`result`/`done` + headers), `DELETE` cancel, workspace listing, upload (created/overwrite/type/2 MiB cap/traversal/read-only `403`), rate limiting and auth on every endpoint.
  - `internal/toolset`: tests for `CaptureContextStream` (line streaming, nil emitter, missing binary, timeout exit `124`).
  - `cmd/agentsec`: CLI flag error tests for `--audit-log` and `--rate-limit` on `web` and `mcp serve`; tool-count expectations updated to 12/10.
  - `scripts/mcp-smoke-test.py` extended from 24 to **26 checks** (new tools `agentsec_preflight_check`, `agentsec_catalog_list`, `agentsec_catalog_diff`; `--read-only` now lists 10 tools).
  - CI `lint` job now runs `node --check internal/webui/static/app.js` and `python3 -m py_compile` on the scripts; the Docker `image-smoke` job additionally exercises `/api/workspace`, an SSE job stream and a headless Chrome DOM render of the GUI (stack health 8/8, action forms incl. catalog actions, auth overlay hidden).
- **Docs:** `docs/web.md` rewritten for GUI v2 (new flags, jobs/SSE/workspace/upload API reference, security model, limits), README updated for 12 tools and GUI v2, integration guides/snippets updated to 12 tools and the new flags, architecture diagram version pill bumped.

### Changed

- Version bumped to **0.5.0**; Dockerfile default `VERSION`, `compose.yaml` image tag and docs use `ghcr.io/amirhosseing/agentsec:0.5.0`.
- `mcpserver.CallTool` error strings are now `unknown tool: <name>` / `tool not enabled: <name>` and `tools/call` dispatch shares that path.

## [0.4.0] - 2026-12-20

A browser web GUI and an official Docker image on top of the same nine-tool, workspace-confined MCP tool layer.

### Added

- **Web GUI (`agentsec web`)** — browser interface and JSON API over the same allowlisted tool layer as MCP:
  - **CLI:** `agentsec web [--listen ADDR] [--workspace DIR] [--read-only] [--tools NAMES] [--token TOKEN] [--token-file FILE] [--timeout DUR] [--bin-dir DIR]`. Default listen `127.0.0.1:8080`; non-loopback listens require a token (`AGENTSEC_WEB_TOKEN`, `--token-file` or `--token`; `--token` and `--token-file` are mutually exclusive). `agentsec web healthcheck [--url URL] [--timeout DUR]` probes `/healthz` for container health checks. `agentsec web help` documents flags, API and security model.
  - **Embedded offline SPA** (`internal/webui/static`: `index.html`, `app.js`, `style.css` via `go:embed`; no CDN, no external assets, no inline scripts, no `innerHTML` with dynamic data): token sign-in overlay (sessionStorage), stack-health cards from `agentsec_tools`, doctor runner with pass/fail/missing chips and a *Require all eight tools* switch, action cards generated from each tool's MCP `inputSchema` (required fields first, enum selects, boolean checkboxes, textarea for arrays), result panel with exit-code badge (`OK` / `findings` / `tool error`), duration, copy button, raw output and collapsible pretty-printed `structuredContent.report`.
  - **JSON API:** `GET /healthz` (public liveness), `GET /api/tools` (schema `agentsec.web.tools/v1`: version, workspace, read_only, enabled tools, tool definitions), `POST /api/tool/<name>` (JSON arguments body, returns the MCP `CallResult`). Unknown tool → `404`; disabled tool in read-only/`--tools` mode → `403`; wrong method → `405`; wrong content type → `415`; body > 1 MiB → `413`; tool-level errors stay HTTP `200` with `isError: true`.
  - **Hardening:** strict Content-Security-Policy (`default-src 'self'`, `script-src 'self'`, `frame-ancestors 'none'`, …), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` on API/health, 64 KiB header cap, read/write/idle timeouts, graceful shutdown, bounded request-body drain before HTTP error responses (avoids Windows POST reset races). Bearer token required on every `/api/*` request when configured; without a token (loopback-only) cross-origin browser API requests are rejected; valid bearer requests are allowed through reverse proxies.
  - **Shared tool layer:** `mcpserver.Server` now exports `ToolDefs()`, `CallTool(ctx, name, rawArgs)` and `ReadOnly()`, so the web API and MCP transports use the identical allowlist, workspace confinement, read-only filtering, serialization mutex, timeout and `structuredContent` contract.
  - **Tests:** `internal/webui` covers static assets + CSP/security headers (and asserts no external/inline content), token and origin authorization, `/api/tools`, `/api/tool/<name>` success/error mapping, read-only and `--tools` filtering, body limits, methods and graceful shutdown; `cmd/agentsec` covers web CLI flags, token resolution and `healthcheck` success/503/unreachable cases.
- **Docker image `ghcr.io/amirhosseing/agentsec`** (linux/amd64, linux/arm64):
  - Multi-stage `Dockerfile`: build stage assembles the Linux bundle with `scripts/build-release.sh` + SHA-256-verified `scripts/bundle-tools.sh` and generates the CycloneDX SBOM; runtime stage is `gcr.io/distroless/static-debian12:nonroot` with the bundle in `/app`, empty workspace `/workspace`, writable `/tmp`, `HOME=/tmp`, nonroot UID/GID `65532`, no shell, OCI labels, `EXPOSE 8080`, `ENTRYPOINT ["/app/agentsec"]`, default `CMD ["web", "--listen", "0.0.0.0:8080", "--workspace", "/workspace"]` and a `HEALTHCHECK` using `agentsec web healthcheck`. Base images can be overridden with `GO_IMAGE` / `RUNTIME_IMAGE` build args for mirrors.
  - `compose.yaml`: runs the GUI with port published to `127.0.0.1:8080`, token from `.env` (`AGENTSEC_WEB_TOKEN` required), `${AGENTSEC_WORKSPACE:-./workspace}:/workspace:rw`, read-only root filesystem, noexec/nosuid `/tmp` tmpfs, all capabilities dropped, `no-new-privileges`.
  - `.github/workflows/docker.yml`: on every push/PR builds the image and smoke-tests the container (read-only rootfs, tmpfs `/tmp`, token required → `401` without it, `/healthz`, `/api/tools` 9 tools, `agentsec_tools` 8/8, `agentsec_validate_preflight` clean config, `docker exec ... agentsec web healthcheck`, `agentsec version`); on `v*` tags publishes multi-arch images to GHCR with semver + `latest` tags, SBOM and `provenance: mode=max`.
  - `.dockerignore`, `.env` and `workspace/` gitignore entries, Docker ecosystem added to Dependabot.
- **Docs:** `docs/web.md` (flags, GUI features, API examples, security model, Docker/Compose usage, UID 65532 bind-mount notes, CI/release details, limits), `docs/web-ui.png` screenshot captured from the running GUI, README "Web GUI and Docker" section, updated architecture diagram (v0.4.0, MCP server + web GUI footer).

### Changed

- Version bumped to **0.4.0**.
- Token resolution generalized to `resolveToken(..., envName)` shared by `agentsec mcp serve` (`AGENTSEC_MCP_TOKEN`) and `agentsec web` (`AGENTSEC_WEB_TOKEN`); `resolveMCPToken` remains as a wrapper.
- `agentsec help` lists `agentsec web`; Dockerfile-based builds use the same pinned `tools.lock`/`tools.sha256` inputs as release bundles.

## [0.3.0] - 2026-12-20

MCP v2 (nine tools, annotations, structured results, read-only mode), verifiable releases (pinned digests, SBOM, provenance attestations) and a 3-OS bundle test matrix.

### Added

- **MCP v2 — richer, safer agent surface** (`internal/mcpserver`, `cmd/agentsec/mcp.go`):
  - **Nine allowlisted tools** — the five existing tools plus four read-only scans: `agentsec_trustgate_scan` (offline GitHub Actions → AWS IAM OIDC trust audit; `path`, optional `repo`, `context`, `fail_on`, `format`), `agentsec_preflight_detect_scan` (offline telemetry/AgentIR/OTLP scan using the bundle's rules; `path`, optional `format`, `fail_on`, `output_format`), `agentsec_mcpmap_plan` (offline plan mode only, zero requests, no active probing or inventory writes; `scope`, optional `passive_fixture`, `format`) and `agentsec_aig_analyze` (identity path queries on an existing snapshot; `snapshot`, optional `query`, `fail_on`, `format`). Enum, repo, query ID and path arguments are validated before execution; exit code 2 (findings at threshold) is a successful result, exit 1/timeouts are `isError: true`.
  - **Structured results:** every tool advertises an `outputSchema` and returns `structuredContent` `{tool, exit_code, is_error, output, report?}`. JSON-returning tools parse stdout into `report` and return the pure JSON document as `content[0].text`; recipe/text tools keep their text and `[agentsec exit code: N]` suffix.
  - **Annotations and titles:** MCP `annotations` (`readOnlyHint` true for the seven read-only tools and false for the two writing tools, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) plus human-readable `title` so Hermes, OpenClaw and Open WebUI can auto-approve reads and gate writes.
  - **`--read-only`** exposes only the seven read-only tools; disabled tools disappear from `tools/list` and return JSON-RPC `-32602` (`tool not enabled`). **`--tools a,b,c`** enables only the named tools; unknown, disabled or empty lists fail at startup.
  - **`--token-file FILE`** reads the HTTP bearer token from a file (trimmed); mutually exclusive with `--token`. The docs and examples now use `AGENTSEC_MCP_TOKEN` or `--token-file` so tokens do not appear in process listings.
  - Tool-call logs now include mode and enabled count (for example `read-only, 2/9 tools`); server instructions describe read-only vs writing tools and structured results.
  - HTTP early-error responses (401/403/415) now drain a bounded request body before replying, preventing Windows POST clients from losing the response to a TCP reset; the MCP smoke client talks to 127.0.0.1 through a no-proxy opener so hosted CI proxy settings cannot intercept loopback requests.
- **Release integrity**:
  - `tools.sha256` pins SHA-256 digests for all 40 release assets downloaded by `bundle-tools.sh` plus the three source archives used for `share/` (composed from the tool repositories' published checksums; independently spot-checked). `bundle-tools.sh` verifies every download and source archive with `sha256sum` or `shasum` and fails closed on missing digests or mismatches (`--sha256 FILE` override).
  - `scripts/make-sbom.py` generates a CycloneDX 1.5 SBOM (`sbom.cdx.json`) per bundle: metadata component `agentsec`, the eight tool binaries as components with SHA-256 hashes and sizes, versions from `tools.lock`, and source repository references. The SBOM ships inside each archive and as a separate `agentsec_<version>_<os>_<arch>.cdx.json` release asset.
  - Release publish job now writes `checksums.txt` covering archives and SBOMs, creates GitHub build-provenance attestations (`actions/attest-build-provenance`, permissions `id-token: write`, `attestations: write`) for all archives, SBOMs and `checksums.txt`, and then publishes the release.
  - All GitHub Actions are pinned to full commit SHAs with version comments; added `.github/dependabot.yml` for weekly `gomod` and `github-actions` updates.
  - CI additions: `lint` job running `staticcheck v0.8.2` and `govulncheck v1.11.0`, and `go test -race ./...` on Linux. Removed dead code flagged by staticcheck (`envBinDir`, unused test type) and tightened an unchecked test error.
- **Testing and CI**:
  - `internal/toolset/run_test.go` uses a re-executed helper process (no shell, no compiled fakes) to test `Run`, `Capture`, `CaptureContext` (streams, exit codes, working directory, context timeout/cancel → exit 124) and `VersionOutputContext` (probe success, fallback, no version, canceled context). `internal/toolset` coverage rises from 43.3% to ~93%.
  - `cmd/agentsec` fake helper binaries are now built once per test run and cached instead of being rebuilt for every test, cutting the package test time roughly in half; `cmd/agentsec` coverage ~84%.
  - New MCP tests cover tool annotations/outputSchema/structuredContent, read-only and `--tools` filtering, all nine tools with fake exec (argument construction, JSON report parsing, exit 2 vs exit 1, enum/path validation), `--token-file` resolution, CLI flag errors, and a restricted stdio round-trip.
  - `scripts/mcp-smoke-test.py` extended from 18 to **24 checks** (nine tools, annotations, structuredContent, all four new read-only tools against the real bundle, `--read-only` enforcement, `--token-file` HTTP startup).
  - `bundle-demo` CI job now runs as a matrix on **ubuntu, windows and macos**: builds the bundle for the host target, verifies pinned downloads, generates and validates the SBOM, runs tool discovery, doctor, the 14-check bundle smoke test, the 24-check MCP smoke test and the bundled quickstart (Ubuntu only uploads the artifact).
  - Release workflow sets up Python for SBOM generation and zip packaging and uploads `*.cdx.json` artifacts.

### Changed

- Version bumped to **0.3.0**.
- README, integration guides and architecture diagram updated for v0.3.0, nine MCP tools, read-only mode, token handling, release integrity and the 3-OS matrix. Prefer `AGENTSEC_MCP_TOKEN` or `--token-file` over `--token` in examples.

## [0.2.0] - 2026-12-19

AgentSec can now be used by AI-agent runtimes directly: a built-in MCP server plus integration guides for Hermes Agent, OpenClaw, NanoClaw and Open WebUI.

### Added

- **`agentsec mcp serve` — built-in Model Context Protocol server** (`internal/mcpserver`, zero third-party dependencies):
  - **Transports:** stdio (default; newline-delimited JSON-RPC 2.0) and Streamable HTTP (`--http 127.0.0.1:8765`, single `/mcp` endpoint: POST JSON-RPC, notifications get `202`, `DELETE` → `204`, `GET` → `405` because no GET SSE stream is opened).
  - **Five allowlisted MCP tools:** `agentsec_tools` (resolved tools, paths, sources, versions), `agentsec_doctor` (offline self-tests with `agentsec.doctor/v1` JSON report), `agentsec_validate_preflight` (agent-preflight check + optional catalog stats), `agentsec_run_catalog` (merge artifacts into a catalog JSON file), `agentsec_run_incident` (AgentIR verify + JSON/JSONL/OCSF reports). Results end with `[agentsec exit code: N]`; findings are normal results, setup errors are `isError: true`. There is no generic "run command" tool.
  - **Workspace confinement:** every path argument must be relative to `--workspace` (default: process working directory). Absolute paths, drive prefixes, `..` traversal, and symlinks resolving outside the workspace are rejected before any tool runs. Recipes pass absolute, verified paths and run child processes with the workspace as cwd.
  - **HTTP safeguards:** non-loopback `--http` addresses require `--token` / `AGENTSEC_MCP_TOKEN` (refused otherwise); bearer tokens are compared in constant time; requests with a non-loopback `Origin` header get `403`; 1 MiB body cap; read/write/idle timeouts; graceful shutdown on SIGINT/SIGTERM. `GET` is not an SSE endpoint.
  - **Flags:** `--stdio`, `--http ADDR`, `--workspace DIR`, `--token TOKEN`, `--timeout DUR` (default 2m per tool call), `--bin-dir DIR`. `agentsec mcp help` documents the tools and safety model.
  - **Protocol:** `initialize` echoes the client's requested protocol version and advertises only the `tools` capability. Tested against the official Python MCP SDK `mcp` 2.4.0 over stdio and Streamable HTTP (protocol `2025-11-25`) and with the stdlib-only smoke script over `2025-06-18`.
- **Integrations (`integrations/`)**:
  - [`integrations/README.md`](integrations/README.md) — platform matrix, tool list, safety boundary and compatibility notes.
  - [`integrations/skills/agentsec/SKILL.md`](integrations/skills/agentsec/SKILL.md) — AgentSkills-compatible skill for CLI-driven use (Hermes, OpenClaw, Claude Code-style harnesses).
  - **Hermes Agent:** `integrations/hermes/README.md` + `config.snippet.yaml` (`mcp_servers.agentsec` stdio entry for `~/.hermes/config.yaml`).
  - **OpenClaw:** `integrations/openclaw/README.md` + `config.snippet.json5` (`mcp.servers.agentsec` stdio entry for `~/.openclaw/openclaw.json`, `toolFilter`, `openclaw mcp doctor --probe`).
  - **NanoClaw:** `integrations/nanoclaw/README.md` — host Streamable HTTP bridge with `ncl groups config add-mcp-server --url http://host.docker.internal:8765/mcp --headers ...`, or a Linux bundle mounted for stdio inside the agent container.
  - **Open WebUI:** `integrations/openwebui/README.md` — MCP tool server (type MCP, URL `http://127.0.0.1:8765/mcp`, bearer token).
  - Bundles now ship `integrations/` alongside `docs/` and `examples/`.
- **MCP smoke test:** `scripts/mcp-smoke-test.py <bundle>` — stdlib-only, 18 checks over stdio and Streamable HTTP against the real bundle: handshake, tools/list, all five tools (tools, doctor 8/8, validate-preflight clean + risky findings, workspace escape rejection, catalog import, incident verify/report), HTTP 401/403/202/405/204 behavior. Wired into the CI `bundle-demo` job.
- **Toolset helpers:** `toolset.CaptureContext` (working directory + context cancellation, exit 124 on timeout/cancel) and `toolset.VersionOutputContext` (5s per version probe), with tests.
- **Tests:** `internal/mcpserver` covers JSON-RPC edge cases, tool schemas, tools/doctor/report behavior, recipe execution and path args, workspace/symlink escape rejection for existing inputs and outputs, HTTP auth/origin/content-type/body-limit/methods, loopback address detection, stdio framing, and `ServeHTTP` shutdown. `cmd/agentsec` covers MCP CLI flag validation and a stdio round-trip with no tools installed.

### Changed

- Version bumped to **0.2.0**.
- `agentsec help` lists `agentsec mcp serve`.

## [0.1.0] - 2026-12-19

First unified product release of the Agent Security Stack.

### Added

- **`agentsec` unified CLI** with zero third-party dependencies:
  - Tool passthrough: `agentsec <tool> [args...]` executes the matching sibling binary with unchanged args, stdin/stdout/stderr and exit code; aliases (`agent-catalog`→`catalog`, `detect`→`preflight-detect`, `agent-identity-graph`→`aig`); never uses a shell.
  - Tool registry (`internal/toolset`) for eight tools: `catalog` (agent-catalog), `mcpmap`, `aig`, `agentir`, `trustgate`, `preflight-detect`, `agent-preflight`, `preflight`.
  - Binary resolution order: `--bin-dir` / `AGENTSEC_BIN_DIR` → directory containing `agentsec` (bundle layout) → `PATH`; Windows `.exe` handling; clear missing-binary errors.
  - `agentsec tools [--json]` lists each tool's resolved path, resolution source and probed version.
  - `agentsec doctor [--json] [--require-all]` runs each discovered tool's `doctor` self-test, prints PASS/FAIL/MISSING summary with failing output tails, and returns exit 1 on failures (or missing tools with `--require-all`).
  - `agentsec run <recipe>` with built-in recipes:
    - `catalog <catalog.json> <artifact...>` → agent-catalog import + stats.
    - `incident <case-dir> --out-dir DIR` → agentir verify + analyze report.json / timeline.jsonl / findings.ocsf.json.
    - `validate-preflight <path> [catalog.json]` → agent-preflight check, plus catalog stats when a catalog path is given.
    - Each step prints the exact `agentsec ...` command line; no hidden flags or network access.
  - `agentsec version [--json]`, `agentsec help`.
- **Bundle packaging**:
  - `tools.lock` pins the exact versions bundled by each AgentSec release: agent-catalog 0.1.0, mcpmap 0.4.0, agent-identity-graph/aig 0.5.0, agentir 0.5.0, trustgate 0.1.0, preflight-detect 0.3.0, agent-preflight 1.0.1, preflight 0.5.1.
  - `scripts/build-release.sh` builds `agentsec` for a target; `scripts/bundle-tools.sh` downloads the pinned release binaries for linux/darwin/windows (amd64/arm64 where published) and assembles the bundle directory.
  - Bundled self-test data (`share/aig`, `share/agentir`, `share/preflight-detect`) is fetched from the same pinned source tags; `agentsec doctor` passes `-snapshot`, `-demo` and `-rules`/`-fixtures` pointing into `share/` so all eight tools' offline self-tests pass from any working directory. Verified locally with the real Windows bundle: `8/8` tools available and `doctor --require-all` passed `8/8` (`status: OK`).
  - Release workflow builds and packages five bundles (`agentsec_<version>_<os>_<arch>.tar.gz|zip`) with all eight tools plus `checksums.txt`.
- **Real example, architecture diagram and end-to-end smoke test**:
  - `docs/agentsec-architecture.svg` — architecture/pipeline diagram embedded at the top of the README (bundle → command surface → eight tools → quickstart pipeline).
  - `examples/quickstart.sh` and `examples/quickstart.ps1` — runnable offline walkthrough of all eight tools and all three recipes using synthetic fixtures in `examples/fixtures/` (reserved `demo.test` scope, risky + clean MCP configs, weak Keycloak env, fork-PR-admin workflow). `examples/quickstart-transcript.txt` is the captured real output from the published Windows amd64 release bundle.
  - `scripts/smoke-test.sh <bundle>` — 14-check offline end-to-end test against a real extracted bundle: 8/8 tool discovery, `doctor --require-all`, every tool invoked through `agentsec` (mcpmap plan + active gate, agent-preflight, preflight, trustgate, aig build/analyze/export, agentir collect/verify, preflight-detect test/attack/benign), all three recipes (including idempotent catalog re-import), AgentIR→preflight-detect replay, exit-code propagation and CLI error paths.
  - Release bundles now include `docs/` and `examples/` alongside `share/`, so the archive README, diagram and quickstart are self-contained.
  - Verified locally on Windows with the v0.1.0 bundle: `scripts/smoke-test.sh` PASS (14 checks); `examples/quickstart.sh` and `examples/quickstart.ps1` complete all 11 steps with expected exit codes (agent-preflight 1, trustgate 2, preflight-detect attack fixture 2).
- **CI**: test matrix (ubuntu/windows/macos) using cross-platform Go fake-helper binaries (no shell scripts), plus a `bundle-demo` job that downloads the pinned tool releases, verifies `agentsec tools` reports `8/8`, runs `agentsec doctor --require-all`, runs `scripts/smoke-test.sh` against the bundle, and executes the bundled `examples/quickstart.sh`.
- Unit tests for tool lookup, resolution precedence, Windows naming, recipes (build/format/optional/missing/failing), CLI parsing, doctor aggregation, passthrough aliases/stdin/exit codes, and fakes.
- Docs: README (install, commands, resolution, recipes, why umbrella instead of monorepo rewrite, bundle build, limits), CHANGELOG, CONTRIBUTING, SECURITY, Apache-2.0 license.

### Known limitations

- AgentSec is a distribution and workflow layer, not a code merge: each tool remains in its own repository and release cadence; the bundle pins versions.
- No shell completion yet; no signed bundle metadata/SBOM yet.
- `agentsec doctor` runs each tool's own self-test; cross-tool integration coverage is currently the bundle demo and the catalog/incident recipes.
- Windows arm64 is not bundled (preflight/agent-preflight provide it; other tools do not).

[Unreleased]: https://github.com/Amirhosseing/agentsec/compare/v0.9.2...HEAD
[0.9.2]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.9.2
[0.9.1]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.9.1
[0.9.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.9.0
[0.8.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.8.0
[0.7.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.7.0
[0.6.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.6.0
[0.5.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.5.0
[0.4.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.1.0
