# Contributing to AgentSec

Thanks for helping make the Agent Security Stack easier to install and use.

## Safety invariants

- **No shell execution.** Tool binaries are executed directly via `os/exec` with argument arrays; never build shell strings or invoke a shell.
- **No hidden flags or network access in recipes.** Recipes print the exact `agentsec <tool> ...` command for every step and only orchestrate tools; they must not bypass a tool's authorization/scope gates (for example MCPMap active mode still requires an authorized scope and `--active`).
- **No telemetry or auto-download at runtime.** `agentsec` never downloads tools while running; bundles are produced at release/packaging time. The CI `bundle-demo` job downloads pinned release artifacts explicitly.
- **Tests use synthetic fake helper binaries and temp directories only.** No real agent/MCP configs, inventories, credentials or customer data. Fake binaries are built from tiny Go programs so tests run on Windows/macOS/Linux without shell scripts.
- **Deterministic, documented behavior.** Tool order, help text, exit codes and JSON outputs are stable. Unknown subcommands never execute arbitrary commands.
- **MCP server invariants** (`internal/mcpserver`):
  - Only the thirteen allowlisted tools exist (eleven read-only, two writing inside the workspace). Never add a generic "run any command/tool with arbitrary args" MCP tool; expose new read-only tools or recipes explicitly and add them to `readOnlyTools`/`toolNames`. Keep count references (README/docs/tests/smoke scripts/Docker smoke) in sync when the tool list changes. Read-only tools take the shared read lock and may stream progress through `WithProgress`; the two writing tools take the exclusive lock.
  - Every path argument from a model must pass workspace confinement (`resolveExisting`, `resolveOutputFile`, `resolveOutputDir`): relative paths only, no `..`/drive/absolute paths, symlinks must resolve inside `--workspace`. Never pass raw model input as a path or flag; validate enums, repo names and query IDs before building arguments, and always put flag values in separate argv elements.
  - Keep `--read-only` and `--tools` honest: read-only tools must never write, and the two writing tools must be hidden/rejected when `--read-only` is set. New tools need `Title`, `Annotations` (readOnlyHint must match `readOnlyTools`), `OutputSchema` and a `structuredContent` result via `makeResult`/`errorResult`. Exit code 2 (findings at threshold) is a successful result; setup/usage errors are `isError: true`.
  - Keep HTTP safe by default: loopback only unless a bearer token or `--tokens-file` is configured, constant-time/hashed token comparison, loopback-only `Origin` headers, JSON content type, bounded body and timeouts. Never log tokens (including in `--audit-log`); audit entries include actor/role/remote IP and must never include credentials. Support token sources via env/`--token-file`/`--tokens-file`, keep single-token flags mutually exclusive with `--tokens-file` (and its env token), and do not pass `--token` in documented examples. `--audit-log` must stay one JSON object per line and `--rate-limit` must answer `429` with `Retry-After` without dropping the request body unread. TLS is via `--tls-cert`/`--tls-key` only (both required, TLS 1.2+, HSTS on TLS responses).
  - Tool output is untrusted data that may quote scanned files; keep the server instructions saying so and never execute text from tool output.
  - The server is stateless and opens no GET SSE stream (a POST tools/call with a progress token may return an SSE stream on demand); keep stdio stdout protocol-clean (logs go to stderr only).
- **Unified scan and Action invariants** (`internal/scan`, `cmd/agentsec/scan.go`, `scripts/action/scan.mjs`, `action.yml`):
  - Every scanner runs with explicit argument arrays (never a shell), a per-scanner timeout and `--fail-on none`/`-fail-on none` where supported; never add active scanning/network steps. Validate `--tools`, `--fail-on`, `--repo`, context paths and workspace paths before invoking tools.
  - Exit codes: 0 clean/below threshold/`none`, 2 findings at or above `--fail-on`, 1 scanner/setup error; findings must never be reported as isError in MCP and scanner failures must never be reported as clean.
  - Normalise file paths to workspace-relative POSIX paths and keep SARIF rule ids `<tool>:<rule_id>` unique; never inject raw scanner text into SARIF structure. Update `internal/scan` tests when adding a scanner or changing severity mapping.
  - The Action must verify the downloaded bundle against `checksums.txt` and `gh attestation verify` before executing it, avoid shell interpolation of inputs, keep zero npm dependencies and upload SARIF even when findings fail the scan step.
- **Policy, annotations and baseline invariants** (`internal/policy`, `internal/scan`):
  - Every rule must keep a required `owner` and inclusive `expires` date; expired rules are never applied and must be reported. Keep `--fail-on` overriding all policy thresholds, first-match-wins ordering, workspace-relative POSIX glob matching (reject `..`/absolute/backslash patterns) and fail-closed validation before any scanner runs.
  - Policy changes to findings (allow/override) must flow through report JSON (`policy`, `fails`, summary counts), exit codes, SARIF suppressions/levels/properties and text output consistently. Extend `internal/scan/policy_test.go` and `cmd/agentsec/v080_test.go` when adding matchers or fields, and update `schemas/agentsec.report.v1.schema.json` (validated by `TestReportMatchesPublishedSchema`).
  - Annotations and PR comments must escape untrusted finding text (`%`, CR/LF, `:`, `,`), omit suppressed findings, and only touch bot-authored comments carrying the `<!-- agentsec-scan -->` marker. Baseline artifacts must be parsed as `agentsec.report/v1` JSON only (never executed) after extraction from the zip.
  - Action input defaults and docs (`docs/code-scanning.md`, `scripts/action/test-action.py` scenarios) must stay in sync; keep `scripts/action/test-action.py` covering both explicit baselines and downloaded baseline artifacts.
- **Web GUI invariants** (`internal/webui`, `cmd/agentsec/web.go`):
  - The web API tool endpoints must only call `mcpserver.Server.CallTool`; never add an endpoint that runs commands, reads arbitrary files or bypasses workspace confinement, `--read-only` or `--tools` filtering. The only non-tool write endpoints are the policy triage routes (`POST /api/policy/waivers`, `DELETE /api/policy/waivers/<id>`), which may only rewrite `<workspace>/.agentsec/policy.yml` in canonical YAML (validated via `internal/policy`), require an operator token outside `--read-only`, and must record audited actions without tokens. Job diffs are read-only over finished scan job snapshots.
  - Keep the SPA fully embedded and offline: no CDN/external URLs, no inline `<script>` or event-handler attributes, no `innerHTML` with dynamic data (use `textContent`/DOM nodes), strict CSP and security headers.
  - Auth: require the bearer token on `/api/*` when configured (constant-time compare); without a token (loopback only), reject cross-origin `Origin` headers. Never log tokens; prefer env/`--token-file` over `--token` in docs. Keep `/healthz` minimal and public.
  - Keep request hardening: `Content-Type: application/json` for POST (except the raw `application/octet-stream` upload endpoint with its 2 MiB cap), 1 MiB JSON body cap, bounded body drain before early error responses, read/write/idle timeouts, no directory listing from the embedded FS, graceful shutdown.
  - Role tokens and previews: viewers must never see or call writing tools (including via `tools/list` filtering, `/api/tools`, `/api/jobs`, cancel or upload) and must receive `403`/`-32602`. `PreviewFile` returns at most 64 KiB of UTF-8 text and flags binary content; directories and escaping symlinks are rejected. `resources/read` and `/api/preview` must share this helper instead of reading files ad hoc.
  - MCP progress/resources/prompts: `notifications/progress` must echo the caller's `progressToken` with strictly increasing `progress` and only for the current request; `resources/list` must skip symlinks/VCS dirs and cap entries; `prompts/get` must validate required arguments.
  - Jobs (`/api/jobs`) and files (`/api/workspace`, `/api/upload`) must stay confined and bounded: in-memory job store with eviction and a line cap, auth on every endpoint including SSE, cancel only stops the job's context, workspace listing via `mcpserver.ListWorkspace` (no symlink following), uploads via `mcpserver.PrepareUpload` (relative path, existing parent inside the workspace, no symlink/dir targets, refused in `--read-only`). Never serve file contents through the web API.
  - Docker: runtime stays nonroot (UID/GID 65532) on distroless with no shell; the image must keep SHA-256-verified tools, include the SBOM, and run the `HEALTHCHECK`. `compose.yaml` keeps read-only rootfs, dropped capabilities and `no-new-privileges`. The non-loopback container listen is why a token is mandatory.

## Development setup

Requires Go **1.27.5+**. No third-party dependencies.

```sh
git clone https://github.com/Amirhosseing/agentsec.git
cd agentsec

go test ./...
go vet ./...
go run ./cmd/agentsec help
```

To exercise against real tools locally, build or install the tools and point `AGENTSEC_BIN_DIR` at them (or place them next to `agentsec` in a bundle directory).

## Repository layout

| Path | Purpose |
|---|---|
| `cmd/agentsec/` | CLI entrypoint, passthrough, tools, doctor, recipes, `mcp serve`, `web` GUI server + healthcheck, help |
| `internal/toolset/` | Tool registry, binary resolution, passthrough execution, version probing |
| `internal/recipes/` | Built-in recipe definitions and step execution |
| `internal/policy/` | `agentsec.policy/v1` strict YAML-subset parser, validator, glob matcher, rule evaluation, YAML renderer |
| `internal/scan/` | Unified offline scan engine: scanner discovery/execution, finding normalisation, policies, annotations, report diff, `agentsec.report/v1` report, text and SARIF 2.1.0 renderers, repository detection |
| `internal/mcpserver/` | MCP server (stdio + Streamable HTTP), allowlisted tools incl. `agentsec_scan`, workspace confinement, preview/resources/prompts, progress notifications, role tokens/TLS/metrics, audit log/rate limit, HTTP auth/origin safeguards; exported API shared with the web GUI |
| `internal/webui/` | Embedded offline web GUI (`static/index.html`, `app.js`, `style.css`), JSON API, resumable SSE job store (`jobs.go`), preview, workspace browser/upload, `/metrics`, TLS/roles over `mcpserver` |
| `Dockerfile`, `.dockerignore`, `compose.yaml` | Multi-stage image (verified bundle + distroless nonroot runtime) and hardened Compose example |
| `tools.lock` | Pinned tool versions bundled by each release |
| `tools.sha256` | Pinned SHA-256 digests of every downloaded release asset and source archive (verified by `bundle-tools.sh`) |
| `scripts/build-release.sh` | Build `agentsec` for one target and stage README/LICENSE/docs/examples/integrations |
| `scripts/bundle-tools.sh` | Download pinned, checksum-verified tool release binaries and self-test data (`share/`), then assemble a bundle |
| `scripts/smoke-test.sh` | 15-check offline end-to-end test against a real extracted bundle (also run in CI) |
| `scripts/mcp-smoke-test.py` | Stdlib-only 31-check MCP server test over stdio + Streamable HTTP against a real bundle (also run in CI) |
| `scripts/mcp-sdk-test.py` | 14-check conformance test with the official Python MCP SDK (`mcp==2.4.0`) over stdio + Streamable HTTP with role tokens (run on Linux CI) |
| `scripts/action/scan.mjs`, `action.yml` | Composite GitHub Action: verified release-bundle download, `agentsec scan`, SARIF upload and job summary (zero npm dependencies) |
| `scripts/make-sbom.py` | Stdlib-only CycloneDX 1.5 SBOM generator for a bundle (versions from `tools.lock`, binary SHA-256 hashes) |
| `scripts/update_packaging.py` | Refreshes `Formula/agentsec.rb`, `bucket/agentsec.json` and `packaging/winget/Amirhosseing.Agentsec.yaml` from a release `checksums.txt` (run by the release workflow) |
| `Formula/`, `bucket/`, `packaging/winget/`, `server.json`, `glama.json` | Distribution manifests (Homebrew tap, Scoop bucket, winget, MCP Registry/Glama metadata) |
| `docs/policy.md`, `docs/code-scanning.md`, `docs/distribution.md` | Policy reference, baseline/code-scanning guidance, install/verification/publishing guide |
| `.github/dependabot.yml` | Weekly Dependabot updates for Go modules, SHA-pinned GitHub Actions and Docker base images |
| `examples/` | Runnable quickstart (`quickstart.sh`, `quickstart.ps1`), synthetic fixtures, captured transcript |
| `docs/` | `agentsec-architecture.svg`, `web.md` (web GUI + Docker guide), `web-ui.png` screenshot |
| `integrations/` | MCP + skill integration guides and config snippets for Hermes, OpenClaw, NanoClaw and Open WebUI |
| `.github/workflows/` | `ci` (tests, race, lint, 3-OS bundle demo), `docker` (image smoke + GHCR publish), `release` (bundles, SBOM, checksums, attestations) |

## Adding or updating a managed tool

1. Update `toolset.Tools` (name, binary, display name, aliases, doctor args, homepage).
2. Add the tool to `tools.lock` and to `scripts/bundle-tools.sh` (archive vs raw asset naming).
3. Update README tool table/help text, doctor expectations in `cmd/agentsec/main_test.go` if count changes, and CHANGELOG.
4. Ensure the bundle-demo CI job passes with `--require-all` (this is the end-to-end contract).

## Adding a recipe

1. Add a `Recipe` to `recipes.Registry` with a clear description, usage error and step builder.
2. Routes must go through `Step`/`Execute` so every command line is printed to the progress writer and tool streams/exit codes pass through unchanged.
3. Keep recipes thin: do not reimplement tool logic or hide flags; never add network access.
4. Add unit tests (build errors, step args, optional/missing/failing steps) and a CLI test with fake tools; update README and CHANGELOG.
5. Extend `scripts/smoke-test.sh` (and, if user-facing, `examples/quickstart.*` and `examples/quickstart-transcript.txt`) so the recipe is exercised end-to-end against a real bundle in CI. Update the pipeline strip in `docs/agentsec-architecture.svg` if the example flow changed.

## Changing MCP tools, transports or integrations

- MCP tool logic lives in `internal/mcpserver`; CLI parsing for `agentsec mcp serve` lives in `cmd/agentsec/mcp.go`. Add tests for protocol behavior, tool metadata (`title`, `annotations`, `outputSchema`), `structuredContent`, `--read-only`/`--tools` filtering, argument validation, path-escape attempts (existing inputs, new outputs, symlinks) and HTTP auth/origin checks.
- `scripts/mcp-smoke-test.py` is stdlib-only Python and must keep running against a real bundle in CI (`bundle-demo`). Update `EXPECTED_TOOLS`/`WRITE_TOOLS`, checks and the README/CHANGELOG/MCP help counts (currently 13 tools: 11 read-only + 2 writing) when tool names, schemas or results change. `scripts/mcp-sdk-test.py` (official Python SDK 2.4.0) and the GitHub Action smoke steps run in CI too; keep `mcp==2.4.0` pinned in the workflow. Re-verify against the official Python MCP SDK (`mcp` 2.4.0) when touching tool result shapes or protocol handling.
- The web GUI auto-generates action forms from `ToolDefs()`/`inputSchema`; new tools or schema changes should also be checked in `internal/webui` tests and with `node --check internal/webui/static/app.js`. If the Docker image or web API changes, run the `docker` workflow's smoke steps locally (`docker build -t agentsec:ci .` and the container API checks) or rely on the `docker` CI job.
- Platform snippets in `integrations/` describe other projects' configuration formats. Re-check them against the upstream docs before changing them, and say plainly what was tested on the AgentSec side versus what needs to be verified in the platform.

## Release integrity and CI

- `bundle-tools.sh` must keep failing closed: every downloaded release asset and source archive is checked against `tools.sha256`. Never add a download path that skips `verify_sha256`.
- Generate a bundle SBOM with `scripts/make-sbom.py` when testing release packaging; the release workflow puts `sbom.cdx.json` inside each archive, uploads `*.cdx.json` beside the archives, includes them in `checksums.txt`, attests all archives, SBOMs and `checksums.txt` with `actions/attest-build-provenance`, signs them with keyless cosign (`*.sigstore.json`), and verifies both before publishing. After publishing it refreshes the Homebrew/Scoop/winget manifests with `scripts/update_packaging.py` and commits them to `main`.
- GitHub Actions must stay pinned to full commit SHAs with a version comment. Dependabot updates the pins; do not replace them with floating tags.
- CI runs `go vet`, `go test ./...` on Ubuntu/Windows/macOS, `go test -race` on Linux, `staticcheck v0.8.2`, `govulncheck v1.11.0`, `node --check` on the UI and Action scripts, `python3 -m py_compile` on all Python scripts, bounded 10s fuzz runs for JSON-RPC/path/resource handling, the bundle demo matrix (assembly with checksum verification, SBOM check, doctor, bundle smoke, MCP smoke, quickstart; plus on Linux the official MCP SDK conformance test, local-bundle GitHub Action smoke and the 6-scenario Action runner test) on ubuntu, windows and macos-15-intel, plus CodeQL, OpenSSF Scorecard and the nightly `stack-e2e` workflow that builds all eight tools from their `main` branches and scans both demo repositories. The `docker` workflow builds the image and smoke-tests two containers on every push/PR (HTTP API incl. SSE/workspace/jobs/preview/metrics/headless Chrome; TLS + viewer/operator role tokens incl. upload refusal and `healthcheck --ca`); on `v*` tags it publishes multi-arch images to `ghcr.io/amirhosseing/agentsec` with SBOM and provenance. Keep those jobs green before tagging a release.
- Release tags now trigger two workflows: `release` (bundles, SBOMs, checksums, attestations, cosign signatures, manifest refresh) and `docker` (image smoke + GHCR publish). Keep `Dockerfile`'s default `VERSION`, `compose.yaml`'s image tag and the README/docs version strings in sync with `internal/version/version.go` at release time.

## Quickstart, smoke test and fixtures

- `examples/fixtures/` and everything used by the quickstart/smoke test must stay synthetic: reserved domains only (`demo.test`, `*.example.test`), fake account IDs/ARNs, no real secrets or customer data. The "literal secret" in `examples/fixtures/agent-preflight/risky/.mcp.json` is a clearly fake placeholder used to trigger `mcp/plaintext-secret`.
- `examples/quickstart-transcript.txt` must be real, captured output from a published release bundle (not hand-written). Re-capture it when tool versions or the quickstart output change; keep the bundle path sanitized as `<bundle>`.
- The smoke test must remain offline and must never write outside its temp directory. `mcpmap` checks use the scope with `active_probing: false` and a passive fixture, so zero requests are sent.

## Updating bundled versions

1. Verify the new tool release exists with the expected asset names for all five targets (`linux/darwin` amd64/arm64, `windows/amd64`).
2. Update `tools.lock` and refresh `tools.sha256`: copy the digests for the downloaded assets from each tool repository's published `checksums.txt` / `SHA256SUMS` into `tools.sha256` and, when `share/` data is used, download the new tag's source tarball and pin its SHA-256 as well. Spot-check at least one downloaded asset against its published checksum.
3. Run `bash scripts/bundle-tools.sh --os linux --arch amd64 --bundle-dir /tmp/bundle` locally (it verifies every digest), then `agentsec doctor --require-all`, `scripts/smoke-test.sh`, `scripts/mcp-smoke-test.py` and `python3 scripts/make-sbom.py`.
4. If a tool changes its doctor command, MCP wrapper arguments or asset naming, update `toolset.Tools`/`bundle-tools.sh`/`internal/mcpserver` and tests; bump `internal/version/version.go` and `CHANGELOG.md` for an AgentSec release.

## Code style

- `gofmt -w cmd internal`, `go vet ./...`, `go test ./...`.
- Comments explain non-obvious resolution/streaming behavior; no dead code or TODO placeholders.
- Conventional commits: `feat(toolset):`, `feat(recipes):`, `feat(bundle):`, `fix(cli):`, `docs:`, `ci:`.

## Pull request checklist

- [ ] `go test ./...`, `go test -race ./...`, `go vet ./...`, staticcheck and govulncheck pass.
- [ ] `agentsec help`, `agentsec mcp help` and `agentsec version` look right.
- [ ] Fake-tool/helper-process tests cover any new passthrough/recipe/doctor/MCP behavior.
- [ ] `tools.lock`, `tools.sha256`, `bundle-tools.sh` and the SBOM generator match if a bundled version changed.
- [ ] MCP smoke test, bundle smoke test and SBOM check pass against a freshly assembled bundle.
- [ ] `node --check internal/webui/static/app.js` and `node --check scripts/action/scan.mjs` pass; web UI changes are checked in a browser and never use inline scripts/external assets.
- [ ] Fuzz targets (`FuzzJSONRPCHandle`, `FuzzCleanRel`, `FuzzParseWorkspaceResourceURI`) pass with `-fuzztime=10s`.
- [ ] Dockerfile / compose / web API changes pass the `docker` workflow smoke test.
- [ ] GitHub Actions stay SHA-pinned; no secrets or `--token` values in documented examples.
- [ ] No real tool inventories/configs, credentials or customer data included.

## Community expectations

Be precise and kind. The unified CLI is only trustworthy if passthrough is transparent and exit codes are exact; prefer explicit errors over clever fallbacks.
