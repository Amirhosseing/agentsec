# AgentSec

**Find risky AI agent and MCP configs before they run.**
Offline. Nothing in your config is executed. Nothing is uploaded.

[![CI](https://github.com/Amirhosseing/agentsec/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agentsec/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agentsec)](https://github.com/Amirhosseing/agentsec/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

![AgentSec scanning an MCP config and reporting a plaintext API key, an unpinned server and an unencrypted endpoint](docs/demo.gif)

## Try it

```sh
brew tap Amirhosseing/agentsec https://github.com/Amirhosseing/agentsec && brew install agentsec
agentsec scan .
```

Or with Docker:

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/amirhosseing/agentsec:0.9.2 scan .
```

Scoop and release archives are covered in [Install](#install). AgentSec is alpha software.

## What it catches

- Plaintext secrets in MCP server configs
- Unpinned MCP server launches and remote HTTP servers
- GitHub Actions workflows that let a fork pull request assume a cloud role
- Weak settings in self-hosted tools such as Keycloak and Authelia

Findings are leads to investigate, not proof that a repository is safe. See [Limits and roadmap](#limits-and-roadmap).

## Add it to CI

`agentsec init .` creates a GitHub workflow that fails pull requests only on new findings. See the [code scanning guide](docs/code-scanning.md).

## How it fits together

![AgentSec architecture: one versioned bundle, one command surface, the eight Agent Security Stack tools and the quickstart pipeline](docs/agentsec-architecture.svg)

AgentSec is the **unified front door** for the agent-security tools I build. Instead of installing and remembering eight binaries, you install one bundle and run:

```sh
agentsec catalog ...          # persistent agents / MCP servers / skills catalog
agentsec mcpmap ...           # authorized external MCP/A2A endpoint discovery
agentsec aig ...              # agent identity & privilege graph
agentsec agentir ...          # offline DFIR for coding agents
agentsec trustgate ...        # CI -> cloud OIDC trust auditor
agentsec preflight-detect ... # detection rules & telemetry replay
agentsec agent-preflight ...  # zero-execution agent/MCP config preflight
agentsec preflight ...        # self-hosted security stack config preflight
```

Each subcommand passes arguments, stdin/stdout/stderr and the exit code straight through to the real tool — no reimplementation, no shell, no argument rewriting. AgentSec itself is an offline Go launcher (zero third-party dependencies) that discovers the sibling binaries from its own directory, `AGENTSEC_BIN_DIR`, or `PATH`.

> AgentSec is a distribution + workflow layer, not a rewrite: the individual repositories remain authoritative for their rules, tests and releases. Each release of AgentSec bundles pinned versions of all eight tools for Linux/macOS/Windows.

Agents can use the bundle directly too: **`agentsec mcp serve`** exposes thirteen allowlisted AgentSec tools (eleven read-only, two writing only inside the workspace) over the Model Context Protocol (stdio or Streamable HTTP) with MCP tool annotations, output schemas and structured results, for **Hermes Agent, OpenClaw, NanoClaw and Open WebUI** — see [Use from agent runtimes](#use-from-agent-runtimes-hermes-openclaw-nanoclaw-and-open-webui).

Need one command for the whole stack? **`agentsec scan`** runs every applicable offline scanner over a repository and merges the findings into one `agentsec.report/v1` JSON report or **SARIF 2.1.0** (usable directly as a **GitHub Action**), and **`agentsec mcp serve`** / **`agentsec web`** expose the same tool layer to agents and browsers. Prefer a browser? **`agentsec web`** serves an offline single-page **web GUI** and JSON API over the same thirteen tools — with the unified scan action, streamed live progress, run cancellation, resumable job history, a workspace file browser with text preview and safe uploads, downloadable reports plus optional TLS and named viewer/operator role tokens — and the official **Docker image** `ghcr.io/amirhosseing/agentsec` packages the bundle, GUI, MCP server and CLI for container hosts — see [Web GUI and Docker](#web-gui-and-docker).

---

## Install

### Release bundle (recommended)

Download the archive for your OS/arch from [Releases](https://github.com/Amirhosseing/agentsec/releases), extract it, and put the directory on `PATH`. The archive contains `agentsec` plus every tool binary next to it:

```text
agentsec_0.9.2_linux_amd64/
  agentsec
  mcpmap
  aig
  agentir
  trustgate
  preflight-detect
  preflight
  agent-preflight
  agent-catalog
  sbom.cdx.json               # CycloneDX 1.5 SBOM of agentsec + the eight pinned tools
  share/                      # demo/rules/fixtures used by bundled doctor self-tests
    aig/examples/demo/snapshot.json
    agentir/examples/demo/home/...
    preflight-detect/{rules,fixtures}/...
  docs/agentsec-architecture.svg
  docs/web.md, docs/web-ui.png # web GUI + Docker guide and screenshot
  examples/                   # runnable offline quickstart (scripts, fixtures, transcript)
    quickstart.sh
    quickstart.ps1
    quickstart-transcript.txt
    fixtures/...
  integrations/               # MCP + skill guides and snippets for Hermes, OpenClaw, NanoClaw, Open WebUI
  schemas/                    # JSON Schema for agentsec.report/v1 (shared report contract)
```

`share/` carries the synthetic demo/rules/fixtures from the pinned source tags (aig, agentir, preflight-detect) so every tool's offline `doctor` runs from any working directory, even though those repositories' own release archives do not include them. `docs/`, `examples/`, `integrations/` and `schemas/` make the architecture diagram, the runnable quickstart, the agent-runtime integration guides and the report JSON Schema self-contained inside the archive. Every tool download is verified against pinned SHA-256 digests in [`tools.sha256`](tools.sha256) during bundle assembly, and each release publishes an SBOM per bundle plus checksums, cosign signatures and build-provenance attestations.

```sh
./agentsec doctor        # run every bundled tool's offline self-test
./agentsec tools         # show discovered tools and how they were found
./agentsec catalog list --catalog catalog.json
```

### Homebrew, Scoop and winget

```sh
brew tap Amirhosseing/agentsec https://github.com/Amirhosseing/agentsec && brew install agentsec
scoop bucket add agentsec https://github.com/Amirhosseing/agentsec && scoop install agentsec
```

This repository doubles as the Homebrew tap (`Formula/agentsec.rb`) and Scoop bucket (`bucket/agentsec.json`); both install the launcher and all eight bundled tool binaries and are refreshed from each release's `checksums.txt` by `scripts/update_packaging.py`. A winget manifest is generated at `packaging/winget/Amirhosseing.Agentsec.yaml` (submission to `microsoft/winget-pkgs` is manual). Shell completions: `agentsec completion bash|zsh|fish|powershell`. See [docs/distribution.md](docs/distribution.md) for install details, MCP Registry publishing and Marketplace steps.

Every release ships `checksums.txt`, a CycloneDX SBOM per archive, keyless cosign signatures (`*.sigstore.json`) and GitHub build-provenance attestations; verify with `sha256sum -c checksums.txt --ignore-missing`, `gh attestation verify <archive> --repo Amirhosseing/agentsec` and `cosign verify-blob --bundle <archive>.sigstore.json --certificate-identity "https://github.com/Amirhosseing/agentsec/.github/workflows/release.yml@refs/tags/v<version>" --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>`.

### From source

```sh
git clone https://github.com/Amirhosseing/agentsec.git
cd agentsec
go build -o bin/agentsec ./cmd/agentsec
```

For local development, point AgentSec at binaries you already built:

```sh
AGENTSEC_BIN_DIR=/path/to/bin ./bin/agentsec tools
# or install the tools on PATH with their normal names
```

`go run ./cmd/agentsec ...` also works.

---

## Real example: one offline run through every tool

Every command below was run through the **`v0.2.0` Windows amd64 bundle** (built with `scripts/build-release.sh` + `scripts/bundle-tools.sh` from the same pinned tool versions as the release); the full captured terminal session is in [`examples/quickstart-transcript.txt`](examples/quickstart-transcript.txt) (252 lines, unedited output with the bundle path shown as `<bundle>`). The demo is fully offline and uses only synthetic fixtures in [`examples/fixtures/`](examples/fixtures) (the reserved `demo.test` domain and `acme/payments`) plus the bundle's own `share/` data. Run it yourself:

```sh
# Linux / macOS / Git Bash — pass the extracted bundle directory
bash examples/quickstart.sh ./agentsec_0.9.2_linux_amd64

# Windows PowerShell
.\examples\quickstart.ps1 -BundleDir .\agentsec_0.9.2_windows_amd64
```

The same flow is asserted end-to-end by [`scripts/smoke-test.sh`](scripts/smoke-test.sh) — 19 checks covering all eight tools, all four recipes, the unified `agentsec scan` (JSON + SARIF + baseline + policy + annotations), `agentsec verify`, expected non-zero exit codes and CLI errors — and runs in CI on Linux, Windows and macOS against the freshly assembled bundle. The MCP server is covered separately by the 33-check `scripts/mcp-smoke-test.py` and the official Python MCP SDK conformance test (`scripts/mcp-sdk-test.py`, 14 checks).

| # | Through `agentsec` | Real observed result | Exit |
|---|---|---|---|
| 1 | `agentsec tools` | `8/8 tools available`, all resolved `(bundled, <version>)` | 0 |
| 2 | `agentsec doctor --require-all` | `passed=8 failed=0 missing=0 total=8` · `status: OK` | 0 |
| 3 | `agentsec mcpmap plan --scope mcpmap/scope.yaml --passive-fixture mcpmap/passive-fixture.json --save-inventory mcpmap-inventory.json` | 2 hosts, 10 candidates, **0 requests**; inventory written | 0 |
| 4 | `agentsec agent-preflight check -path agent-preflight/risky -format text` | 4 findings: 1 error (`mcp/plaintext-secret`) + 3 warnings | 1 |
| 5 | `agentsec preflight check -path keycloak -adapter keycloak` | 1 warning: `keycloak/bootstrap-admin` | 0 |
| 6 | `agentsec trustgate scan trustgate --repo acme/payments --context trustgate/context.json` | 2 critical findings: `TG-003`, `TG-010` | 2 |
| 7 | `agentsec aig build --mcpmap mcpmap-inventory.json --agent-preflight agent-preflight-report.json -o snapshot.json` | `13 nodes, 2 edges` from 2 sources; demo snapshot = 22 findings | 0 |
| 8 | `agentsec run catalog catalog.json mcpmap-inventory.json snapshot.json agent-preflight-report.json` | `Sources: 3`, `Agents: 6`, `MCP servers: 6`, `Linked findings: 8` | 0 |
| 9 | `agentsec agentir collect ...` then `agentsec run incident case-demo --out-dir incident` | 10 artifacts hashed, `10/10` verified, 48 events / 26 findings written to `report.json`, `timeline.jsonl`, `findings.ocsf.json` | 0 |
| 10 | `agentsec preflight-detect test ...` / `scan fixtures/attacks/claude-credential-exfil.jsonl` / `scan incident/report.json --format agentir` | all fixtures pass / 4 findings / 48 events → 26 findings | 0 / 2 / 0 |
| 11 | `agentsec run validate-preflight agent-preflight/clean catalog.json` | `No findings.` + catalog stats (`Agents: 6`) | 0 |

### Selected real output (trimmed where marked `...`)

**Discover and self-test the bundle**

```text
$ agentsec tools
AgentSec 0.2.0 — 8/8 tools available

  catalog           Agent Catalog            ok      <bundle>\agent-catalog.exe (bundled, agent-catalog 0.1.0 (commit dab867f, built 2026-12-18T18:52:47Z))
  mcpmap            MCPMap                   ok      <bundle>\mcpmap.exe (bundled, mcpmap 0.4.0 (commit 24db670, built 2026-12-18T18:09:21Z))
  ...
  preflight         Preflight                ok      <bundle>\preflight.exe (bundled, preflight 0.5.1)

$ agentsec doctor --require-all
AgentSec doctor 0.2.0

  catalog           OK       <bundle>\agent-catalog.exe (bundled)
  ...
  preflight         OK       <bundle>\preflight.exe (bundled)

passed=8 failed=0 missing=0 total=8
status: OK
```

**mcpmap: offline candidate plan with zero target traffic**

```text
$ agentsec mcpmap plan --scope mcpmap/scope.yaml --passive-fixture mcpmap/passive-fixture.json \
    --now 2026-12-19T00:00:00Z --save-inventory mcpmap-inventory.json --out text
MCPMap 0.4.0
Engagement: AGENTSEC-DEMO-2026   mode: plan   generated: 2026-12-19T00:00:00Z
Authorization: Demo Security Lead   valid until: 2099-01-01   contacts: security@demo.test
Scope: domains=demo.test cidrs=203.0.113.0/24
Hosts: 2   Candidates: 10   Requests: 0   Skipped: 0
Assets: MCP=0 A2A=0 OAuthMetadata=0
...
```

**agent-preflight, preflight and trustgate: real findings and real exit codes through `agentsec`**

```text
$ agentsec agent-preflight check -path agent-preflight/risky -format text
ERROR   mcp/plaintext-secret (.mcp.json:7 docs)
        MCP server "docs" stores a literal secret in env.API_KEY
        fix: replace env.API_KEY with a ${API_KEY} reference or a value from a secret manager
...
4 finding(s): 1 error(s), 3 warning(s), 0 note(s)
-> exit code 1 (1 = error-level finding, expected)

$ agentsec preflight check -path keycloak -adapter keycloak -format text -fail-on none
preflight keycloak: keycloak\keycloak.env
WARNING keycloak/bootstrap-admin (keycloak.env:7)
        KC_BOOTSTRAP_ADMIN_PASSWORD is weak or a default placeholder
1 finding(s): 0 error(s), 1 warning(s), 0 note(s)

$ agentsec trustgate scan trustgate --repo acme/payments --context trustgate/context.json --now 2026-12-19T00:00:00Z --out text
Summary: workflows=1 jobs=1 oidc_jobs=1 roles=1 oidc_reachable_roles=1 reachability_paths=1 findings=2 (critical=2 high=0 medium=0 low=0)

Findings:
  [CRITICAL] TG-003-f122fe59  Fork pull request can assume a cloud role
    pull_request_target job deploy-preview in .github/workflows/pr.yml can obtain a subject that role arn:aws:iam::111122223333:role/pr-admin trusts (repo:acme/payments:pull_request)
  [CRITICAL] TG-010-55791d30  Administrator policy attached to role
    role arn:aws:iam::111122223333:role/pr-admin has AdministratorAccess attached (OIDC-reachable from a workflow)
-> exit code 2 (2 = critical findings, expected)
```

**aig: build a graph from the MCPMap inventory and the agent-preflight JSON report**

```text
$ agentsec aig build --mcpmap mcpmap-inventory.json --agent-preflight agent-preflight-report.json -o snapshot.json
aig: built snapshot snapshot.json — 13 nodes, 2 edges, 0 usage events from 2 source(s)

$ agentsec aig analyze snapshot.json --fail-on none --out text
Agent Identity Graph 0.5.0
Nodes: 13   Edges: 2   Usage events: 0   Queries: 10
Findings: 0  (critical 0, high 0, medium 0, low 0)
No identity risk paths found.

$ agentsec aig analyze <bundle>/share/aig/examples/demo/snapshot.json --fail-on none --out text
Agent Identity Graph 0.5.0
Nodes: 44   Edges: 56   Usage events: 7   Queries: 10
Findings: 22  (critical 13, high 6, medium 3, low 0)
```

**Recipe: `agentsec run catalog` merges three artifacts from three tools**

```text
$ agentsec run catalog catalog.json mcpmap-inventory.json snapshot.json agent-preflight-report.json
[1/2] agentsec catalog import --catalog catalog.json mcpmap-inventory.json snapshot.json agent-preflight-report.json
mcpmap-inventory.json: kind=mcpmap agents +4/~0 mcp +2/~0 skills +0/~0 tools +0 findings +0
snapshot.json: kind=aig agents +1/~10 mcp +4/~0 skills +0/~0 tools +0 findings +0
agent-preflight-report.json: kind=agent-preflight agents +1/~0 mcp +0/~0 skills +0/~0 tools +0 findings +0
catalog catalog.json: agents=6 (+6) mcp_servers=6 (+6) skills=0 (+0) findings +0 tools +0
[2/2] agentsec catalog stats --catalog catalog.json
Catalog: catalog.json
Sources: 3
Agents: 6
MCP servers: 6
Skills: 0
Linked findings: 8
...
```

**Recipe: `agentsec run incident`, then `preflight-detect` replays the AgentIR report**

```text
$ agentsec run incident case-demo --out-dir incident
[1/4] agentsec agentir verify case-demo
OK    EV-0001  claude/history.jsonl  ec352ceb39803c6e…
...
OK: 10/10 artifacts verified; no unlisted evidence files
[2/4] agentsec agentir analyze case-demo --fail-on none --out json --output incident/report.json
agentir: 48 event(s), 26 finding(s); report written to incident/report.json
[3/4] agentsec agentir analyze case-demo --fail-on none --out jsonl --output incident/timeline.jsonl
agentir: 48 event(s), 26 finding(s); report written to incident/timeline.jsonl
[4/4] agentsec agentir analyze case-demo --fail-on none --out ocsf --output incident/findings.ocsf.json
agentir: 48 event(s), 26 finding(s); report written to incident/findings.ocsf.json

$ agentsec preflight-detect scan incident/report.json --format agentir \
    --rules <bundle>/share/preflight-detect/rules --fail-on none --out text
Preflight Detect 0.3.0
Files scanned: 1   Events: 48   Sessions: 6   Rules: 25
Findings: 26  (critical 7, high 15, medium 4, low 0, info 0)
```

The **Windows PowerShell** run (`examples\quickstart.ps1 -BundleDir <bundle>`) completed the same 11 steps with the same results, including the expected non-zero exits (1 for agent-preflight, 2 for trustgate and the attack fixture).

---

## Commands

| Command | Purpose |
|---|---|
| `agentsec <tool> [args...]` | Execute a tool with passthrough args/stdin/stdout/stderr and exit code |
| `agentsec tools [--json] [--bin-dir DIR]` | List the tools AgentSec manages, with resolved binary path/source/version |
| `agentsec doctor [--json] [--require-all] [--bin-dir DIR]` | Run each available tool's `doctor` self-test and aggregate results |
| `agentsec run <recipe> [args...] [--out-dir DIR] [--bin-dir DIR]` | Run a documented cross-tool recipe (see below) |
| `agentsec scan [path] [--format text|json|sarif] [--output FILE] [--sarif-output FILE] [--fail-on SEV] [--policy FILE] [--baseline FILE] [--changed-only [--since REF]] [--annotations|--no-annotations] [--tools A,B] [--repo OWNER/REPO] [--trustgate-context FILE] [--timeout DUR]` | Run the unified offline assessment and emit one merged report or SARIF 2.1.0 (exit 2 when findings reach the effective fail-on threshold; `--policy` adds per-path thresholds, allow/override rules and annotations) |
| `agentsec mcp serve [--http ADDR] [--workspace DIR] [--read-only] [--tools NAMES] [--token-file FILE] [--tokens-file FILE] [--tls-cert FILE] [--tls-key FILE] [--audit-log FILE] [--rate-limit N]` | Serve thirteen allowlisted tools as an MCP server over stdio (default) or Streamable HTTP |
| `agentsec web [--listen ADDR] [--workspace DIR] [--read-only] [--tools NAMES] [--token-file FILE] [--tokens-file FILE] [--tls-cert FILE] [--tls-key FILE] [--audit-log FILE] [--rate-limit N]` | Serve the offline browser GUI and JSON API (default `http://127.0.0.1:8080/`) |
| `agentsec baseline create [path] [--output FILE] [--ttl DUR]` | Run a scan and write the baseline (expiry metadata) |
| `agentsec baseline status [FILE] [--json]` | Inspect the baseline (existence, counts, expiry) |
| `agentsec baseline compare [path] [--baseline FILE] [--json]` | Fresh scan vs stored baseline (`agentsec.report.diff/v1`) |
| `agentsec baseline expire [FILE] [--ttl DUR|--clear]` | Set/clear baseline expiry |
| `agentsec baseline prune|clear [FILE]` | Remove findings from the baseline |
| `agentsec web healthcheck [--url URL]` | Probe a running GUI's `/healthz` endpoint (used by the Docker `HEALTHCHECK`) |
| `agentsec tui [--workspace DIR] [--bin-dir DIR]` | Interactive line-oriented terminal dashboard: tools, doctor, scan and the active policy |
| `agentsec completion <bash|zsh|fish|powershell>` | Print a shell completion script for commands and scan flags |
| `agentsec version [--json]` | Print AgentSec version |
| `agentsec help` | Usage |

`--bin-dir DIR` can also be passed before the subcommand (`agentsec --bin-dir DIR <tool> ...`); the environment variable `AGENTSEC_BIN_DIR` is equivalent.

### Tool names and binary resolution

| `agentsec` subcommand | Binary | Aliases | Doctor command |
|---|---|---|---|
| `mcpmap` | `mcpmap` | — | `mcpmap doctor` |
| `aig` | `aig` | `agent-identity-graph` | `aig doctor` |
| `agentir` | `agentir` | — | `agentir doctor` |
| `trustgate` | `trustgate` | — | `trustgate doctor` |
| `preflight-detect` | `preflight-detect` | `detect` | `preflight-detect doctor` |
| `agent-preflight` | `agent-preflight` | — | `agent-preflight doctor` |
| `preflight` | `preflight` | — | `preflight doctor` |
| `catalog` | `agent-catalog` | `agent-catalog` | `agent-catalog doctor` |

Resolution order for a binary:

1. `--bin-dir DIR` or the `AGENTSEC_BIN_DIR` directory (if set);
2. the directory containing the `agentsec` executable (bundled layout);
3. `PATH` (`exec.LookPath`).

On Windows `.exe` is appended automatically. Unknown tool names print a helpful error listing valid names and never execute arbitrary commands.

### `agentsec doctor`

Runs `<tool> doctor` for each discovered tool with output captured per tool and prints a summary table plus tail of failing output. Exit code `1` when any discovered tool's doctor fails or when `--require-all` is set and a tool is missing; otherwise `0`. Missing tools are reported as `missing` and skipped unless `--require-all`. `--json` prints a machine-readable report with schema `agentsec.doctor/v1`.

For bundled installs, AgentSec detects `share/<tool>/` next to the binaries and points `aig doctor` at `-snapshot share/aig/examples/demo/snapshot.json`, `agentir doctor` at `-demo share/agentir/examples/demo/home`, and `preflight-detect doctor` at `-rules share/preflight-detect/rules -fixtures share/preflight-detect/fixtures`. Those tools' own release archives do not include demo/rules/fixtures, so the bundle script fetches them from the same pinned source tags; other tools run plain `<tool> doctor`. Without `share/`, the tools' default repo-relative paths are used.

### `agentsec run` recipes

Recipes are built-in, documented multi-tool workflows (no hidden network access; all steps print the exact commands they execute to stderr and pass streams/exit codes through):

| Recipe | What it does |
|---|---|
| `catalog <catalog.json> <artifact...>` | `agentsec catalog import --catalog <catalog.json> <artifact...>`, then `agentsec catalog stats --catalog <catalog.json>` |
| `incident <case-dir> --out-dir DIR` | `agentsec agentir verify <case-dir>`, then `analyze --fail-on none --out json|jsonl|ocsf` writing `DIR/report.json`, `DIR/timeline.jsonl` and `DIR/findings.ocsf.json` |
| `validate-preflight <path> [catalog.json]` | `agentsec agent-preflight check -path <path>`; when a catalog path is given, also prints `agentsec catalog stats --catalog <catalog.json>` |
| `pipeline <mcpmap-scope> [passive-fixture] --out-dir DIR` | `mcpmap plan --save-inventory DIR/mcpmap-inventory.json`, `aig build --mcpmap DIR/mcpmap-inventory.json -o DIR/snapshot.json`, `catalog import --catalog DIR/catalog.json` and `catalog stats` |

Recipes are intentionally thin: each step invokes the same passthrough runner, so exit codes and output are exactly those of the underlying tools. The `pipeline` recipe chains the MCPMap plan, AIG build and catalog import/stats flow end-to-end (all offline).

### `agentsec scan`

`agentsec scan` is the single-command, offline assessment built from the same five read-only scanners the MCP server exposes. Give it a directory and it runs every applicable scanner, normalises their findings and emits one report:

```sh
agentsec scan .                                   # text summary, exit 2 if findings reach --fail-on high
agentsec scan . --format json --output report.json --sarif-output agentsec.sarif
agentsec scan . --fail-on critical --tools agent-preflight,trustgate
agentsec scan . --policy .agentsec/policy.yml                   # per-path thresholds, allowlist/override rules (owner + expiry)
agentsec scan . --policy .agentsec/policy.yml --annotations     # inline GitHub ::error / ::warning annotations
agentsec scan . --baseline baseline-report.json                 # fail only on new findings
agentsec scan . --changed-only --since origin/main              # only findings in changed files
agentsec scan . --changed-only --since origin/main --baseline baseline-report.json
agentsec scan . --repo acme/payments --trustgate-context trustgate/context.json
```

| Scanner | What it checks | Discovery |
|---|---|---|
| `agent-preflight` | Agent/MCP configuration preflight (literal secrets, unpinned launches, remote HTTP, …) | auto-discovers agent/MCP configs |
| `preflight` | Self-hosted security stack configs (Keycloak, Vaultwarden, Authelia, …) | auto-detects adapters (`-adapter auto`) |
| `trustgate` | GitHub Actions → AWS IAM OIDC trust reachability, role chains and policies | `.github/workflows`, Terraform/CloudFormation; `--repo` defaults to the GitHub `origin` in `.git/config` |
| `preflight-detect` | Agent telemetry, AgentIR reports and OTLP traces via the bundle's rules | auto-discovers `.jsonl/.ndjson/.json/.log` files |
| `aig` | Agent Identity Graph path queries (admin reach, secrets, production blast radius) | auto-discovers JSON files declaring `agent-identity-graph/v1` |

- **Normalised findings** — every finding carries `{tool, rule_id, title, severity, message, file, line?, suggestion?, fingerprint, status?, policy?, fails?}`. `fingerprint` is a stable 32-hex hash of tool, rule, file, message and title (line numbers and scanner versions are excluded); `status` is `new` or `existing` when a baseline is used. With `--policy`, `policy` records the matching rule (`{rule_id, action: allow|override, owner, reason?, expires, original_severity?}`) and `fails` marks the findings that make the scan exit 2. Severities map onto `critical > high > medium > low > info` (`error→high`, `warning→medium`, `note→low`). File paths are workspace-relative POSIX paths.
- **Report `agentsec.report/v1`** — `{schema, version, generated_at, root, fail_on, summary, baseline?, changed_only?, policy?, tools[], findings[]}`; `summary` has per-severity counts, `max_severity`, per-status tool counts, `suppressed`/`overridden`/`failing` counts and the scan `exit_code`. Each tool records `status` (`ran`, `no_targets`, `missing`, `error`), `exit_code`, `findings`, `targets`, `duration_ms` and a short `message`. With `--baseline FILE`, `baseline` reports `{baseline_findings, new, existing, fixed, unverified?, new_critical..new_info, new_max_severity}`; with `--changed-only`, `changed_only` reports `{since, files[], truncated?, dropped_findings}` (findings without a file path are always kept); with `--policy`, `policy` reports `{file, version, rules, path_rules, suppressed, overridden, expired[], warnings?}`. The JSON Schema is published at [`schemas/agentsec.report.v1.schema.json`](schemas/agentsec.report.v1.schema.json).
- **SARIF 2.1.0** — one run whose driver is `AgentSec` and whose rules are deduplicated as `<tool>:<rule_id>`; findings map to `error` (critical/high), `warning` (medium) or `note` (low/info) with file/line locations, severity properties and `partialFingerprints` (`agentsec/v1`). Findings already present in the baseline get a SARIF external `suppressions` entry; policy-allowed findings get a suppression naming the rule, owner and expiry; overridden findings carry `properties.originalSeverity`; run `properties` record baseline/changed-only/policy counters.
- **Exit codes** — `0` clean, `2` at least one finding has `fails: true`, `1` a scanner failed, the policy is invalid or the scan could not run. Without a policy the threshold is `--fail-on` (default `high`); with `--policy`, an explicit `--fail-on` overrides policy thresholds, otherwise the first matching `paths[]` entry applies and then the policy `fail_on` (default `high`). Active `rules[]` suppress findings (allow) or change their severity (override); expired rules are ignored and reported. With `--baseline FILE`, only **new** findings can make the scan exit 2, so a clean baseline re-run exits 0. Use `--require-all` (MCP `require_all`, Action `require-all` enabled by default) to exit 1 if any selected scanner is missing. Unchecked findings remain `unverified`. Baseline creation requires every selected scanner to complete. Use `--tools` to select a subset. Policy and annotation details: [docs/policy.md](docs/policy.md).
- **MCP and web** — the same engine is exposed as the read-only MCP tool `agentsec_scan` (JSON report / text / SARIF, `policy` argument, streaming `[scan]` progress lines) and as the first **Run the full AgentSec scan** action in the web GUI (JSON report with download). The GUI's **Policy & triage** panel lists/edits `.agentsec/policy.yml` waivers (operator only, refused in `--read-only`, audited) and compares two finished scan jobs side by side (new / fixed / changed / unchanged).
- **GitHub Action** — [`action.yml`](action.yml) wraps the same command in a composite action. It downloads the pinned release bundle for the runner, verifies it against `checksums.txt` (SHA-256) and with `gh attestation verify` (GitHub build-provenance attestations), extracts it, runs the scan, writes `agentsec.sarif` + `agentsec-report.json`, appends a findings table to the job summary, emits inline `::error`/`::warning` annotations, posts/updates a sticky findings comment on pull requests and uploads SARIF to code scanning:

```yaml
name: agentsec
on: [push, pull_request]
permissions:
  contents: read
  actions: read           # download the baseline artifact on pull requests
  security-events: write
  pull-requests: write
  attestations: read      # lets gh attestation verify read the release's provenance
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Amirhosseing/agentsec@v0.9.2
        with:
          fail-on: auto                    # PRs: new findings only (>= high); pushes: high
          policy-file: .agentsec/policy.yml
          upload-baseline: "true"          # push to the default branch uploads the baseline artifact
          upload-sarif: "true"             # uploads agentsec.sarif via github/codeql-action/upload-sarif
          comment-pr: "true"               # sticky PR comment with the findings table
          verify-attestation: "true"
```

Inputs: `path` (default `.`), `version` (default `0.9.2`), `bundle-dir` (use a local extracted bundle instead of downloading), `fail-on` (default `auto`: on pull requests compare only new findings against a default-branch baseline artifact while preserving the policy severity threshold (otherwise the built-in `high` floor); `new`; or an explicit `critical`/`high`/`medium`/`low`/`info`/`none` floor), `tools`, `policy-file` (path to an `agentsec.policy/v1` file), `policy-source` (default `auto`: the base commit's policy on pull requests; `head` uses the checkout), `sarif-file` (default `agentsec.sarif`), `report-file` (default `agentsec-report.json`), `baseline-file` (previous `agentsec.report/v1` path or `auto` to download the baseline artifact), `baseline-artifact` (default `agentsec-baseline`), `baseline-ttl` (optional baseline expiry duration, for example `168h`), `changed-only` / `changed-since` (restrict findings to changed files), `merge-sarif` / `merged-sarif-file` / `extra-sarif-dir` (merge SARIF from parallel jobs), `upload-baseline` (default `true`: pushes to the default branch store the report as a workflow artifact), `annotations` (default `true`), `upload-sarif` (default `true`), `verify-attestation` (default `true`; ignored with `bundle-dir`), `comment-pr` (default `true`), `sarif-category` (default `agentsec`, use a distinct value per job in a matrix) and `fail-on-scan-error` (default `true`). Outputs: `exit-code`, `sarif-file`, `report-file`, `comment-url` and `baseline-used`. The SARIF upload, baseline upload, sticky comment and annotations run even when the scan step fails on findings, and the job then fails with the scan's exit code message. `verify-attestation` requires the GitHub CLI (`gh`) on the runner (provided on GitHub-hosted runners) and the `attestations: read` permission so the action-provided `GITHUB_TOKEN` can query attestations; `comment-pr` uses the same token with `pull-requests: write`, and baseline artifact download needs `actions: read`. Pass `bundle-dir` or set `verify-attestation: "false"` to skip the provenance check. Baselines, annotations, matrix jobs and code-scanning triage guidance: [docs/code-scanning.md](docs/code-scanning.md). The Action is Marketplace-ready (`action.yml` metadata); publishing the Marketplace listing is a manual step in the GitHub release UI ([docs/distribution.md](docs/distribution.md)).

### `agentsec verify`, `agentsec init` and `--config`

```sh
agentsec verify dist/bundle                       # offline SHA-256 + size check of every file in sbom.cdx.json
agentsec verify dist/bundle --json                # machine-readable agentsec.verify/v1 report
agentsec init .                                   # scaffold .agentsec/ config, tokens, policy, README and .github/workflows/agentsec.yml
agentsec web --config .agentsec/config.json       # start the GUI from the generated config
agentsec mcp serve --config .agentsec/config.json --http 127.0.0.1:8765
```

- **`agentsec verify [bundle-dir]`** reads the bundle's `sbom.cdx.json` (CycloneDX) and checks the agentsec launcher plus all eight tool binaries against their recorded SHA-256 hashes and sizes without executing them. It fails closed on missing/tampered files, invalid SBOM entries or unsafe `agentsec:bundle-binary` paths (`../`), and exits 1 on any mismatch.
- **`agentsec init [dir] [--force]`** scaffolds a repository without overwriting existing files (unless `--force`): `.agentsec/config.json` (shared server config), `.agentsec/tokens.json` (random operator + `ci-viewer` tokens, mode 0600, tokens never printed), `.agentsec/policy.yml` (valid `agentsec.policy/v1` starter with commented examples), `.agentsec/.gitignore` (ignores tokens/audit log), `.agentsec/README.md` and `.github/workflows/agentsec.yml` using the pinned Action with `fail-on: auto`, `policy-file`, baseline artifact upload, SARIF upload, sticky PR comments and attestation verification (`actions: read` + `attestations: read` permissions included). `agentsec baseline` manages that baseline report (create/status/compare/expire/prune/clear) locally, and the web GUI triage panel can set/clear its expiry and diff it against a finished scan job.
- **`--config FILE`** on `agentsec web` and `agentsec mcp serve` loads a JSON config file (`workspace`, `listen`, `http`, `read_only`, `tools`, `token_file`, `tokens_file`, `tls_cert`, `tls_key`, `timeout`, `bin_dir`, `audit_log`, `rate_limit`). Unknown keys are rejected, `token_file` and `tokens_file` are mutually exclusive, TLS needs both files, and command-line flags always override config values.

### `agentsec mcp serve`

AgentSec can run as a Model Context Protocol server so an AI agent can call it with typed tools instead of shell commands. Zero third-party dependencies; one fixed allowlist of thirteen tools (eleven read-only, two writing inside the workspace):

| MCP tool | Wraps | Access |
|---|---|---|
| `agentsec_tools` | `agentsec tools` data: resolved path, source, version for all eight tools | Read-only |
| `agentsec_doctor` | `agentsec doctor` self-tests, returned as `agentsec.doctor/v1` JSON | Read-only |
| `agentsec_scan` | `agentsec scan` unified assessment: agent-preflight, preflight, trustgate, preflight-detect and aig merged into `agentsec.report/v1` JSON / text / SARIF 2.1.0 | Read-only |
| `agentsec_validate_preflight` | `agentsec run validate-preflight <path> [catalog.json]` | Read-only |
| `agentsec_trustgate_scan` | `trustgate scan <path>` (GitHub Actions + Terraform/CloudFormation AWS IAM OIDC trust audit) | Read-only |
| `agentsec_preflight_detect_scan` | `preflight-detect scan <path>` (Claude/Codex/OpenCode/generic/AgentIR/OTLP input, bundle rules) | Read-only |
| `agentsec_mcpmap_plan` | `mcpmap plan --scope <scope> [--passive-fixture ...]` — plan mode only, zero requests, no active probing | Read-only |
| `agentsec_aig_analyze` | `aig analyze <snapshot>` (identity path queries, optional single query ID) | Read-only |
| `agentsec_preflight_check` | `preflight check <path>` (offline self-hosted stack config preflight; optional `adapter` such as `keycloak`, `format` json/text) | Read-only |
| `agentsec_catalog_list` | `agent-catalog list --catalog <file>` (optional `kind`, `text`, `source`, `exposed`, `limit`) | Read-only |
| `agentsec_catalog_diff` | `agent-catalog diff <old> <new>` (JSON or text; exit 2 is a successful findings result) | Read-only |
| `agentsec_run_catalog` | `agentsec run catalog <catalog.json> <artifact...>` | Writes only the catalog JSON file |
| `agentsec_run_incident` | `agentsec run incident <case-dir> --out-dir <dir>` | Writes only `report.json`, `timeline.jsonl`, `findings.ocsf.json` inside `out_dir` |

```sh
# stdio transport (Hermes Agent, OpenClaw, any stdio MCP client)
agentsec mcp serve --workspace /path/to/projects

# Strictly read-only subset (no writing tools at all)
agentsec mcp serve --read-only --tools agentsec_tools,agentsec_validate_preflight --workspace /path/to/projects

# Streamable HTTP transport at /mcp (Open WebUI, NanoClaw host bridge, remote clients)
# The token comes from the environment (or --token-file) so it never appears in process listings.
export AGENTSEC_MCP_TOKEN="$(openssl rand -hex 32)"
agentsec mcp serve --http 127.0.0.1:8765 --workspace /srv/agent-workspace
# or: agentsec mcp serve --http 127.0.0.1:8765 --token-file /run/secrets/agentsec-token --workspace /srv/agent-workspace
```

Safety boundary:

- **Workspace confinement.** Tool paths must be relative to `--workspace` (default: current directory). Absolute paths, drive prefixes (`C:`), `..` traversal and symlinks resolving outside the workspace are rejected before any tool runs. There is no generic "run any command" MCP tool, and the server never uses a shell.
- **Read-only and allowlist modes.** `--read-only` exposes only the eleven read-only tools; `agentsec_run_catalog` and `agentsec_run_incident` disappear from `tools/list` and are rejected with JSON-RPC `-32602`. `--tools a,b,c` enables exactly the named tools (unknown or disabled names fail at startup). `agentsec_mcpmap_plan` never exposes active probing, scans or inventory writes.
- **HTTP fails closed.** `--http` defaults to loopback; a non-loopback listen without a token is refused at startup. Provide the bearer token through `AGENTSEC_MCP_TOKEN`, `--token-file FILE`, or `--token` (which is visible in process listings); `--token` and `--token-file` are mutually exclusive. Tokens are compared in constant time, browser requests with a non-loopback `Origin` get `403`, request bodies are capped at 1 MiB, and there are read/write/idle timeouts. `GET /mcp` returns `405` (no server-to-client SSE stream); `DELETE` returns `204`.
- **Operations for hosters.** `--audit-log FILE` appends one JSON line per tool call (`{time, tool, args (≤ 512 bytes), exit_code, is_error, duration_ms, actor, role, remote_ip}`) to a `0600` file; tokens are never logged. `--rate-limit N` caps HTTP POST tool calls per second with a token bucket (`429` + `Retry-After: 1`). Read-only tools run concurrently under a shared read lock while the two writing tools serialize under an exclusive lock.
- **TLS and named role tokens.** `--tls-cert FILE --tls-key FILE` serve HTTPS (TLS 1.2+) for both MCP HTTP and the web GUI. `--tokens-file FILE` replaces the single token with named `viewer`/`operator` tokens (`token` or `sha256` entries): viewers only see and call the eleven read-only tools and cannot upload or cancel jobs; audit entries and `/api/tools` carry the token's `name` and `role`.
- **MCP progress, resources and prompts.** `tools/call` with `params._meta.progressToken` streams `notifications/progress` while long tools run (stdio lines and Streamable HTTP SSE responses). `resources/list` + `resources/read` expose workspace files as read-only `agentsec://workspace/<path>` text previews (≤ 64 KiB, binary rejected), and `prompts/list` + `prompts/get` provide reusable templates (`scan-workspace`, `validate-preflight`, `catalog-merge`, `incident`).
- **Structured results, explicit exit codes.** Every tool advertises an `outputSchema` and returns `structuredContent` `{tool, exit_code, is_error, output, report?}` (`report` is the parsed JSON for JSON-returning tools). Security findings are successful results (`isError: false`, `exit_code` 1 or 2) — for JSON reports `content[0].text` is the pure JSON document; for text/recipe tools it ends with `[agentsec exit code: N]`. Missing tools, invalid/escaped paths and failed imports return `isError: true`.
- **Annotations for agent runtimes.** Each tool has a `title` and MCP `annotations` (`readOnlyHint` true for the eleven read-only tools, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) so gateways can auto-approve reads and prompt for writes.
- **MCP protocol.** JSON-RPC 2.0: `initialize` (echoes the client's protocol version, advertises only `tools`), `ping`, `tools/list`, `tools/call`, and notifications (`202` with no body over HTTP, no reply over stdio). Tool call timeout defaults to `2m` (`--timeout`). Tool output may quote untrusted scanned files; server `instructions` tell agents to treat it as data.

Full platform setup and snippets: [`integrations/README.md`](integrations/README.md).

---

## Use from agent runtimes: Hermes, OpenClaw, NanoClaw and Open WebUI

All four runtimes support MCP, so the same `agentsec mcp serve` process works with each — only the connection differs:

| Runtime | Transport to use | Entry point | Guide |
|---|---|---|---|
| **Hermes Agent** | stdio | `mcp_servers.agentsec` in `~/.hermes/config.yaml` (`command: /opt/agentsec/agentsec`, `args: ["mcp","serve","--workspace","..."]`) | [`integrations/hermes/`](integrations/hermes/README.md) |
| **OpenClaw** | stdio | `mcp.servers.agentsec` in `~/.openclaw/openclaw.json` (or Control UI → Settings → MCP); `openclaw mcp doctor agentsec --probe` | [`integrations/openclaw/`](integrations/openclaw/README.md) |
| **NanoClaw** | Streamable HTTP (host bridge) or stdio inside the container | `ncl groups config add-mcp-server --id <group-id> --name agentsec --url http://host.docker.internal:8765/mcp --headers '{"Authorization":"Bearer <token>"}'`, then `ncl groups restart` | [`integrations/nanoclaw/`](integrations/nanoclaw/README.md) |
| **Open WebUI** | Streamable HTTP | Add Tool Server dialog → type **MCP**, URL `http://127.0.0.1:8765/mcp`, Bearer token | [`integrations/openwebui/`](integrations/openwebui/README.md) |

- **CLI + skill route:** runtimes with shell/exec tools (Hermes, OpenClaw, NanoClaw harnesses) can also run `agentsec ...` directly. [`integrations/skills/agentsec/SKILL.md`](integrations/skills/agentsec/SKILL.md) is an AgentSkills-compatible skill that teaches an agent the safe commands, exit codes and authorization rules; copy it into `~/.hermes/skills/` or `<openclaw workspace>/skills/`.
- **Compatibility status:** the MCP server (thirteen tools, annotations, output schemas, structured results, `--read-only`, `--token-file`, `--tokens-file`, TLS, progress notifications, resources, prompts) is verified against the official Python MCP SDK (`mcp` 2.4.0) over stdio and Streamable HTTP (protocol `2025-11-25`; the same Streamable HTTP client Open WebUI uses) by `scripts/mcp-sdk-test.py` in CI, plus the 33-check offline `scripts/mcp-smoke-test.py`. The platform snippets follow the projects' current docs; installing each platform itself was not part of AgentSec's test suite, so verify with the platform's own diagnostics after editing config.
- **Tool policies still apply:** connecting AgentSec does not bypass Hermes, OpenClaw, NanoClaw or Open WebUI tool permissions, approvals or sandboxes.
- **Not yet native (honest limits):** `agentir collect` parses Claude Code, Codex, OpenCode, Gemini CLI, Cursor and Copilot artifacts; it does not yet have dedicated parsers for Hermes/OpenClaw/NanoClaw session formats. `preflight-detect` accepts AgentIR reports, OTLP JSON, Claude/Codex/OpenCode/generic telemetry and OCSF output — generic events work for these runtimes, but vendor-specific telemetry mappings are future work. `agent-preflight` checks standard MCP configs (`.mcp.json`, etc.); runtime-specific config schemas for these four platforms are not yet dedicated rules.

---

## Web GUI and Docker

**`agentsec web`** is a browser interface over the same thirteen allowlisted tools and the same workspace confinement/read-only/role rules as the MCP server. It is one embedded offline page (no CDN, no external assets, strict CSP, no inline scripts) plus a JSON API:

![AgentSec web GUI](docs/web-ui.png)

```sh
# Loopback only, no sign-in needed: open http://127.0.0.1:8080/
agentsec web --workspace /path/to/projects

# Read-only mode (eleven read-only tools) or restricted tool set
agentsec web --listen 127.0.0.1:8080 --read-only --workspace /srv/workspace
agentsec web --tools agentsec_tools,agentsec_validate_preflight,agentsec_trustgate_scan --workspace /srv/workspace

# Non-loopback listens require a token from the environment or a token file
# HTTPS + named role tokens (viewer/operator) for remote access
agentsec web --listen 0.0.0.0:8443 --workspace /workspace \
  --tls-cert /etc/agentsec/cert.pem --tls-key /etc/agentsec/key.pem \
  --tokens-file /etc/agentsec/tokens.json

export AGENTSEC_WEB_TOKEN="$(openssl rand -hex 32)"
agentsec web --listen 0.0.0.0:8080 --workspace /workspace

# Optional operations flags: JSONL audit log and 5 tool calls/second
agentsec web --listen 0.0.0.0:8080 --workspace /workspace \
  --audit-log /var/log/agentsec-audit.jsonl --rate-limit 5
```

The GUI shows **Stack health** (8 tools with version/source/path), **Doctor** (offline self-tests with pass/fail/missing chips), and **Actions** — forms generated from each tool's MCP `inputSchema` for `agentsec_scan`, `agentsec_validate_preflight`, `agentsec_trustgate_scan`, `agentsec_preflight_detect_scan`, `agentsec_mcpmap_plan`, `agentsec_aig_analyze`, `agentsec_preflight_check`, `agentsec_catalog_list`, `agentsec_catalog_diff`, `agentsec_run_catalog` and `agentsec_run_incident`. Runs stream **live progress** over Server-Sent Events (child tool output, recipe step lines and `[scan]` lines) and can be **canceled**; every SSE frame has an `id:` and dropped connections resume with `Last-Event-ID`, and a **Recent jobs** strip re-opens finished results or attaches to running jobs. Results show an exit-code badge, duration, raw output, the parsed `structuredContent.report` JSON, **Copy / Download output** and **Download report JSON**. A read-only **workspace file browser** lists folders/files (symlinks shown, never followed) with copy-path, **Preview** for bounded text previews (≤ 64 KiB, binary flagged) and — for operators outside `--read-only` mode — **Upload** of a file up to 2 MiB into the current directory. `--tokens-file` adds named viewer/operator roles (viewers get a `viewer · read-only` badge and no upload control), `--tls-cert/--tls-key` serve HTTPS with HSTS, and `GET /metrics` exposes Prometheus counters/histograms (tool calls, durations, rate limits, jobs). The JSON API is `GET /healthz`, `GET /metrics`, `GET /api/tools`, `POST /api/tool/<name>`, `GET/POST /api/jobs`, `GET /api/jobs/<id>`, `GET /api/jobs/<id>/events` (SSE, resumable), `DELETE /api/jobs/<id>`, `GET /api/workspace`, `GET /api/preview` and `POST /api/upload` — full reference in [`docs/web.md`](docs/web.md).

### Docker image

`ghcr.io/amirhosseing/agentsec` (linux/amd64 + arm64) contains the SHA-256-verified bundle, web GUI, MCP server, CLI and `sbom.cdx.json`. It runs as nonroot `65532` on distroless (no shell), exposes `8080`, and healthchecks itself with `agentsec web healthcheck`:

```sh
docker run --rm -d --name agentsec \
  -p 127.0.0.1:8080:8080 \
  -e AGENTSEC_WEB_TOKEN="$(openssl rand -hex 32)" \
  -v "$PWD/workspace:/workspace" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges:true \
  ghcr.io/amirhosseing/agentsec:0.9.2
```

Or with the included [`compose.yaml`](compose.yaml):

```sh
echo "AGENTSEC_WEB_TOKEN=$(openssl rand -hex 32)" > .env
mkdir -p workspace
docker compose up --build -d
# open http://127.0.0.1:8080/ and paste the token from .env
```

Because the container listens on `0.0.0.0`, a token is mandatory and the server refuses to start without `AGENTSEC_WEB_TOKEN` (or `--token-file`). The same image also runs the MCP HTTP transport (`docker run ... ghcr.io/amirhosseing/agentsec:0.9.2 mcp serve --http 0.0.0.0:8765 --workspace /workspace`) and the CLI (`docker run --rm ghcr.io/amirhosseing/agentsec:0.9.2 doctor --require-all`). The `docker` workflow builds the image and smoke-tests the container API on every push/PR, and on `v*` tags publishes multi-arch images to GHCR with SBOM and build provenance.

Full flag reference, API examples, security model, bind-mount ownership notes and limits: [`docs/web.md`](docs/web.md).

---

## Why an umbrella CLI instead of a monorepo rewrite?

The eight tools have distinct release cadences, test matrices and threat models (a catalog should not need to rebuild when a detection rule changes; MCPMap's authorization gate should be independently auditable). A small launcher gives the **single-product experience** — one install, one docs entry point, one doctor, one versioned bundle — while keeping each tool's repository, CI, release artifacts and security boundaries intact.

The first concrete "single product" loop is:

```sh
# 1. Discover external endpoints within an authorized scope
agentsec mcpmap scan --scope scope.yaml --active --save-inventory inventory.json
# 2. Correlate into the identity graph
agentsec aig build --mcpmap inventory.json --github github.json --aws aws.json -o snapshot.json
# 3. Merge everything into the catalog
agentsec catalog import --catalog catalog.json inventory.json snapshot.json preflight.json
agentsec catalog list --catalog catalog.json --exposed
agentsec catalog export --catalog catalog.json --out json --output agent-catalog-export.json
```

---

## Development

```sh
go test ./...                 # unit + CLI tests with cross-platform Go fake tools (no network)
go test -race ./...           # race detector (Linux CI job)
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
go test -run='^$' -fuzz=FuzzJSONRPCHandle -fuzztime=10s ./internal/mcpserver
go test -run='^$' -fuzz=FuzzCleanRel -fuzztime=10s ./internal/mcpserver
go run ./cmd/agentsec doctor  # with tools on PATH / AGENTSEC_BIN_DIR
```

### Testing a real bundle

There are five layers of tests, plus CI hardening:

1. **`go test ./...`** — unit/CLI tests in `cmd/agentsec` and `internal/...`. Fake tool binaries are compiled from tiny Go programs once per test run and cached, so no shell scripts are needed and the suite runs on Linux, macOS and Windows. They cover tool lookup/aliases, binary resolution precedence (bin-dir → bundled → PATH, `.exe` naming), doctor aggregation and `--require-all`, passthrough args/stdin/exit codes, recipes (success, missing tool, optional step, failing step), share-data doctor arguments, and error paths. `internal/toolset` tests `Run`/`CaptureContext`/`CaptureContextStream`/`VersionOutputContext` directly with a helper-process binary (streams, live line callbacks, exit codes, working directory, exit 124 on context timeout/cancel, version-probe fallback). `internal/policy` tests the strict YAML-subset parser and JSON policy loader, validation errors (unknown fields, tabs, anchors, missing owner/expires, duplicate ids, bad globs/patterns), glob matching (`**`, `*`, `?`), allow/override precedence, expiry and threshold resolution and deterministic YAML rendering. `internal/scan` tests the unified scan engine with fake scanners: argument construction, JSON parsing/normalisation, workspace-relative paths, no-target/missing/error statuses, `--fail-on` thresholds, AIG snapshot discovery, `.git/config` repo detection, text/JSON/SARIF rendering and rule deduplication, stable fingerprints, baseline classification (new/existing/fixed, legacy reports, exit policy, SARIF suppressions/partialFingerprints), changed-only git filtering (including a real temporary git repository), policy decisions (suppression, overrides, expiry warnings, per-path thresholds, explicit `--fail-on` override, baseline interaction), GitHub annotation escaping, report-to-report diffs and validation of emitted reports against the published JSON Schema. `internal/mcpserver` covers JSON-RPC edge cases, tool schemas, annotations, output schemas, structuredContent, `--read-only`/`--tools` filtering, all thirteen tools (including `agentsec_scan` and the read-only trustgate/detect/mcpmap/aig/preflight/catalog actions and their argument validation), workspace + symlink escape rejection for inputs and outputs, workspace listing/upload/preview, resources/list+read, prompts/list+get, progress notifications (stdio streams and HTTP SSE), role tokens + viewer enforcement + audit attribution, TLS config loading, audit log records, rate limiting (`429` + `Retry-After`), metrics counters/histograms, HTTP auth/origin/content-type/body-limit/method handling, loopback detection, stdio framing, and fuzz seeds for JSON-RPC handling, path confinement (`cleanRel` fixed-point normalization) and resource URIs. `internal/webui` covers the web GUI handler: static assets and CSP/security headers, token/origin authorization, `/api/tools` (including actor/role metadata and viewer filtering), `/api/tool/<name>`, async jobs (create, list, snapshot, SSE replay/live/resume via `Last-Event-ID`, cancel, read-only and viewer rejections, malformed ids), workspace listing, preview (64 KiB truncation, binary, traversal), upload (overwrite rule, 2 MiB cap, viewer/read-only `403`), policy triage (`GET /api/policy`, waiver create/delete with validation, viewer/read-only `403`, audit entries without tokens, broken-policy handling), job diffs (`/api/jobs/{id}/diff?against=...`), rate limiting, `/metrics`, role tokens, read-only/tool filtering, body limits, TLS serving with HSTS and graceful shutdown. `cmd/agentsec` tests MCP and web CLI flags (`--tokens-file`, `--tls-cert`/`--tls-key`, `--audit-log`, `--rate-limit`, `--token-file`, `--config`), token/tokens mutual exclusion, `--config` loading/override/validation, `scan` CLI formats/exit codes (including `--baseline`, `--changed-only`, `--policy` and `--annotations`/`--no-annotations`), `agentsec verify`, `agentsec init` (including the generated policy file and v3 workflow), the `pipeline` recipe errors, `completion` scripts for bash/zsh/fish/powershell, the `tui` dashboard (policy view, tools, validation, EOF), env token resolution and the `web healthcheck` probe including `--ca` against TLS.
2. **`bash scripts/smoke-test.sh <bundle-dir>`** — an offline end-to-end test against a real extracted bundle (the release archive or `dist/bundle`). It needs only the bundle + `examples/fixtures` and asserts **19 checks**: `tools --json` shows 8/8, `doctor --require-all --json` passes 8/8, `agentsec scan` writes a merged `agentsec.report/v1` report + SARIF (exit 2), a `--baseline` re-run exits 0 with existing findings and SARIF suppressions, `--policy` runs suppress all fixture findings (exit 0) and a partial allowlist fails with inline annotations, `agentsec verify` confirms 9/9 bundle files against `sbom.cdx.json`, then every tool is invoked through `agentsec` (mcpmap plan + active-gate, agent-preflight risky/clean, preflight keycloak, trustgate, aig build/analyze/export, agentir collect/verify, preflight-detect test/attack/benign), all four recipes (`run catalog` incl. idempotent re-import, `run incident`, `run validate-preflight`, `run pipeline`), AgentIR→preflight-detect replay, expected exit codes (1, 2, 0), unknown/missing tool errors and `--bin-dir` placement.
3. **`python3 scripts/mcp-smoke-test.py <bundle-dir>`** — stdlib-only, offline **33-check** test of `agentsec mcp serve` against the real bundle: MCP handshake and `tools/list` over stdio and Streamable HTTP, annotations + outputSchema on all thirteen tools, `agentsec_tools` (8/8), `agentsec_doctor --require_all` (8/8 ok), `agentsec_validate_preflight` on clean and risky configs, workspace escape rejection with structured error metadata, `agentsec_trustgate_scan` (2 critical findings, exit_code 2, parsed report), `agentsec_aig_analyze` (parsed JSON report), `agentsec_preflight_detect_scan`, `agentsec_mcpmap_plan`, `agentsec_preflight_check`, `agentsec_run_catalog`, `agentsec_catalog_list` + `agentsec_catalog_diff`, `agentsec_scan` (3 scanners merged, exit 2, parsed `agentsec.report/v1` report) + baseline mode (empty baseline vs previous report, SARIF suppressions) + policy mode (an allowlist rule suppresses 4 findings, exit 0), resources list/read, prompts list/get, stdio + HTTP SSE progress notifications, `agentsec_run_incident` verifying a real demo case and writing JSON/JSONL/OCSF, `--read-only` (11 tools listed, writing tool rejected with `-32602`), HTTP `401` without/with wrong token, `403` for a non-loopback `Origin`, `202` for notifications, `405` for `GET`, `204` for `DELETE`, and startup with `--token-file`.
4. **`python3 scripts/mcp-sdk-test.py <bundle-dir>`** — **14-check** conformance test using the official Python MCP SDK (`mcp==2.4.0`) over stdio and Streamable HTTP with a role tokens file: typed tool/annotation/outputSchema parsing, structuredContent validation, scan progress callbacks (stdio and SSE-over-HTTP), resources, prompts, viewer filtering (11 tools) and viewer rejection of `agentsec_run_catalog` (`-32602`). Runs in the Linux CI leg.
5. **`python3 scripts/action/test-action.py <bundle-dir>`** — **8-scenario** integration test of the GitHub Action runner against a mock GitHub API: a PR scan with findings creates a sticky comment via POST and emits `::error` annotations, an explicit baseline file re-run exits 0 and updates the same comment via PATCH, a push event makes no comment/artifact API calls, a PR with `fail-on: auto` downloads the baseline artifact from the default branch and exits 0, a PR with `fail-on: new` and no artifact logs a notice and falls back to `high` (exit 2), and the policy tests cover waivers, annotations and the medium threshold in automatic mode. Also runs in the Linux CI leg.

CI runs the unit tests on **ubuntu, windows and macos-15-intel** (plus `go test -race` on Linux), a separate `lint` job runs `staticcheck v0.8.2`, `govulncheck v1.11.0`, `node --check` on the embedded UI and GitHub Action script, `python3 -m py_compile` on the scripts and bounded fuzz runs (10s each) for JSON-RPC handling, path confinement and resource URIs, and the `bundle-demo` matrix assembles and smoke-tests the real bundle on **ubuntu, windows and macos-15-intel** — tool discovery, doctor, the 19-check bundle smoke test, the 33-check MCP smoke test, the bundled quickstart and an SBOM check; the Linux leg also runs the 14-check official MCP SDK conformance test, a local-bundle GitHub Action smoke test (SARIF + JSON outputs) and the 6-scenario Action runner integration test against a mock GitHub API. `codeql.yml` and `scorecard.yml` run CodeQL and OpenSSF Scorecard on every repo, and the scheduled `stack-e2e.yml` workflow builds all eight tools from their `main` branches, assembles a bundle from those binaries and runs the smoke, MCP, Action and demo-repository scan checks (nightly and on demand). The `docker` workflow builds the Docker image and smoke-tests the running container's web API on every push/PR (HTTP: read-only rootfs, token required, 13 tools, 8/8 agentsec_tools, clean preflight, workspace listing, SSE job stream, job list/snapshot, file preview, `/metrics`, headless Chrome render of the GUI, healthcheck; TLS + role tokens: HTTP rejected on TLS port, viewer 11 tools + upload `403`, operator 13 tools, `healthcheck --ca`) and publishes multi-arch images to GHCR on `v*` tags. Locally:

```sh
bash scripts/build-release.sh
bash scripts/bundle-tools.sh --os linux --arch amd64 --bundle-dir dist/bundle
bash scripts/smoke-test.sh dist/bundle
python3 scripts/mcp-smoke-test.py dist/bundle
python3 scripts/action/test-action.py dist/bundle
```

Repo layout:

```text
cmd/agentsec/           # CLI, passthrough, doctor, tools, recipes, mcp serve, web GUI server + healthcheck
internal/toolset/       # tool registry + binary resolution + execution (context-aware capture)
internal/recipes/       # built-in recipe definitions and execution
internal/policy/        # agentsec.policy/v1 strict YAML-subset parser, validator, glob matcher, rule evaluation and YAML renderer
internal/scan/          # unified offline scan engine: agent-preflight/preflight/trustgate/preflight-detect/aig discovery, agentsec.report/v1, policy decisions, annotations, report diff, text, SARIF 2.1.0
internal/mcpserver/     # MCP server + shared tool layer: stdio + Streamable HTTP, 13 tools, progress/resources/prompts, TLS/role tokens, confinement, audit/metrics/rate limit
internal/webui/         # embedded offline web GUI (static/), JSON API, resumable SSE jobs, preview, workspace browser/upload, policy triage + job diff API, /metrics, TLS/roles over the mcpserver tool layer
scripts/                # build-release.sh, bundle-tools.sh, smoke-test.sh, mcp-smoke-test.py, mcp-sdk-test.py, make-sbom.py, update_packaging.py, action/scan.mjs, action/test-action.py
examples/               # quickstart.sh/.ps1, fixtures/, captured quickstart-transcript.txt
docs/                   # agentsec-architecture.svg, web.md (web GUI + Docker), policy.md (policy-as-code), code-scanning.md (baseline/annotations/triage), distribution.md (Homebrew/Scoop/winget/MCP Registry), web-ui.png
integrations/           # Hermes, OpenClaw, NanoClaw, Open WebUI guides + snippets; skills/agentsec/SKILL.md
action.yml              # composite GitHub Action v3: verified bundle download, policy, baseline artifact, annotations, sticky PR comment, SARIF upload
Formula/ bucket/         # Homebrew formula and Scoop manifest (this repo is the tap and the bucket)
packaging/winget/       # winget manifest (submission is manual)
server.json             # MCP Registry server description (validated against the registry schema; publishing is manual)
glama.json              # Glama maintainer claim
tools.lock              # pinned tool versions bundled by each release
schemas/                # JSON Schema for agentsec.report/v1, agentsec.policy/v1 examples and schema validation tests
tools.sha256            # pinned SHA-256 digests of every downloaded release asset and source archive
Dockerfile              # multi-stage image: verified bundle + distroless nonroot runtime (web GUI, MCP, CLI)
compose.yaml            # hardened Compose example (read-only rootfs, dropped caps, token from .env)
.github/dependabot.yml  # weekly Dependabot updates for Go modules, GitHub Actions and Docker
.github/workflows/      # ci (tests, race, lint, bundle demo), codeql, scorecard, docker (image smoke + GHCR publish), release (SBOM, checksums, cosign, attestation, packaging manifests), stack-e2e (nightly all-tools-from-main)
```

### Release integrity

- **Pinned versions and digests.** `tools.lock` pins the eight tool versions; `tools.sha256` pins the SHA-256 of all 40 release assets downloaded by `bundle-tools.sh` plus the three source archives used for `share/`. `bundle-tools.sh` fails closed on any missing digest or mismatch (`--sha256 FILE` overrides the digest file; `--lock FILE` the version lock). `tools` itself never downloads at runtime.
- **SBOM per bundle.** `scripts/make-sbom.py` writes a CycloneDX 1.5 `sbom.cdx.json` (metadata component `agentsec`, the eight tool binaries as components with SHA-256 hashes, versions from `tools.lock`, source repositories) into every bundle and publishes it as a separate `agentsec_<version>_<os>_<arch>.cdx.json` release asset.
- **Checksums + build provenance.** The release publish job writes `checksums.txt` covering archives and SBOMs, creates GitHub build-provenance attestations (`actions/attest-build-provenance`) for every archive, SBOM and `checksums.txt`, signs every archive/SBOM/`checksums.txt` with keyless cosign (`*.sigstore.json`), verifies both before publishing, and uploads them to the GitHub release. Verify an artifact with `gh attestation verify <file> --repo Amirhosseing/agentsec` and `cosign verify-blob --bundle <file>.sigstore.json --certificate-identity "https://github.com/Amirhosseing/agentsec/.github/workflows/release.yml@refs/tags/v<version>" --certificate-oidc-issuer https://token.actions.githubusercontent.com <file>`.
- **CI supply chain.** All GitHub Actions are pinned to full commit SHAs with version comments; Dependabot keeps `gomod` and `github-actions` updated weekly; CI runs `staticcheck`, `govulncheck` and the race detector alongside tests.

```sh
# build the launcher and assemble a bundle for linux/amd64 from pinned, checksum-verified releases
bash scripts/build-release.sh                 # -> dist/bundle/agentsec (+ README, LICENSE, docs/, examples/, integrations/)
bash scripts/bundle-tools.sh --os linux --arch amd64 --bundle-dir dist/bundle
python3 scripts/make-sbom.py --bundle dist/bundle --version 0.9.2 --platform linux/amd64
dist/bundle/agentsec doctor --require-all
bash scripts/smoke-test.sh dist/bundle        # 19-check offline end-to-end test (incl. scan, baseline, policy, verify, pipeline)
python3 scripts/mcp-smoke-test.py dist/bundle # 33-check MCP stdio + HTTP test
python3 scripts/action/test-action.py dist/bundle # 8-scenario Action runner test (mock GitHub API)
python3 scripts/mcp-sdk-test.py dist/bundle   # 14-check official MCP SDK 2.4.0 conformance test
node scripts/action/scan.mjs                 # GitHub Action runner (with INPUT_BUNDLE_DIR=dist/bundle)
```

The release workflow builds five bundles: linux/darwin amd64 + arm64 and windows/amd64.

## Limits and roadmap

- AgentSec is a launcher/bundle; a single-tool fix still ships through that tool's own repository and release. The bundle pins versions in `tools.lock`.
- `agentsec doctor` runs each tool's existing self-test. Cross-tool behavior is covered by `scripts/smoke-test.sh` (every tool invoked through the bundle plus all recipes, on synthetic fixtures) rather than by reimplementing tool checks in AgentSec. Bundle packaging supplies the `share/` demo/rules/fixtures the self-tests need; for tools found elsewhere on `PATH`, the tools' default repo-relative paths are used (run `doctor` from the tool repo or point its flags manually).
- The quickstart and smoke test are offline synthetic demos, not real-target assessments: `mcpmap` never sends probe traffic there (`active_probing: false`, zero requests), and trustgate/agent-preflight/preflight findings come from committed synthetic fixtures.
- `run` recipes are thin orchestrations only; they never hide flags or bypass a tool's authorization gate (e.g., `mcpmap` active mode still needs `--active` plus an authorized scope with `active_probing: true`).
- The MCP server is an allowlisted, offline tool surface with path confinement — **not an OS sandbox**. Tools run with the privileges of the `agentsec` process, and workspace checks are path-based (best-effort against concurrent local filesystem races). For untrusted agents, run it under a dedicated OS user or container and keep the workspace narrow.
- The web GUI and MCP HTTP server use the same model: plain HTTP on loopback by default; `--token`/`--token-file` give one shared operator token and `--tokens-file` adds named `viewer`/`operator` tokens with actor attribution in `--audit-log`, but there are still no user accounts, OIDC, per-tool RBAC, per-user workspaces or session cookies, and `--rate-limit N` is optional. `--tls-cert`/`--tls-key` enable HTTPS (TLS 1.2+) without auto-redirect, ACME or reload; otherwise keep it on loopback or behind a TLS reverse proxy and do not expose it directly to the internet. The Docker image defaults to listening on `0.0.0.0:8080` inside the container (hence a token or tokens file is mandatory); publish only to `127.0.0.1` unless you add TLS/auth in front. Bind mounts on Linux need UID `65532` write access for the two writing recipes and GUI uploads. Jobs and their progress lines live in memory (32 jobs / 2000 lines cap, lost on restart), `/metrics` counters reset on restart, and uploads are raw writes up to 2 MiB inside the workspace with no content scanning.
- The web GUI exposes the thirteen allowlisted tools only; arbitrary CLI flags (for example `mcpmap scan --active`) are not available through it. `agentsec scan` runs every scanner over the given directory (preflight-detect ingests `.json/.jsonl/.ndjson/.log`, aig discovers snapshot JSON by schema) — scope `--tools`/`path` to keep reports focused on mixed workspaces.
- Integration guides target the upstream projects' `main` branches as of December 2026; AgentSec's side is tested (Go tests, MCP smoke test, Python MCP SDK), while each platform's own install/onboarding was not executed in AgentSec CI. Platform-specific telemetry/session parsers for Hermes, OpenClaw, NanoClaw and Open WebUI are not yet implemented in `agentir`/`preflight-detect`; use generic events, OTLP or AgentIR input in the meantime.
- Cross-platform bundle builds cover linux/darwin (amd64/arm64) and windows/amd64.
- The GitHub Action downloads the pinned release bundle from GitHub releases, verifies it against `checksums.txt` (SHA-256) and with `gh attestation verify` (when `verify-attestation` is true, the default) before running. Hosted runners need network access and `gh` for that download; pass `bundle-dir` (or a pre-extracted bundle) to skip download/attestation checks. `agentsec verify` checks SBOM hashes/sizes offline but does not verify GitHub attestations itself. Baseline artifacts are per-repository workflow artifacts (newest non-expired artifact for the default branch, retained 30 days, overwritten on each default-branch push); matrix jobs should use distinct `sarif-file`/`report-file`/`sarif-category` values, `comment-pr: "false"` on all but one job and `upload-baseline: "false"` (or one aggregator job).
- **Policy limits:** policies use a strict YAML subset (block mappings/sequences, scalars, quoted strings, flat flow lists, comments; no anchors, tags, block scalars, flow mappings or includes), are capped at 1 MiB / 200 rules / 100 path entries, match workspace-relative POSIX paths case-sensitively, and apply the first matching rule/path entry in declaration order. Waivers carry owner/expiry metadata only (no approval workflow); expired rules are ignored and reported. Allow/override decisions change exit codes, summaries, SARIF suppressions/levels and annotations, not the underlying scanner output.
- **Distribution limits:** Homebrew/Scoop formulas in this repo are refreshed from release checksums by CI (they require the release archives to exist, i.e. the just-published version); winget submission and GitHub Marketplace publishing are manual steps; `server.json` describes the MCP Registry package; the Glama claim is a static claim file. The TUI is a line-oriented menu (no raw-mode full-screen terminal UI), and `agentsec completion` emits static completion scripts rather than dynamic completion of filesystem paths.
- Roadmap: a single-binary Go workspace build, additional recipes (for example AgentIR → Preflight Detect replay), native harness parsers for agent gateways and WebUI/agent chats, native Windows/macOS service packaging, container images per tool, an OIDC/SSO front end for the web GUI, and publishing the GitHub Marketplace listing. The [MCP Registry entry](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.Amirhosseing/agentsec) uses the name `io.github.Amirhosseing/agentsec`.

## Trust and validation

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Amirhosseing/agentsec/badge)](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/agentsec)
[![CodeQL](https://github.com/Amirhosseing/agentsec/actions/workflows/codeql.yml/badge.svg)](https://github.com/Amirhosseing/agentsec/actions/workflows/codeql.yml)

[Official MCP Registry record](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.Amirhosseing/agentsec) · [Official MCP SDK conformance test](scripts/mcp-sdk-test.py) · [Release verification: SBOM, checksums, cosign and provenance](docs/distribution.md#verifying-releases) · [Security scan evidence](docs/security-scans.md) · [OpenSSF Best Practices evidence](docs/openssf-best-practices.md)

These are reproducible checks and discovery links, not a claim that AgentSec is vulnerability-free. Independent MCP-specific scan reports are not yet published. M8ven, Glama, PulseMCP and MCPRush are directories or trust indexes, not security certifications.

**MCPRush listing:**

[![AgentSec MCP on mcprush](https://mcprush.com/badge/amirhosseing-agentsec-mcp/score.svg?theme=light)](https://mcprush.com/to/amirhosseing-agentsec-mcp?ref=badge)

The score badge reports the directory's own listing and scan status; it is not a security validation.

## License

Apache-2.0. See [LICENSE](LICENSE).
