# AgentSec — one CLI for the Agent Security Stack

**Eight focused security tools. One command, one bundle, one workspace.**

[![CI](https://github.com/Amirhosseing/agentsec/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agentsec/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agentsec)](https://github.com/Amirhosseing/agentsec/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)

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

---

## Install

### Release bundle (recommended)

Download the archive for your OS/arch from [Releases](https://github.com/Amirhosseing/agentsec/releases), extract it, and put the directory on `PATH`. The archive contains `agentsec` plus every tool binary next to it:

```text
agentsec_0.1.0_linux_amd64/
  agentsec
  mcpmap
  aig
  agentir
  trustgate
  preflight-detect
  preflight
  agent-preflight
  agent-catalog
  share/                      # demo/rules/fixtures used by bundled doctor self-tests
    aig/examples/demo/snapshot.json
    agentir/examples/demo/home/...
    preflight-detect/{rules,fixtures}/...
  docs/agentsec-architecture.svg
  examples/                   # runnable offline quickstart (scripts, fixtures, transcript)
    quickstart.sh
    quickstart.ps1
    quickstart-transcript.txt
    fixtures/...
```

`share/` carries the synthetic demo/rules/fixtures from the pinned source tags (aig, agentir, preflight-detect) so every tool's offline `doctor` runs from any working directory, even though those repositories' own release archives do not include them. `docs/` and `examples/` make the architecture diagram and the runnable quickstart self-contained inside the archive.

```sh
./agentsec doctor        # run every bundled tool's offline self-test
./agentsec tools         # show discovered tools and how they were found
./agentsec catalog list --catalog catalog.json
```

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

Every command below was run through the **published `v0.1.0` Windows amd64 release bundle**; the full captured terminal session is in [`examples/quickstart-transcript.txt`](examples/quickstart-transcript.txt) (251 lines, unedited output with the bundle path shown as `<bundle>`). The demo is fully offline and uses only synthetic fixtures in [`examples/fixtures/`](examples/fixtures) (the reserved `demo.test` domain and `acme/payments`) plus the bundle's own `share/` data. Run it yourself:

```sh
# Linux / macOS / Git Bash — pass the extracted bundle directory
bash examples/quickstart.sh ./agentsec_0.1.0_linux_amd64

# Windows PowerShell
.\examples\quickstart.ps1 -BundleDir .\agentsec_0.1.0_windows_amd64
```

The same flow is asserted end-to-end by [`scripts/smoke-test.sh`](scripts/smoke-test.sh) — 14 checks covering all eight tools, all three recipes, expected non-zero exit codes and CLI errors — and runs in CI on every push against the freshly downloaded bundle.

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
AgentSec 0.1.0 — 8/8 tools available

  catalog           Agent Catalog            ok      <bundle>\agent-catalog.exe (bundled, agent-catalog 0.1.0 (commit dab867f, built 2026-12-18T18:52:47Z))
  mcpmap            MCPMap                   ok      <bundle>\mcpmap.exe (bundled, mcpmap 0.4.0 (commit 24db670, built 2026-12-18T18:09:21Z))
  ...
  preflight         Preflight                ok      <bundle>\preflight.exe (bundled, preflight 0.5.1)

$ agentsec doctor --require-all
AgentSec doctor 0.1.0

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

Recipes are intentionally thin: each step invokes the same passthrough runner, so exit codes and output are exactly those of the underlying tools. New recipes are added as cross-tool workflows mature (e.g., `mcpmap → aig build --mcpmap → agent-catalog import`).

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
go vet ./...
go run ./cmd/agentsec doctor  # with tools on PATH / AGENTSEC_BIN_DIR
```

### Testing a real bundle

There are two layers of tests:

1. **`go test ./...`** — fast unit/CLI tests in `cmd/agentsec` and `internal/...`. Fake tool binaries are compiled from tiny Go programs into temp dirs, so no shell scripts are needed and the suite runs on Linux, macOS and Windows. They cover tool lookup/aliases, binary resolution precedence (bin-dir → bundled → PATH, `.exe` naming), doctor aggregation and `--require-all`, passthrough args/stdin/exit codes, recipes (success, missing tool, optional step, failing step), share-data doctor arguments, and error paths.
2. **`bash scripts/smoke-test.sh <bundle-dir>`** — an offline end-to-end test against a real extracted bundle (the release archive or `dist/bundle`). It needs only the bundle + `examples/fixtures` and asserts **14 checks**: `tools --json` shows 8/8, `doctor --require-all --json` passes 8/8, then every tool is invoked through `agentsec` (mcpmap plan + active-gate, agent-preflight risky/clean, preflight keycloak, trustgate, aig build/analyze/export, agentir collect/verify, preflight-detect test/attack/benign), all three recipes (`run catalog` incl. idempotent re-import, `run incident`, `run validate-preflight`), AgentIR→preflight-detect replay, expected exit codes (1, 2, 0), unknown/missing tool errors and `--bin-dir` placement.

CI runs the smoke test in its `bundle-demo` job on every push and pull request; locally:

```sh
bash scripts/build-release.sh
bash scripts/bundle-tools.sh --os linux --arch amd64 --bundle-dir dist/bundle
bash scripts/smoke-test.sh dist/bundle
```

Repo layout:

```text
cmd/agentsec/           # CLI, passthrough, doctor, tools, recipes
internal/toolset/       # tool registry + binary resolution + execution
internal/recipes/       # built-in recipe definitions and execution
scripts/                # build-release.sh, bundle-tools.sh, smoke-test.sh
examples/               # quickstart.sh/.ps1, fixtures/, captured quickstart-transcript.txt
docs/                   # agentsec-architecture.svg (README diagram)
tools.lock              # pinned tool versions bundled by each release
```

### Building a bundle locally

`tools.lock` pins the exact release versions bundled by each AgentSec release. `scripts/build-release.sh` builds the `agentsec` launcher for one target; `scripts/bundle-tools.sh` downloads the pinned tool release binaries (plus the `share/` self-test data from the same pinned source tags) into a bundle directory:

```sh
# build the launcher and assemble a bundle for linux/amd64 from pinned releases
bash scripts/build-release.sh                 # -> dist/bundle/agentsec (+ README, LICENSE, docs/, examples/)
bash scripts/bundle-tools.sh --os linux --arch amd64 --bundle-dir dist/bundle
dist/bundle/agentsec doctor --require-all
bash scripts/smoke-test.sh dist/bundle        # 14-check offline end-to-end test
```

`bundle-tools.sh` downloads from GitHub Releases publicly (no credentials needed); `agentsec` itself never downloads anything at runtime. The release workflow builds five bundles: linux/darwin amd64 + arm64 and windows/amd64. `--lock FILE` can point at an alternative lock file.

## Limits and roadmap

- AgentSec is a launcher/bundle; a single-tool fix still ships through that tool's own repository and release. The bundle pins versions in `tools.lock`.
- `agentsec doctor` runs each tool's existing self-test. Cross-tool behavior is covered by `scripts/smoke-test.sh` (every tool invoked through the bundle plus all recipes, on synthetic fixtures) rather than by reimplementing tool checks in AgentSec. Bundle packaging supplies the `share/` demo/rules/fixtures the self-tests need; for tools found elsewhere on `PATH`, the tools' default repo-relative paths are used (run `doctor` from the tool repo or point its flags manually).
- The quickstart and smoke test are offline synthetic demos, not real-target assessments: `mcpmap` never sends probe traffic there (`active_probing: false`, zero requests), and trustgate/agent-preflight/preflight findings come from committed synthetic fixtures.
- `run` recipes are thin orchestrations only; they never hide flags or bypass a tool's authorization gate (e.g., `mcpmap` active mode still needs `--active` plus an authorized scope with `active_probing: true`).
- Cross-platform bundle builds cover linux/darwin (amd64/arm64) and windows/amd64.
- Roadmap: a single-binary Go workspace build, `agentsec init` workspace scaffolding, recipe expansion (MCPMap → AIG → catalog pipeline, AgentIR → Preflight Detect replay), and signed bundle metadata/SBOM.

## License

Apache-2.0. See [LICENSE](LICENSE).
