# AgentSec — one CLI for the Agent Security Stack

**Eight focused security tools. One command, one bundle, one workspace.**

[![CI](https://github.com/Amirhosseing/agentsec/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agentsec/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agentsec)](https://github.com/Amirhosseing/agentsec/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)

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
```

`share/` carries the synthetic demo/rules/fixtures from the pinned source tags (aig, agentir, preflight-detect) so every tool's offline `doctor` runs from any working directory, even though those repositories' own release archives do not include them.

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
go test ./...
go vet ./...
go run ./cmd/agentsec doctor   # with tools on PATH / AGENTSEC_BIN_DIR
```

Repo layout:

```text
cmd/agentsec/           # CLI, passthrough, doctor, tools, recipes
internal/toolset/       # tool registry + binary resolution + execution
internal/recipes/       # built-in recipe definitions and execution
scripts/                # build-release.sh (single binary) and bundle-tools.sh (release bundle)
```

### Building a bundle locally

`tools.lock` pins the exact release versions bundled by each AgentSec release. `scripts/build-release.sh` builds the `agentsec` launcher for one target; `scripts/bundle-tools.sh` downloads the pinned tool release binaries (plus the `share/` self-test data from the same pinned source tags) into a bundle directory:

```sh
# build the launcher and assemble a bundle for linux/amd64 from pinned releases
bash scripts/build-release.sh                 # -> dist/bundle/agentsec
bash scripts/bundle-tools.sh --os linux --arch amd64 --bundle-dir dist/bundle
dist/bundle/agentsec doctor --require-all
```

`bundle-tools.sh` downloads from GitHub Releases publicly (no credentials needed); `agentsec` itself never downloads anything at runtime. The release workflow builds five bundles: linux/darwin amd64 + arm64 and windows/amd64. `--lock FILE` can point at an alternative lock file.

## Limits and roadmap

- AgentSec is a launcher/bundle; a single-tool fix still ships through that tool's own repository and release. The bundle pins versions in `tools.lock`.
- `agentsec doctor` runs each tool's existing self-test; it does not add cross-tool integration tests beyond the catalog workflow. Bundle packaging supplies the `share/` demo/rules/fixtures the self-tests need; for tools found elsewhere on `PATH`, the tools' default repo-relative paths are used (run `doctor` from the tool repo or point its flags manually).
- `run` recipes are thin orchestrations only; they never hide flags or bypass a tool's authorization gate (e.g., `mcpmap` active mode still needs `--active` plus an authorized scope with `active_probing: true`).
- Cross-platform bundle builds cover linux/darwin (amd64/arm64) and windows/amd64.
- Roadmap: a single-binary Go workspace build, `agentsec init` workspace scaffolding, recipe expansion (MCPMap → AIG → catalog pipeline, AgentIR → Preflight Detect replay), and signed bundle metadata/SBOM.

## License

Apache-2.0. See [LICENSE](LICENSE).
