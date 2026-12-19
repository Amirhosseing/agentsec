# Changelog

All notable changes to AgentSec are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned

- Single-binary workspace build (compile tool CLIs into one binary) if the tool repos converge on shared library packages.
- `agentsec init` workspace scaffolding and config file.
- Additional recipes: `mcpmap → aig build --mcpmap → catalog import` pipeline, AgentIR → Preflight Detect replay.
- Signed bundle metadata, SBOM per archive, SLSA provenance.
- Shell completion (`agentsec completions bash|zsh|fish|powershell`).
- Windows arm64 bundle when all tools publish that asset.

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

[Unreleased]: https://github.com/Amirhosseing/agentsec/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Amirhosseing/agentsec/releases/tag/v0.1.0
