# Contributing to AgentSec

Thanks for helping make the Agent Security Stack easier to install and use.

## Safety invariants

- **No shell execution.** Tool binaries are executed directly via `os/exec` with argument arrays; never build shell strings or invoke a shell.
- **No hidden flags or network access in recipes.** Recipes print the exact `agentsec <tool> ...` command for every step and only orchestrate tools; they must not bypass a tool's authorization/scope gates (for example MCPMap active mode still requires an authorized scope and `--active`).
- **No telemetry or auto-download at runtime.** `agentsec` never downloads tools while running; bundles are produced at release/packaging time. The CI `bundle-demo` job downloads pinned release artifacts explicitly.
- **Tests use synthetic fake helper binaries and temp directories only.** No real agent/MCP configs, inventories, credentials or customer data. Fake binaries are built from tiny Go programs so tests run on Windows/macOS/Linux without shell scripts.
- **Deterministic, documented behavior.** Tool order, help text, exit codes and JSON outputs are stable. Unknown subcommands never execute arbitrary commands.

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
| `cmd/agentsec/` | CLI entrypoint, passthrough, tools, doctor, recipes, help |
| `internal/toolset/` | Tool registry, binary resolution, passthrough execution, version probing |
| `internal/recipes/` | Built-in recipe definitions and step execution |
| `tools.lock` | Pinned tool versions bundled by each release |
| `scripts/build-release.sh` | Build `agentsec` for one target and stage README/LICENSE/docs/examples |
| `scripts/bundle-tools.sh` | Download pinned tool release binaries and self-test data (`share/`), then assemble a bundle |
| `scripts/smoke-test.sh` | 14-check offline end-to-end test against a real extracted bundle (also run in CI) |
| `examples/` | Runnable quickstart (`quickstart.sh`, `quickstart.ps1`), synthetic fixtures, captured transcript |
| `docs/` | `agentsec-architecture.svg`, the diagram embedded in the README (keep it in sync with tool/recipe changes) |
| `.github/workflows/` | CI test matrix + bundle demo (doctor, smoke test, quickstart); release bundle workflow |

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

## Quickstart, smoke test and fixtures

- `examples/fixtures/` and everything used by the quickstart/smoke test must stay synthetic: reserved domains only (`demo.test`, `*.example.test`), fake account IDs/ARNs, no real secrets or customer data. The "literal secret" in `examples/fixtures/agent-preflight/risky/.mcp.json` is a clearly fake placeholder used to trigger `mcp/plaintext-secret`.
- `examples/quickstart-transcript.txt` must be real, captured output from a published release bundle (not hand-written). Re-capture it when tool versions or the quickstart output change; keep the bundle path sanitized as `<bundle>`.
- The smoke test must remain offline and must never write outside its temp directory. `mcpmap` checks use the scope with `active_probing: false` and a passive fixture, so zero requests are sent.

## Updating bundled versions

1. Verify the new tool release exists with the expected asset names for all five targets (`linux/darwin` amd64/arm64, `windows/amd64`).
2. Update `tools.lock`; run `bash scripts/bundle-tools.sh --os linux --arch amd64 --bundle-dir /tmp/bundle` locally and run `agentsec doctor --require-all`.
3. If a tool changes its doctor command or asset naming, update `toolset.Tools`/`bundle-tools.sh` and tests.

## Code style

- `gofmt -w cmd internal`, `go vet ./...`, `go test ./...`.
- Comments explain non-obvious resolution/streaming behavior; no dead code or TODO placeholders.
- Conventional commits: `feat(toolset):`, `feat(recipes):`, `feat(bundle):`, `fix(cli):`, `docs:`, `ci:`.

## Pull request checklist

- [ ] `go test ./...` and `go vet ./...` pass.
- [ ] `agentsec help` and `agentsec version` look right.
- [ ] Fake-tool tests cover any new passthrough/recipe/doctor behavior.
- [ ] `tools.lock` and bundle script match if a bundled version changed.
- [ ] No real tool inventories/configs, credentials or customer data included.

## Community expectations

Be precise and kind. The unified CLI is only trustworthy if passthrough is transparent and exit codes are exact; prefer explicit errors over clever fallbacks.
