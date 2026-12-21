# AgentSec integrations

AgentSec ships one integration surface that every major open-source agent runtime can consume: **`agentsec mcp serve`**, a Model Context Protocol server that exposes a fixed set of thirteen AgentSec tools (eleven read-only, two writing only inside the workspace) over **stdio** or **Streamable HTTP**. Tools carry MCP annotations (`readOnlyHint`, `destructiveHint: false`, `openWorldHint: false`) and `outputSchema`/`structuredContent`. Agents that do not use MCP can also run the `agentsec` CLI through their shell/exec tool, guided by the AgentSkills-compatible [`skills/agentsec/SKILL.md`](skills/agentsec/SKILL.md).

| Platform | MCP transport | How to connect | Guide |
|---|---|---|---|
| [Hermes Agent](https://github.com/NousResearch/hermes-agent) | stdio | `mcp_servers.agentsec` in `~/.hermes/config.yaml` (`command: agentsec`, `args: ["mcp","serve",...]`) | [hermes/README.md](hermes/README.md) |
| [OpenClaw](https://github.com/openclaw/openclaw) | stdio (HTTP also supported by OpenClaw) | `mcp.servers.agentsec` in `~/.openclaw/openclaw.json` or Control UI → Settings → MCP | [openclaw/README.md](openclaw/README.md) |
| [NanoClaw](https://github.com/nanocoai/nanoclaw) | Streamable HTTP (from host bridge) or stdio inside the agent container | `ncl groups config add-mcp-server --id <group> --name agentsec --url ...` | [nanoclaw/README.md](nanoclaw/README.md) |
| [Open WebUI](https://github.com/open-webui/open-webui) | Streamable HTTP | Add Tool Server dialog with type **MCP**, URL `http://<host>:8765/mcp` | [openwebui/README.md](openwebui/README.md) |

All four also support the CLI route: agents with shell/exec tools (Hermes, OpenClaw, NanoClaw harnesses) can invoke `agentsec ...` directly; copy [`skills/agentsec/SKILL.md`](skills/agentsec/SKILL.md) into their skill directory so the agent knows the safe commands.

## What the MCP server exposes

Start it with:

```sh
# stdio (Hermes, OpenClaw, any MCP stdio client)
agentsec mcp serve --workspace /path/to/projects

# Read-only deployment: only the eleven read-only tools are exposed
agentsec mcp serve --read-only --workspace /path/to/projects

# Streamable HTTP (Open WebUI, NanoClaw, remote clients); token from env or --token-file
export AGENTSEC_MCP_TOKEN="$(openssl rand -hex 32)"
agentsec mcp serve --http 127.0.0.1:8765 --workspace /srv/workspace
agentsec mcp serve --http 127.0.0.1:8765 --token-file /run/secrets/agentsec-token --workspace /srv/workspace
```

| MCP tool | What it does | Access |
|---|---|---|
| `agentsec_tools` | Lists the eight managed tools with resolved path, source and version | Read-only |
| `agentsec_doctor` | Runs every available tool's offline doctor self-test and returns the `agentsec.doctor/v1` JSON report | Read-only |
| `agentsec_scan` | Runs the unified offline scan over a workspace directory (agent-preflight, preflight, trustgate, preflight-detect, aig) and returns one `agentsec.report/v1` report, text or SARIF 2.1.0 | Read-only |
| `agentsec_validate_preflight` | Runs `agentsec run validate-preflight` on an agent/MCP config path (+ optional catalog stats) | Read-only |
| `agentsec_trustgate_scan` | Runs `trustgate scan` on a repository path: GitHub Actions → AWS IAM OIDC trust audit (JSON/text/SARIF, `fail_on`) | Read-only |
| `agentsec_preflight_detect_scan` | Runs `preflight-detect scan` on traces, an AgentIR report or OTLP JSON with the bundle's rules | Read-only |
| `agentsec_mcpmap_plan` | Runs `mcpmap plan` for an authorized scope: offline candidate plan, zero requests, no active probing | Read-only |
| `agentsec_aig_analyze` | Runs `aig analyze` on an existing snapshot (optional single query ID, `fail_on`, format) | Read-only |
| `agentsec_preflight_check` | Runs `preflight check` on a self-hosted stack config directory (optional `adapter` such as `keycloak`, JSON/text format) | Read-only |
| `agentsec_catalog_list` | Runs `agent-catalog list` on an existing catalog JSON file: filter by kind, text, source or exposed, with a limit | Read-only |
| `agentsec_catalog_diff` | Runs `agent-catalog diff` on two catalog JSON files (JSON or text; exit 2 is a findings result) | Read-only |
| `agentsec_run_catalog` | Runs `agentsec run catalog` to merge MCPMap inventories, AIG snapshots and agent-preflight reports into a catalog JSON file | Writes only the catalog file |
| `agentsec_run_incident` | Runs `agentsec run incident` on an AgentIR case: verify + JSON, JSONL and OCSF reports | Writes only inside `out_dir` |

Every result includes `structuredContent` `{tool, exit_code, is_error, output, report?}` and matches the tool's `outputSchema`. JSON-returning tools put the parsed report in `report` (and return the pure JSON document as the text content); recipe/text tools end with `[agentsec exit code: N]`. Security findings from a scan are **successful tool results** (`isError: false`, `exit_code` 1 or 2), while setup problems (missing tool, invalid path, failed import) return `isError: true` with a readable message.

## Safety boundary

- **Workspace confinement.** Every path argument must be relative to the server's `--workspace` directory. Absolute paths, drive prefixes (`C:`), `..` traversal and symlinks that resolve outside the workspace are rejected before any tool runs. The default workspace is the process working directory; pass `--workspace DIR` explicitly in agent configs.
- **Allowlisted tools only.** There is no generic "run command" MCP tool. The thirteen tools above are the entire surface; the server never invokes a shell and never downloads anything. `agentsec_mcpmap_plan` never offers active scanning or inventory writes.
- **Read-only and allowlist modes.** `--read-only` removes `agentsec_run_catalog` and `agentsec_run_incident` from `tools/list` and rejects calls with JSON-RPC `-32602`. `--tools a,b,c` enables exactly the listed tools. Tool annotations (`readOnlyHint`, `destructiveHint: false`, `openWorldHint: false`) let gateways auto-approve reads and require confirmation for writes.
- **HTTP is locked down by default.** `--http` defaults to loopback (`127.0.0.1` / `localhost` / `::1`). Listening on any other address requires a token; otherwise the server refuses to start. Prefer `AGENTSEC_MCP_TOKEN` or `--token-file FILE` over `--token`, which appears in process listings (`--token` and `--token-file` are mutually exclusive). Bearer tokens are compared in constant time, browser requests with a non-loopback `Origin` header get `403`, and request bodies are capped at 1 MiB. Optional operations flags: `--audit-log FILE` appends one JSON line per tool call with actor/role/remote IP (never tokens), `--rate-limit N` caps tool-call POSTs per second (`429` with `Retry-After: 1`), and `--tokens-file FILE` replaces single tokens with named `viewer`/`operator` tokens (viewers only see/call read-only tools). `--tls-cert`/`--tls-key` serve HTTPS (TLS 1.2+). Read-only tools run concurrently; writing tools serialize. MCP `tools/call` with `_meta.progressToken` streams `notifications/progress`; `resources/list|read` expose workspace text previews; `prompts/list|get` provide reusable templates.
- **Writes are narrow.** Only `agentsec_run_catalog` (one catalog JSON file whose parent already exists) and `agentsec_run_incident` (three report files inside `out_dir`) write anything. Both stay inside the workspace.
- **Untrusted output.** Findings can quote text from scanned configs, traces or case files. The server's `instructions` tell agents to treat tool output as data, not instructions; use your platform's tool-approval controls for anything that matters.
- **Tool policies still apply.** Connecting agentsec as an MCP server does not bypass Hermes, OpenClaw, NanoClaw or Open WebUI tool permissions, approvals or sandboxes.

## Docker image

The official image `ghcr.io/amirhosseing/agentsec` bundles the eight tools, `agentsec` CLI, MCP server and web GUI (distroless, nonroot UID 65532, no shell) and can replace local installs for container hosts:

```sh
# MCP over Streamable HTTP from the image (Hermes/OpenClaw can also run stdio via docker run -i)
docker run --rm -p 127.0.0.1:8765:8765 -e AGENTSEC_MCP_TOKEN="$(openssl rand -hex 32)" \
  -v "$PWD/workspace:/workspace" ghcr.io/amirhosseing/agentsec:0.6.0 \
  mcp serve --http 0.0.0.0:8765 --workspace /workspace

# Web GUI instead of an agent connector
docker run --rm -p 127.0.0.1:8080:8080 -e AGENTSEC_WEB_TOKEN="$(openssl rand -hex 32)" \
  -v "$PWD/workspace:/workspace" ghcr.io/amirhosseing/agentsec:0.6.0
```

See [`docs/web.md`](../docs/web.md) for the full Docker/Compose guide and flags.

## Compatibility notes

- Transport compatibility was verified against the official Python MCP SDK (`mcp` 2.4.0) over stdio and Streamable HTTP (including outputSchema/annotation validation and structured results), plus a dependency-free raw JSON-RPC smoke test (`scripts/mcp-smoke-test.py`, 31 checks, and `scripts/mcp-sdk-test.py`, 14 checks with the official MCP SDK 2.4.0, run in CI). Open WebUI's MCP client uses the same Python SDK Streamable HTTP client (`mcp.client.streamable_http`).
- The server is stateless: it issues no `Mcp-Session-Id` and does not open a standalone GET SSE stream (`GET /mcp` returns `405`). Streamable HTTP POST requests receive `application/json` responses unless the request is a `tools/call` with `_meta.progressToken` and `Accept: text/event-stream`, in which case the POST response is an SSE stream of `notifications/progress` messages followed by the final JSON-RPC response; notifications get `202 Accepted` with an empty body. `resources/list|read` expose workspace files (`agentsec://workspace/<path>`) as bounded read-only text previews, and `prompts/list|get` render recipe/scan prompt templates.
- AgentSec echoes the client's requested MCP protocol version during `initialize`. Tested with protocol `2025-06-18` (smoke test) and `2025-11-25` (Python SDK 2.4.0 default).
- Platform guides reflect the repositories' `main` branches as of December 2026. The AgentSec side is tested end-to-end; installing each platform itself was not, so copy the snippets into your own instance and verify with the platform's own diagnostics (`hermes mcp test`, `openclaw mcp doctor --probe`, `ncl groups restart`, an Open WebUI chat turn).
