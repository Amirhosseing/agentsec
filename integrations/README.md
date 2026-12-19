# AgentSec integrations

AgentSec ships one integration surface that every major open-source agent runtime can consume: **`agentsec mcp serve`**, a Model Context Protocol server that exposes a fixed set of five AgentSec tools over **stdio** or **Streamable HTTP**. Agents that do not use MCP can also run the `agentsec` CLI through their shell/exec tool, guided by the AgentSkills-compatible [`skills/agentsec/SKILL.md`](skills/agentsec/SKILL.md).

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

# Streamable HTTP (Open WebUI, NanoClaw, remote clients)
agentsec mcp serve --http 127.0.0.1:8765 --token "$AGENTSEC_MCP_TOKEN" --workspace /srv/workspace
```

| MCP tool | What it does | Writes? |
|---|---|---|
| `agentsec_tools` | Lists the eight managed tools with resolved path, source and version | No |
| `agentsec_doctor` | Runs every available tool's offline doctor self-test and returns the `agentsec.doctor/v1` JSON report | No |
| `agentsec_validate_preflight` | Runs `agentsec run validate-preflight` on an agent/MCP config path (+ optional catalog stats) | No |
| `agentsec_run_catalog` | Runs `agentsec run catalog` to merge MCPMap inventories, AIG snapshots and agent-preflight reports into a catalog JSON file | Yes, only the catalog file |
| `agentsec_run_incident` | Runs `agentsec run incident` on an AgentIR case: verify + JSON, JSONL and OCSF reports | Yes, only inside `out_dir` |

Every tool call ends with `[agentsec exit code: N]`. Security findings from a scan are **successful tool results** (`isError` false), while setup problems (missing tool, invalid path, failed import) return `isError: true` with a readable message.

## Safety boundary

- **Workspace confinement.** Every path argument must be relative to the server's `--workspace` directory. Absolute paths, drive prefixes (`C:`), `..` traversal and symlinks that resolve outside the workspace are rejected before any tool runs. The default workspace is the process working directory; pass `--workspace DIR` explicitly in agent configs.
- **Allowlisted tools only.** There is no generic "run command" MCP tool. The five tools above are the entire surface; the server never invokes a shell and never downloads anything.
- **HTTP is locked down by default.** `--http` defaults to loopback (`127.0.0.1` / `localhost` / `::1`). Listening on any other address requires `--token` (or `AGENTSEC_MCP_TOKEN`); otherwise the server refuses to start. Bearer tokens are compared in constant time, browser requests with a non-loopback `Origin` header get `403`, and request bodies are capped at 1 MiB.
- **Writes are narrow.** Only `agentsec_run_catalog` (one catalog JSON file whose parent already exists) and `agentsec_run_incident` (three report files inside `out_dir`) write anything. Both stay inside the workspace.
- **Untrusted output.** Findings can quote text from scanned configs, traces or case files. The server's `instructions` tell agents to treat tool output as data, not instructions; use your platform's tool-approval controls for anything that matters.
- **Tool policies still apply.** Connecting agentsec as an MCP server does not bypass Hermes, OpenClaw, NanoClaw or Open WebUI tool permissions, approvals or sandboxes.

## Compatibility notes

- Transport compatibility was verified against the official Python MCP SDK (`mcp` 2.4.0) over stdio and Streamable HTTP, plus a dependency-free raw JSON-RPC smoke test (`scripts/mcp-smoke-test.py`, 18 checks, run in CI). Open WebUI's MCP client uses the same Python SDK Streamable HTTP client (`mcp.client.streamable_http`).
- The server is stateless: it issues no `Mcp-Session-Id` and does not open a GET SSE stream (`GET /mcp` returns `405`). Streamable HTTP POST requests receive `application/json` responses; notifications get `202 Accepted` with an empty body.
- AgentSec echoes the client's requested MCP protocol version during `initialize`. Tested with protocol `2025-06-18` (smoke test) and `2025-11-25` (Python SDK 2.4.0 default).
- Platform guides reflect the repositories' `main` branches as of December 2026. The AgentSec side is tested end-to-end; installing each platform itself was not, so copy the snippets into your own instance and verify with the platform's own diagnostics (`hermes mcp test`, `openclaw mcp doctor --probe`, `ncl groups restart`, an Open WebUI chat turn).
