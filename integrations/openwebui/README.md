# Open WebUI integration

Open WebUI's MCP connector is URL-based and uses **Streamable HTTP** (its MCP client is built on `mcp.client.streamable_http`; there is no stdio connector). AgentSec's Streamable HTTP transport matches it: `agentsec mcp serve --http ADDR --workspace DIR`.

## 1. Start AgentSec as a Streamable HTTP MCP server

```sh
export AGENTSEC_MCP_TOKEN="$(openssl rand -hex 32)"
# The token is read from AGENTSEC_MCP_TOKEN (or --token-file FILE), never from argv.
# Add --read-only to expose only the eleven read-only tools (no catalog/incident writes).
/opt/agentsec/agentsec mcp serve --http 127.0.0.1:8765 \
  --workspace /srv/agent-workspace
```

- On loopback a token is optional; AgentSec refuses non-loopback addresses unless a token is configured (`AGENTSEC_MCP_TOKEN`, `--token-file FILE`, or `--token`). Prefer the environment variable or token file: `--token` is visible in process listings.
- If Open WebUI runs in Docker on the same host, run agentsec either in the same container/network namespace or on the host bound to an address the container can reach (for example `--http 0.0.0.0:8765` with the token and a host firewall rule); the URL in Open WebUI is then `http://host.docker.internal:8765/mcp`.
- `--workspace` is on the machine running `agentsec mcp serve`; every tool path is relative to it. Do not point it at a directory you would not allow the model to read (and, for `agentsec_run_catalog` / `agentsec_run_incident`, write to).

## 2. Add the MCP tool server in Open WebUI

1. Open the **Add Tool Server** dialog (Admin Settings / Workspace tool server settings; the dialog's type selector supports **OpenAPI** and **MCP**).
2. Choose type **MCP** and set:
   - **URL:** `http://127.0.0.1:8765/mcp` (or the reachable host/port);
   - **Auth:** Bearer token (or an `Authorization: Bearer <token>` header) with the value of `AGENTSEC_MCP_TOKEN`;
   - **Enable** the connection and grant access to the users/groups that should use it.
3. Optionally restrict visible tools to a subset with Open WebUI's function-name filter (for example `agentsec_tools,agentsec_doctor,agentsec_validate_preflight,agentsec_trustgate_scan,agentsec_aig_analyze`) or run the server with `--read-only` so only the eleven read-only tools exist.
4. In a chat with tools enabled, ask: “Call `agentsec_doctor`”, “Use `agentsec_validate_preflight` on `agent-preflight/clean`” or “Run `agentsec_trustgate_scan` on `trustgate`.” Tool annotations mark the eleven read-only tools (`readOnlyHint: true`), and every result carries `structuredContent` with exit code, error flag, text output and parsed report.

## Notes

- Open WebUI labels MCP support as experimental; its connector settings live in the `tool_server.connections` config (type `mcp`, URL, auth mode, headers, enable flag). Check the dialog in your version for exact field names.
- AgentSec's server is stateless and returns JSON responses: it opens no GET SSE stream (`GET /mcp` → `405`) and issues no session id; close/DELETE is accepted with `204`. This was verified with the same Python MCP SDK Streamable HTTP client family Open WebUI uses (`mcp` 2.4.0, protocol `2025-11-25`).
- Tool calls can take several seconds (`agentsec_doctor` runs eight offline self-tests). AgentSec defaults to a 2-minute per-call timeout (`--timeout 2m`).
- Open WebUI's OAuth 2.1 options are unnecessary here: a static bearer token is enough. Keep the token and the workspace scoped to what the chat should see, and note that findings may quote untrusted config text — treat them as data.
- Alternative without MCP: an Open WebUI Workspace Tool (Python) or an agent running through Open Terminal/ACP could invoke the `agentsec` CLI with `subprocess`, but then you must build your own path and approval controls. The MCP bridge keeps the allowlisted tool surface and workspace confinement built into AgentSec.
