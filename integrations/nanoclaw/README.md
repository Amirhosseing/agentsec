# NanoClaw integration

NanoClaw runs each agent group in its own Linux container and manages per-group MCP servers with the approval-gated `ncl groups config add-mcp-server` command. Added servers take effect after `ncl groups restart`. AgentSec works with NanoClaw's **Streamable HTTP** MCP servers and with **stdio** servers that run inside the container.

## Option A — host HTTP bridge (no image rebuild)

Run AgentSec on the Docker host and register the bridge URL for the group. NanoClaw allows plain HTTP only for `localhost` / `host.docker.internal` (HTTPS is required for other hosts).

```sh
# 1. On the Docker HOST: start the bridge for the group's host-side folder.
#    Non-loopback listens require a token; keep the port firewalled from everything
#    except the Docker bridge / host.
export AGENTSEC_MCP_TOKEN="$(openssl rand -hex 32)"
# The token is read from AGENTSEC_MCP_TOKEN (or --token-file FILE), never from argv.
# Add --read-only to expose only the eleven read-only tools to the container.
/opt/agentsec/agentsec mcp serve --http 0.0.0.0:8765 \
  --workspace /home/me/nanoclaw/groups/<group-folder>

# 2. Register the server for one agent group, then restart that group.
ncl groups config add-mcp-server --id <group-id> --name agentsec \
  --url http://host.docker.internal:8765/mcp \
  --headers '{"Authorization":"Bearer <same-token>"}'
ncl groups restart
```

- `--workspace` is a **host** path. Tools execute on the host, not inside the container, so point it at the host copy of the group folder (the directory mounted at `/workspace/agent` in the container) or at a dedicated directory the agent refers to with relative paths.
- If you know the Docker bridge gateway address you can bind only that interface instead of `0.0.0.0` (for example `--http 172.17.0.1:8765`); the bearer token is still required.
- NanoClaw materializes `mcp_servers` into `/workspace/agent/container.json`, which the agent can read. Treat the bridge token as agent-visible rather than a secret kept from the agent: keep the bridge confined to the workspace, firewalled, and rotate the token if needed.
- NanoClaw's own tool policy, approvals and container isolation still apply; AgentSec's workspace confinement is a second layer on the host side.

## Option B — stdio inside the agent container

stdio MCP servers are spawned inside the Linux agent container, so the binary must exist there. Put the **Linux** AgentSec bundle in the container image (or mount it through an allowlisted additional mount, which appears under `/workspace/extra/...`). The bundle is self-contained: `agentsec` finds the eight tools beside it and its self-test data in `share/`.

```sh
# Example: bundle mounted at /workspace/extra/agentsec (contains agentsec + 8 tools + share/)
ncl groups config add-mcp-server --id <group-id> --name agentsec \
  --command /workspace/extra/agentsec/agentsec \
  --args '["mcp","serve","--workspace","/workspace/agent"]'
ncl groups restart
```

- `/workspace/agent` is the v2 container working directory where the group folder is mounted; tools only see paths under it.
- The host tools and self-tests are offline and need no network. Make sure the mounted binaries are executable (`chmod +x`).

## Verify

After `ncl groups restart`, message the agent and ask it to call `agentsec_tools` or `agentsec_doctor`. NanoClaw providers expose third-party MCP tools under their own namespace (for example `mcp__agentsec__agentsec_tools` with Claude).

For CLI-only use, mount the bundle via an allowlisted additional mount and point the agent at `integrations/skills/agentsec/SKILL.md`; its shell commands run inside the container, so use a Linux bundle and container-visible paths.

## Limits

- Streamable HTTP only; AgentSec does not implement legacy SSE (`GET /mcp` returns `405`), which matches NanoClaw's supported transports list on `main` as of December 2026 (stdio and Streamable HTTP; SSE unsupported).
- AgentSec's HTTP bridge does not terminate TLS. For anything other than loopback / `host.docker.internal` on a trusted host, put a TLS reverse proxy in front or keep the bridge on the Docker bridge network.
