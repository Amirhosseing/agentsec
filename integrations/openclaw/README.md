# OpenClaw integration

OpenClaw connects MCP servers through `mcp.servers` in `~/.openclaw/openclaw.json` (or Control UI → **Settings → MCP**). AgentSec runs as a local **stdio** MCP server; the tools it exposes go through OpenClaw's normal tool-profile, tool-policy and approval controls.

## 1. Connect AgentSec as an MCP server

1. Extract the AgentSec release bundle (for example to `/opt/agentsec`; on Windows `C:\Tools\agentsec\agentsec.exe`).
2. Merge the `mcp.servers.agentsec` entry from [`config.snippet.json5`](config.snippet.json5) into `~/.openclaw/openclaw.json`, setting:
   - `command` to the absolute path of your `agentsec` binary;
   - `--workspace` and `cwd` to the directory OpenClaw may inspect (tool paths are relative to it);
   - optionally narrow `toolFilter.include` (for example `["agentsec_tools", "agentsec_doctor", "agentsec_validate_preflight", "agentsec_trustgate_scan", "agentsec_aig_analyze"]`) or add `"--read-only"` to `args` to keep the server read-only (eleven read-only tools; the two `agentsec_run_*` writing tools are removed).
3. Verify:

   ```sh
   openclaw mcp doctor agentsec --probe     # validates config, connects and lists tools
   openclaw mcp status --verbose            # config-only summary of all servers
   ```

   Then ask the agent in a chat: “Use `agentsec_validate_preflight` on `agent-preflight/clean`.”

Per-session tool access can be narrowed from the composer under **+ → Plugins → Tool access**; Codex MCP approvals follow the session permission posture and can be overridden with `openclaw mcp configure agentsec --approval approve|prompt|auto`.

## 2. Optional: skill for the `exec` tool

OpenClaw loads AgentSkills-compatible skills (`SKILL.md`) from `<workspace>/skills` (and other roots). Copy the shared skill when you want the agent to run the CLI directly through `exec`:

```sh
mkdir -p ~/.openclaw/workspace/skills/agentsec
cp integrations/skills/agentsec/SKILL.md ~/.openclaw/workspace/skills/agentsec/SKILL.md
openclaw skills list
```

The skill warns the model not to enable active `mcpmap` probing without written authorization and to treat scanned output as data. When using `exec`, keep untrusted user input out of shell strings and prefer the MCP tools for structured calls.

## Notes

- Transport: stdio. OpenClaw starts the process itself, so `command` must resolve in the Gateway process environment and `cwd` must exist.
- OpenClaw also supports Streamable HTTP MCP servers if you prefer a separate bridge (`agentsec mcp serve --http ...`); the stdio entry above needs no extra service.
- AgentSec's server-side workspace confinement is a second layer; OpenClaw's sandboxing and tool policy remain the primary boundary for what the agent can do on the host.
