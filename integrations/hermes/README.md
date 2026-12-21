# Hermes Agent integration

Hermes Agent supports local **stdio** MCP servers through `mcp_servers` in `~/.hermes/config.yaml` (Windows installs live under `%LOCALAPPDATA%\hermes`). AgentSec plugs in as one stdio server.

## 1. Connect AgentSec as an MCP server

1. Extract the AgentSec release bundle (for example to `/opt/agentsec`, so the binary is `/opt/agentsec/agentsec`; on Windows `C:\Tools\agentsec\agentsec.exe`).
2. Merge [`config.snippet.yaml`](config.snippet.yaml) into `~/.hermes/config.yaml`, replacing:
   - `command` with the absolute path to your `agentsec` binary;
   - the `--workspace` value with the directory Hermes may inspect (tool paths are relative to it).
3. Start a new Hermes session or run `/reload mcp`.
4. Verify:

   ```sh
   hermes mcp test agentsec          # connects and lists the nine agentsec_* tools
   hermes mcp configure agentsec     # optional: keep only the tools you want Hermes to see
   ```

   Then ask Hermes: “Call `agentsec_doctor` and summarize which tools are healthy.” or “Use `agentsec_trustgate_scan` on this repository.”

Hermes applies its own per-server `tools.include` / `tools.exclude` filtering and MCP tool approval rules on top of AgentSec's own allowlist. Keep only the tool names you want in the snippet's `include` list; for a read-only setup add `"--read-only"` to `args` (eleven tools remain) or prune the two `agentsec_run_*` tools. The tools carry MCP annotations (`readOnlyHint` on the eleven read-only tools, `openWorldHint: false`, `destructiveHint: false`) so read-only calls can be distinguished from the two writing tools.

## 2. Optional: skill for CLI use

If Hermes should also be able to run `agentsec ...` directly through its terminal tool (for example when `agentsec` is on `PATH` on a VPS or cloud terminal backend), install the shared skill:

```sh
mkdir -p ~/.hermes/skills/security/agentsec
cp integrations/skills/agentsec/SKILL.md ~/.hermes/skills/security/agentsec/SKILL.md
```

Hermes loads skills dropped into `~/.hermes/skills/` automatically. The skill documents the safe commands, exit codes and the rule that active `mcpmap` probing is never run without written authorization.

## Notes

- Transport: stdio (newline-delimited JSON-RPC). The server logs its startup line (`agentsec mcp: stdio server ready ...`) to stderr only, so stdout stays protocol-clean.
- The workspace is on the machine running Hermes (or on the terminal backend that launches the MCP process); paths passed to MCP tools are relative to it.
- `timeout: 180` gives `agentsec_doctor` enough time to run all eight self-tests on a slow machine.
