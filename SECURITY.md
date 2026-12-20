# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.5.x | Yes (alpha) |
| < 0.5 | No |

AgentSec is alpha software. Fixes are applied to the latest release and `main`.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction using fake helper binaries, synthetic paths and temp directories (no real inventories, configs, credentials or customer data).
- Whether the issue affects tool resolution, passthrough/argument handling, recipe execution, doctor aggregation, bundle packaging, release checksums, CI, or the MCP server (`agentsec mcp serve`).

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Command injection, shell invocation or argument injection through `agentsec <tool> ...`, aliases, recipes or binary resolution.
- Resolving an unintended executable (for example PATH hijacking beyond documented precedence, wrong OS extension handling, `AGENTSEC_BIN_DIR` surprises).
- Swallowing, altering or misreporting a tool's exit code or streams; recipes hiding commands or bypassing tool authorization gates.
- `doctor` marking failures as OK or skipping required tools with `--require-all`.
- Bundle assembly errors: wrong/missing binaries, checksum mismatches, release workflow supply-chain issues.
- Denial of service or panics from malformed CLI args/JSON outputs of child tools.
- **MCP server (`agentsec mcp serve`)**:
  - Workspace escape: any tool argument that reads or writes outside `--workspace` (absolute paths, drive/UNC prefixes, `..` traversal, symlink tricks for inputs, outputs or parent directories, mixed path separators).
  - Injecting extra flags or shell syntax through tool arguments; any path that leads to a shell instead of direct `exec` argument arrays.
  - HTTP auth/origin bypass: accessing `/mcp` without the configured bearer token, token comparison leaks, accepting non-loopback `Origin` headers, starting a non-loopback listener without a token, or bypassing the 1 MiB body cap / method restrictions.
  - MCP protocol issues: stdout pollution on stdio, missing `isError` on failed operations, a tool that reports findings as transport/setup errors or vice versa, or crashes/hangs from malformed JSON-RPC.
  - Exposing a tool outside the twelve documented names or turning `agentsec_*` tools into arbitrary command execution.
  - Bypassing `--read-only` or `--tools` filters (for example a writing tool exposed or callable when disabled), or bypassing `--token-file` / token mutual-exclusion checks; leaking token file contents in logs or tool output.
  - Tool argument injection through validated fields (`repo`, `query`, `fail_on`, `format`, enum values) or reporting exit 2 findings as a tool error (or a setup failure as findings).
  - Release integrity: SBOM content not matching the bundled binaries or `tools.lock`, missing/invalid build-provenance attestations, or a download path that bypasses `tools.sha256` verification.
  - Operations: bypassing `--rate-limit` on tool/upload requests, leaking bearer tokens or secrets through `--audit-log`, or audit log records that omit/falsify the tool name, exit code, error flag or arguments.
  - **Web GUI (`agentsec web`) and Docker image**:
    - Auth bypass: calling `/api/tools`, `/api/tool/<name>`, `/api/jobs*`, `/api/workspace` or `/api/upload` without the configured bearer token, token comparison leaks, token exposure in logs/output, or bypassing the non-loopback token requirement.
    - Origin/CSRF issues in loopback-only mode (no token): cross-origin browser requests driving the API, or missing/weak CSP and security headers that allow script injection. Any XSS via tool output, tool descriptions, workspace paths or error messages (the UI must keep rendering dynamic data as text).
    - Path confinement or filtering bypass through the web API: unknown/disabled tools callable in `--read-only`/`--tools` mode, workspace escapes, arbitrary file read/write, directory listing outside `--workspace`, symlink following or overwriting through `/api/workspace` or `/api/upload`, uploads larger than 2 MiB, uploads accepted in `--read-only` mode, or any endpoint that executes commands outside `mcpserver.CallTool`.
    - Job/SSE issues: reading another job's events without auth or with a malformed job id, canceling a job to run a disabled tool, unbounded job/line growth, or progress events that leak data outside the job's own output.
    - HTTP handling: bypassing the 1 MiB JSON / 2 MiB upload body caps, content-type check, timeouts, header limits, method restrictions, the optional rate limit, or `/healthz` leaking sensitive data.
    - Docker image: running as root or with a shell, missing/incorrect nonroot ownership, writable root filesystem assumptions, leaked tokens in image layers or logs, missing healthcheck, or weakened `compose.yaml` hardening defaults.

## Out of scope

- Vulnerabilities in the individual tools themselves (report to that tool's repository).
- Vulnerabilities in third-party agent runtimes (Hermes, OpenClaw, NanoClaw, Open WebUI) or their MCP clients; report those upstream.
- Documented limitations (launcher rather than code merge; pinned versions; no independent cosign-style signatures beyond GitHub build-provenance attestations yet; missing Windows arm64 bundle; MCP server and web GUI are allowlisted tool surfaces with path confinement, not an OS sandbox; HTTP transports have no built-in TLS (rate limiting and per-call JSONL audit logging are optional flags, with no per-user attribution); the web GUI has a single shared bearer token with no user accounts/OIDC/RBAC, keeps jobs in memory and exposes only the twelve allowlisted tools; container image is not run in AgentSec's Docker CI on Windows/macOS hosts; no platform-specific telemetry parsers for those four runtimes yet).
- Attacks requiring the operator to intentionally set `AGENTSEC_BIN_DIR` to an attacker-controlled directory, bind the MCP HTTP server to an untrusted network without a token/TLS/firewall, or point `--workspace` at a directory they do not trust the agent to read or modify.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, service interruption and unauthorized target traffic while testing this project. Use only fake binaries, synthetic fixtures and temp directories.
