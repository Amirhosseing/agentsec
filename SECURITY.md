# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.9.x | Yes (alpha) |
| < 0.9 | No |

AgentSec is alpha software. Fixes are applied to the latest release and `main`.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository at **https://github.com/Amirhosseing/agentsec/security/advisories/new** (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction using fake helper binaries, synthetic paths, synthetic agent/MCP configs and temp directories (no real inventories, configs, credentials or customer data).
- Whether the issue affects tool resolution, passthrough/argument handling, recipe execution, `agentsec scan` aggregation/SARIF, doctor aggregation, bundle packaging, release checksums, CI, the GitHub Action, the MCP server (`agentsec mcp serve`), the web GUI/API (`agentsec web`) or the Docker image.

We aim to acknowledge reports within **5 business days** and to provide a fix or documented mitigation for confirmed critical or high findings within **30 days**, and for other confirmed findings within **90 days**. If a fix will take longer, we will agree on a coordinated disclosure timeline with the reporter.

## In scope

- Command injection, shell invocation or argument injection through `agentsec <tool> ...`, aliases, recipes, `agentsec scan` scanner arguments or binary resolution.
- Resolving an unintended executable (for example PATH hijacking beyond documented precedence, wrong OS extension handling, `AGENTSEC_BIN_DIR` surprises).
- Swallowing, altering or misreporting a tool's exit code or streams; recipes hiding commands or bypassing tool authorization gates.
- `doctor` marking failures as OK or skipping required tools with `--require-all`.
- Bundle assembly errors: wrong/missing binaries, checksum mismatches, release workflow supply-chain issues.
- Denial of service or panics from malformed CLI args/JSON outputs of child tools.
- **Unified scan (`agentsec scan`, MCP `agentsec_scan`, GitHub Action):**
  - Argument injection into scanner invocations (`preflight-detect` rules, trustgate repo/context, `--tools` names), or a scanner executing/invoking a shell or network.
  - Misreporting scanner failures as clean (exit 0) or findings as errors; wrong `--fail-on` threshold semantics; findings silently dropped from the report/SARIF.
  - SARIF/report injection: untrusted scanner output (titles, messages, paths, suggestions) breaking SARIF structure or forging rule IDs/locations; workspace paths escaping the report root.
  - GitHub Action: skipping checksum or provenance verification, trusting an unverified download, command injection through `path`/`tools`/`fail-on`/`policy-file`/`baseline-file` inputs or `bundle-dir`, downloading a baseline artifact from an unintended workflow/branch, path traversal when extracting the baseline zip, or uploading a SARIF file different from the scan output. (The action verifies the release archive against `checksums.txt` and `gh attestation verify` when `verify-attestation` is true; the baseline artifact is taken from the newest non-expired artifact of the configured name produced on the default branch and is parsed only as an `agentsec.report/v1` JSON document.)
  - Policy-as-code (`internal/policy`, `--policy`, MCP `policy`): applying an expired or malformed rule, allowing findings without a valid owner/expiry, pattern traversal outside the workspace, parser crashes/panics or resource exhaustion from hostile policy files (size/depth/count limits), YAML parser escape/injection, or annotations/PR comments being forged by finding text (workflow-command escaping, sticky-comment marker ownership by `github-actions[bot]`).
- **MCP server (`agentsec mcp serve`):**
  - Workspace escape: any tool argument, resource, prompt or output that reads or writes outside `--workspace` (absolute paths, drive/UNC prefixes, `..` traversal, symlink tricks for inputs, outputs, resources, previews or parent directories, mixed path separators, whitespace/separator normalization edge cases).
  - Injecting extra flags or shell syntax through tool arguments; any path that leads to a shell instead of direct `exec` argument arrays.
  - HTTP auth/origin bypass: accessing `/mcp` without a valid bearer token, token comparison leaks, accepting non-loopback `Origin` headers, starting a non-loopback listener without a token or tokens file, bypassing the 1 MiB body cap / method restrictions, or plaintext fallback when TLS flags are configured.
  - Role token bypass: a `viewer` token listing or calling writing tools, or combining `--tokens-file` with environment/flag tokens in a way that silently weakens policy; tokens-file parsing accepting ambiguous entries (missing role, both `token` and `sha256`, duplicate names, malformed digests).
  - MCP protocol issues: stdout pollution on stdio, missing `isError` on failed operations, findings reported as transport errors or vice versa, crashes/hangs from malformed JSON-RPC, progress notifications leaking data across requests or not echoing the caller's `progressToken`, protocol confusion in SSE responses.
  - Exposing a tool outside the thirteen documented names or turning `agentsec_*` tools into arbitrary command execution.
  - Bypassing `--read-only` or `--tools` filters (for example a writing tool exposed or callable when disabled), or bypassing `--token-file` / token mutual-exclusion checks; leaking token file contents in logs or tool output.
  - Resources/prompts: `resources/read` reading binary files, files above 64 KiB beyond the cap, directories, symlinks escaping the workspace, non-`agentsec://workspace/` URIs, or `prompts/get` accepting missing required arguments.
  - Tool argument injection through validated fields (`repo`, `query`, `fail_on`, `format`, tool names, enum values) or reporting exit 2 findings as a tool error (or a setup failure as findings).
  - Audit attribution: tokens/secrets in `--audit-log`, or missing/falsified `actor`/`role`/`remote_ip` for authenticated calls.
  - Release integrity: SBOM content not matching the bundled binaries or `tools.lock`, missing/invalid build-provenance attestations or cosign signature bundles, tampering with the release workflow's pre-publish verification or package-manifest update step, or a download path that bypasses `tools.sha256` verification.
- **Web GUI (`agentsec web`) and Docker image:**
  - Auth bypass: calling `/api/tools`, `/api/tool/<name>`, `/api/jobs*` (including `/diff`), `/api/workspace`, `/api/preview`, `/api/upload`, `/api/policy*` or `/metrics` without a valid bearer token, token comparison leaks, token exposure in logs/output, or bypassing the non-loopback token requirement.
  - Policy triage: a viewer token or `--read-only` server creating/deleting waivers, writing outside `<workspace>/.agentsec/policy.yml`, overwriting unrelated files via the waiver id, bypassing policy validation, leaking tokens in audit entries (`policy_waiver_add`/`policy_waiver_remove`), or policy file contents being rendered as HTML/script in the GUI.
  - TLS issues: serving plaintext when `--tls-cert`/`--tls-key` are set, accepting TLS below 1.2, missing HSTS over TLS, certificate/key material in logs, `healthcheck --ca` trusting an empty/invalid CA bundle.
  - Origin/CSRF issues in loopback-only mode (no token): cross-origin browser requests driving the API, or missing/weak CSP and security headers that allow script injection. Any XSS via tool output, tool descriptions, workspace paths, previews, job output or error messages (the UI must keep rendering dynamic data as text).
  - Path confinement or filtering bypass through the web API: unknown/disabled tools callable in `--read-only`/`--tools` mode, viewer tokens calling writing tools, workspace escapes, arbitrary file read/write, directory listing or previews outside `--workspace`, symlink following or overwriting through `/api/workspace`, `/api/preview` or `/api/upload`, uploads larger than 2 MiB, uploads accepted in `--read-only` mode or for viewers, or any endpoint that executes commands outside `mcpserver.CallTool`.
  - Job/SSE issues: reading another job's events without auth or with a malformed job id, canceling a job to run a disabled tool (or as a viewer), unbounded job/line growth, progress events leaking data outside the job's own output, or `Last-Event-ID` resumption duplicating/skipping lines or replaying results after completion.
  - Metrics: `/metrics` exposing secrets, file paths, arguments, tokens or high-cardinality attacker-controlled label values; bypassing auth on `/metrics`.
  - HTTP handling: bypassing the 1 MiB JSON / 2 MiB upload body caps, content-type check, timeouts, header limits, method restrictions, the optional rate limit, or `/healthz` leaking sensitive data.
  - Docker image: running as root or with a shell, missing/incorrect nonroot ownership, writable root filesystem assumptions, leaked tokens in image layers or logs, missing healthcheck, or weakened `compose.yaml` hardening defaults.

## Out of scope

- Vulnerabilities in the individual tools themselves (report to that tool's repository).
- Vulnerabilities in third-party agent runtimes (Hermes, OpenClaw, NanoClaw, Open WebUI) or their MCP clients; report those upstream.
- Documented limitations (launcher rather than code merge; pinned versions; missing Windows arm64 bundle; policy YAML is a strict subset and waivers carry owner/expiry metadata without an approval workflow; baseline artifacts are per-repository workflow artifacts; MCP Registry publishing is automated with GitHub OIDC while GitHub Marketplace publishing remains manual; MCP server and web GUI are allowlisted tool surfaces with path confinement, not an OS sandbox; no ACME/automatic HTTP→HTTPS redirect/certificate reload; role tokens give named viewers/operators but no OIDC/RBAC per tool/per-user workspaces; jobs and metrics are in-memory and reset on restart; the web GUI exposes only the thirteen allowlisted tools; container image is not run in AgentSec's Docker CI on Windows/macOS hosts;  no platform-specific telemetry parsers for those four runtimes yet).
- Attacks requiring the operator to intentionally set `AGENTSEC_BIN_DIR` to an attacker-controlled directory, bind the MCP HTTP server or web GUI to an untrusted network without a token/TLS/firewall, or point `--workspace` at a directory they do not trust the agent to read or modify.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, service interruption and unauthorized target traffic while testing this project. Use only fake binaries, synthetic fixtures and temp directories.
