# AgentSec Web GUI and Docker image

AgentSec ships two local interfaces on top of the same thirteen allowlisted tools: the MCP server (`agentsec mcp serve`) and a browser GUI (`agentsec web`). The GUI is one embedded, offline single-page app plus a small JSON API; there is no CDN, no external asset, no database and no third-party Go dependency. The official Docker image packages the bundle, the GUI, the MCP server and the CLI for container hosts.

![AgentSec web GUI](web-ui.png)

## Run the web GUI

```sh
# Loopback only, no sign-in needed (default http://127.0.0.1:8080/)
agentsec web --workspace /path/to/projects

# Read-only deployment: only the eleven read-only tools are exposed
agentsec web --listen 127.0.0.1:8080 --read-only --workspace /srv/workspace

# Named role tokens (viewer/operator) and HTTPS (TLS 1.2+)
agentsec web --listen 0.0.0.0:8443 --workspace /workspace \
  --tls-cert /etc/agentsec/cert.pem --tls-key /etc/agentsec/key.pem \
  --tokens-file /etc/agentsec/tokens.json

# Single shared token from the environment or a file
export AGENTSEC_WEB_TOKEN="$(openssl rand -hex 32)"
agentsec web --listen 0.0.0.0:8080 --workspace /workspace
agentsec web --listen 0.0.0.0:8080 --token-file /run/secrets/agentsec-web-token --workspace /workspace
```

Open the URL, paste the token if one is configured, and use the GUI. You can also open `http://127.0.0.1:8080/#token=...` (or `https://`); the page moves the token into `sessionStorage` and strips it from the address bar immediately.

### Flags

| Flag | Default | Purpose |
|---|---|---|
| `--listen ADDR` | `127.0.0.1:8080` | Listen address. Non-loopback addresses require a token or `--tokens-file`. |
| `--workspace DIR` | `.` | Directory tools may access. Every action path is relative to it. |
| `--read-only` | off | Expose only the eleven read-only tools; hide and reject `agentsec_run_catalog` and `agentsec_run_incident`, and disable uploads (`403`). |
| `--tools NAMES` | all thirteen | Comma-separated allowlist of tool names (unknown/disabled names fail at startup). |
| `--token TOKEN` | — | Single bearer token (operator role). Prefer `AGENTSEC_WEB_TOKEN`, `--token-file` or `--tokens-file`; `--token` is visible in process listings. |
| `--token-file FILE` | — | Read the single bearer token from a file (trimmed; mutually exclusive with `--token` and `--tokens-file`). |
| `--tokens-file FILE` | — | JSON file of named bearer tokens with roles (`viewer` or `operator`), each with `token` or `sha256`. Mutually exclusive with `--token`/`--token-file`/`AGENTSEC_WEB_TOKEN`. |
| `--tls-cert FILE` + `--tls-key FILE` | — | Serve HTTPS with a PEM certificate chain and private key (both required; TLS 1.2 minimum). |
| `--timeout DUR` | `2m` | Per tool-call timeout (Go duration). |
| `--bin-dir DIR` | bundle/PATH | Tool binary directory, same as `AGENTSEC_BIN_DIR`. |
| `--audit-log FILE` | — | Append one JSON line per tool call to `FILE` (mode `0600`): `{time, tool, args, exit_code, is_error, duration_ms, actor, role, remote_ip}`. `args` is truncated to 512 bytes; tokens are never written. |
| `--rate-limit N` | `0` (off) | Token bucket (capacity `max(1, N)`, refill `N`/s) on tool calls, job creation/cancel and uploads. Rejected requests get `429` with `Retry-After: 1`. Listings, previews, health, metrics and SSE streams are not rate-limited. |

`agentsec web healthcheck [--url URL] [--timeout DUR] [--ca FILE]` probes `GET /healthz` (default `http://127.0.0.1:8080/healthz`) and exits 0 on a 2xx response; it is used by the Docker `HEALTHCHECK`. Use `--ca FILE` to trust a private/self-signed certificate when probing an `https://` target.

### Tokens file

```json
{
  "tokens": [
    {"name": "alice", "role": "operator", "token": "<random secret>"},
    {"name": "ci-viewer", "role": "viewer", "sha256": "<64 hex chars of sha256(token)>"}
  ]
}
```

- Each entry needs a unique `name` (`[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`), a `role`, and exactly one of plaintext `token` or `sha256`. Plaintext tokens are hashed in memory immediately; only SHA-256 digests are compared (constant time over all entries).
- **Viewers** only see and call the eleven read-only tools, cannot upload files and cannot cancel jobs. **Operators** may use every tool enabled on the server (still subject to `--read-only` / `--tools`).
- The caller's token `name` and role appear in the GUI `/api/tools` response and in `--audit-log` entries (`actor`, `role`, `remote_ip`).

### What the GUI does

- **Stack health** — runs `agentsec_tools` and shows all eight managed tools with version, source (`bundled`, `bin-dir`, `path`) and resolved path.
- **Doctor** — runs the aggregated offline self-tests with an optional *Require all eight tools* switch and displays pass/fail/missing chips.
- **Actions** — forms generated from each tool's MCP `inputSchema` (required fields first):
  - read-only: `agentsec_scan` (unified offline scan → `agentsec.report/v1` JSON or SARIF), `agentsec_validate_preflight`, `agentsec_trustgate_scan`, `agentsec_preflight_detect_scan`, `agentsec_mcpmap_plan`, `agentsec_aig_analyze`, `agentsec_preflight_check`, `agentsec_catalog_list`, `agentsec_catalog_diff`;
  - writing (inside the workspace only): `agentsec_run_catalog`, `agentsec_run_incident`.
- **Live progress and cancel** — every run starts an async job and streams its output over Server-Sent Events. Child tool output (and recipe/scanner progress lines) appears line by line while the tool runs; **Cancel** calls `DELETE /api/jobs/<id>`, which cancels the tool's context (`exit 124`, `canceled`) and still delivers a final result.
- **Resumable streams and job history** — every SSE frame carries an `id:`; if the connection drops, the GUI reconnects with `Last-Event-ID` (bounded retries) and the server resumes from the next line/result without duplicating output. A **Recent jobs** strip lists retained jobs (newest first); clicking a finished job loads its stored result, and clicking a running job attaches to its live stream.
- **Results** — exit-code badge (`OK`, `findings`, `tool error`, `canceled/timeout`), duration, raw text output, a collapsible pretty-printed `structuredContent.report` JSON, **Copy output**, **Download output** (`.txt`) and **Download report JSON** (`.json`, client-side Blob).
- **Workspace files** — **Browse files** opens a read-only directory browser rooted at `--workspace` (folders first, sizes, symlinks shown but never followed, copy-path button). Files have a **Preview** button that shows a bounded text preview (≤ 64 KiB, binary files flagged, never rendered as HTML). When the caller is an operator and the server is not in `--read-only` mode, **Upload** sends a file (≤ 2 MiB) into the current workspace directory.
- **Principal badge** — when a token is configured the top bar shows the caller's role and token name (for example `operator · alice`), and viewers get a `viewer · read-only` mode badge.
- **Workspace confinement** — every path argument goes through the same validation as MCP: relative only, no `..`/drive/absolute paths, symlinks must resolve inside `--workspace`.

## JSON API

The GUI is a thin client over the MCP tool layer. All `/api/*` and `/metrics` calls require a valid bearer token when tokens are configured. Without a token (loopback only), cross-origin browser requests are rejected, same-origin/loopback requests are allowed, and the caller is the anonymous operator.

| Endpoint | Description |
|---|---|
| `GET /healthz` | Public liveness probe: `{"ok":true,"service":"agentsec","version":"..."}` |
| `GET /metrics` | Prometheus text exposition (auth, never rate-limited): `agentsec_build_info`, `agentsec_tool_calls_total{tool,status}`, `agentsec_tool_duration_seconds` histogram, `agentsec_rate_limited_total`, `agentsec_jobs_active`, `agentsec_jobs_started_total`. |
| `GET /api/tools` | `{"schema":"agentsec.web.tools/v1","version","workspace","read_only","enabled","tools":[ToolDef...],"actor","role"}`. For viewers `tools`/`enabled` contain only the eleven read-only tools. |
| `POST /api/tool/<name>` | Synchronous call: body is the JSON arguments object. Returns the MCP `CallResult` (`content`, `structuredContent`, `isError`). Unknown tool `404`; disabled tool or viewer calling a writing tool `403`; wrong method `405`; non-JSON body `415`; body > 1 MiB `413`. |
| `GET /api/jobs` | List retained jobs newest first: `{"jobs":[{"id","tool","status":"running"|"done","started_at","finished_at","exit_code","is_error","lines"}]}`. |
| `POST /api/jobs` | Start an async call: body `{"tool":"<name>","arguments":{...}}` → `202 {"id":"<32 hex>","tool":"..."}`. Same validation as `/api/tool/<name>` (`404` unknown, `403` disabled or viewer+writing tool, `400` bad body, `415`, `413`). |
| `GET /api/jobs/<id>` | Job snapshot: summary fields plus `progress` (retained output lines) and `result` (the MCP `CallResult`) once finished. |
| `GET /api/jobs/<id>/events` | Server-Sent Events stream with `id:` on every frame: `event: progress` (JSON string line, id = 1-based line number), `event: result` (id `result`, the MCP `CallResult` JSON), `event: done` (id `done`). Replays lines already produced; `Last-Event-ID` resumes after a numeric line id, after `result` (only `done` remains) or after `done`. `404` for unknown/malformed ids. |
| `DELETE /api/jobs/<id>` | Cancel a running job → `200 {"id":"...","canceled":true}`; operator only. The tool's context is canceled and the stream ends with a result (`exit_code: 124`). |
| `GET /api/workspace?path=DIR` | List a workspace directory (`""`/`.` = root) → `{"path":"<clean rel>","entries":[{"name","path","dir","size","symlink"}],"truncated":bool}`. Dirs first, hidden files included, symlinks reported but not followed, capped at 1000 entries. `400` for traversal, non-directories or missing paths. |
| `GET /api/preview?path=FILE` | Read-only text preview → `{"path","size","truncated","binary","text?"}`. At most 64 KiB is returned; binary (NUL/invalid UTF-8) content sets `binary: true` with no `text`; directories, missing files, traversal and escaping symlinks → `400`. |
| `POST /api/upload?path=FILE[&overwrite=1]` | Raw body (`Content-Type: application/octet-stream`, ≤ 2 MiB) written to a workspace file → `201 {"path","size"}`. Operator only and unavailable (`403`) in `--read-only` mode. Parent directory must already exist inside the workspace; existing files are refused (`400`) unless `overwrite=1`; symlinks and directories are never overwritten. `413` over 2 MiB, `415` for other content types. |

```sh
TOKEN="$(openssl rand -hex 32)"
AGENTSEC_WEB_TOKEN="$TOKEN" agentsec web --listen 127.0.0.1:8080 --workspace /srv/workspace &
AUTH="Authorization: Bearer $TOKEN"

curl -fsS -H "$AUTH" http://127.0.0.1:8080/api/tools | jq '.enabled'
curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"path":"agent-preflight/clean"}' \
  http://127.0.0.1:8080/api/tool/agentsec_validate_preflight | jq '.structuredContent.exit_code'

# Unified scan job + live SSE stream (resumable with Last-Event-ID)
JOB=$(curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"tool":"agentsec_scan","arguments":{"path":".","fail_on":"high"}}' \
  http://127.0.0.1:8080/api/jobs | jq -r '.id')
curl -fsS -N -H "$AUTH" "http://127.0.0.1:8080/api/jobs/$JOB/events"
curl -fsS -H "$AUTH" "http://127.0.0.1:8080/api/jobs/$JOB" | jq '.result.structuredContent.report.summary'

# Browse, preview and upload files in the workspace
curl -fsS -H "$AUTH" 'http://127.0.0.1:8080/api/workspace?path=.'
curl -fsS -H "$AUTH" 'http://127.0.0.1:8080/api/preview?path=keycloak/keycloak.env' | jq -r '.text' | head
curl -fsS -H "$AUTH" -H 'Content-Type: application/octet-stream' \
  --data-binary @local-config.json 'http://127.0.0.1:8080/api/upload?path=uploads/local-config.json'

# Prometheus metrics
curl -fsS -H "$AUTH" http://127.0.0.1:8080/metrics | grep agentsec_tool_calls_total
```

Notes:

- `POST /api/tool/<name>` and job `result` payloads return tool-level results (including `isError: true` validation failures) as data, so the GUI can display the tool's message. Only transport/protocol errors use non-2xx HTTP status codes.
- Jobs live only in memory: the store keeps at most 32 jobs (the oldest is evicted and canceled when a new one starts) and at most 2000 progress lines per job. Job ids are random 128-bit hex strings and every job endpoint requires auth when tokens are configured.
- The GUI streams SSE with `fetch` + `ReadableStream` rather than `EventSource` because `EventSource` cannot send the `Authorization` header (and custom `Last-Event-ID`). If a server without `/api/jobs` is targeted, the GUI falls back to the synchronous `/api/tool/<name>` endpoint.
- When scraping `/metrics` with Prometheus, configure the bearer token:
  ```yaml
  scrape_configs:
    - job_name: agentsec
      authorization:
        credentials_file: /etc/agentsec/metrics-token
      static_configs:
        - targets: ["127.0.0.1:8080"]
  ```

### Security model

- **Same tool layer as MCP.** Jobs and direct calls both go through `mcpserver.Server.CallTool`, so they inherit the allowlist, workspace confinement, role checks, read-only filtering, per-call timeout, locking and the same `structuredContent` contract. Directory listing, preview, upload validation, resources and prompts also live in `mcpserver`.
- **Concurrency.** Read-only tools take a shared read lock and may run in parallel; the two writing tools (`agentsec_run_catalog`, `agentsec_run_incident`) take the exclusive write lock, so workspace writes never race reads within the process.
- **Authentication and roles.** Every API request, SSE stream, job endpoint, preview and metrics scrape must carry a valid bearer token when auth is configured. Single tokens are constant-time compared; tokens-file entries are compared by SHA-256 digest against every entry (constant-time). Tokens are never logged. Viewers only see/call read-only tools and cannot upload or cancel jobs. Without auth (loopback only) cross-origin requests are rejected.
- **TLS.** `--tls-cert`/`--tls-key` make the listener HTTPS (TLS 1.2+ with the supplied certificate chain); responses over TLS include `Strict-Transport-Security: max-age=31536000`. No client certificates or automatic redirects are provided — bind a separate loopback listener if plain HTTP is also needed.
- **Uploads, previews and listing stay inside the workspace.** Uploads require an existing parent directory inside `--workspace` after symlink resolution, never follow or overwrite symlinks, are capped at 2 MiB, and are refused under `--read-only` or for viewers. Previews read at most 64 KiB, return text only (binary detected and omitted), and the browser never renders file contents as HTML; raw file contents are never served via static paths.
- **Strict browser hardening.** Embedded HTML/CSS/JS only (no inline scripts or external URLs), `Content-Security-Policy: default-src 'self'; script-src 'self'; ...; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API/health/metrics responses, 1 MiB JSON body cap (2 MiB upload cap), 64 KiB header cap, read/write/idle timeouts, graceful shutdown. All dynamic content is inserted with `textContent`/DOM nodes, never `innerHTML`.
- **Audit, throttling and metrics.** `--audit-log FILE` records one JSON line per `CallTool` invocation (stdio, HTTP and web alike) with tool name, truncated arguments, exit code, error flag, duration, actor name, role and remote IP; tokens and request headers are never included. `--rate-limit N` bounds abusive callers with `429` + `Retry-After`. `/metrics` exposes only counters/histograms keyed by tool name and status.
- **Not multi-tenant.** Role tokens provide named actors and coarse viewer/operator separation, not per-user workspaces, OIDC, CSRF tokens beyond the bearer-header/Origin model or RBAC per tool. Put it behind your own SSO/auth proxy if you need user accounts or finer policies, or keep it on loopback.

## Docker

The official image is `ghcr.io/amirhosseing/agentsec` (linux/amd64 and linux/arm64). It is built from this repository with the same pinned, SHA-256-verified tools, includes `sbom.cdx.json`, runs as the nonroot user `65532`, uses a distroless runtime with no shell or package manager, and exposes port `8080`.

```sh
docker run --rm -d --name agentsec \
  -p 127.0.0.1:8080:8080 \
  -e AGENTSEC_WEB_TOKEN="$(openssl rand -hex 32)" \
  -v "$PWD/workspace:/workspace" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges:true \
  ghcr.io/amirhosseing/agentsec:0.6.0
docker logs agentsec      # shows the listen line, never the token
```

- Put the files you want to inspect in `./workspace`; the container workspace is `/workspace`, and every path in the GUI/API is relative to it.
- The image listens on `0.0.0.0:8080` inside the container, so a token (or `--tokens-file`) is mandatory; the server refuses to start without it. Override the command to use a secret file: `docker run ... ghcr.io/amirhosseing/agentsec:0.6.0 web --listen 0.0.0.0:8080 --workspace /workspace --token-file /run/secrets/agentsec-web-token`.
- **TLS and role tokens in a container:** mount a certificate/key pair and a tokens file read-only (files must be readable by UID `65532`) and override the listen address:
  ```sh
  docker run --rm -d --name agentsec \
    -p 127.0.0.1:8443:8443 \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
    --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$PWD/workspace:/workspace:ro" -v "$PWD/certs:/certs:ro" \
    ghcr.io/amirhosseing/agentsec:0.6.0 \
    web --listen 0.0.0.0:8443 --workspace /workspace \
      --tls-cert /certs/cert.pem --tls-key /certs/key.pem --tokens-file /certs/tokens.json
  ```
- **Read-only host mounts:** the container runs as UID/GID `65532`. Read-only scans, previews, browsing and `/metrics` work with a read-only bind mount or read-only rootfs; `agentsec_run_catalog`, `agentsec_run_incident` and GUI uploads need write access to `/workspace` (and the host mount). On Linux, either `chown -R 65532:65532 ./workspace` or use a named volume (Docker copies the `/workspace` ownership from the image into a new named volume).
- **MCP in the same image:** `docker run ... ghcr.io/amirhosseing/agentsec:0.6.0 mcp serve --http 0.0.0.0:8765 --workspace /workspace --token-file /run/secrets/agentsec-mcp-token` (expose `8765` instead). MCP tokens use `AGENTSEC_MCP_TOKEN` or `--token`/`--token-file`/`--tokens-file`; `--tls-cert`/`--tls-key` work for MCP HTTP too.
- **CLI in the same image:** `docker run --rm -v "$PWD/workspace:/workspace" ghcr.io/amirhosseing/agentsec:0.6.0 version`, `... scan /workspace --format sarif`, or `... doctor --require-all`.
- **Audit log in a container:** keep the root filesystem read-only and mount a dedicated directory for the log, for example `-v "$PWD/audit:/audit" --audit-log /audit/agentsec.jsonl` (the file is created as UID `65532`). With a root-owned host directory, pre-create the file and `chown 65532`.

### Compose

`compose.yaml` in the repository root runs the GUI with a read-only root filesystem, dropped capabilities, a token from `.env`, and `./workspace` mounted at `/workspace`:

```sh
echo "AGENTSEC_WEB_TOKEN=$(openssl rand -hex 32)" > .env
mkdir -p workspace
docker compose up --build -d
# open http://127.0.0.1:8080/ and paste the token from .env
```

Set `AGENTSEC_WORKSPACE=/path/to/files` to mount a different host directory. To force read-only mode add `--read-only` to the service's `command` (the default command is `web --listen 0.0.0.0:8080 --workspace /workspace`).

### Build locally

```sh
docker build -t agentsec:local .
docker build --build-arg VERSION=0.6.0 --build-arg COMMIT="$(git rev-parse --short HEAD)" -t agentsec:local .
```

Base images can be overridden for mirrors or air-gapped registries with `--build-arg GO_IMAGE=... --build-arg RUNTIME_IMAGE=...`.

### CI and release

`.github/workflows/docker.yml` builds the image on every push/PR and runs two container smoke tests:

1. HTTP, read-only rootfs, tmpfs `/tmp`: token required (`401` without it), `/healthz`, `/api/tools` (13 tools, operator role), `agentsec_tools` (8/8), `agentsec_validate_preflight` on a synthetic clean config, workspace listing, an SSE job stream, jobs list/snapshot, file preview, `/metrics` counters, a headless Chrome DOM render of the GUI (stack health 8/8, action forms incl. `agentsec_scan`, auth overlay hidden), and the image's own `agentsec web healthcheck`.
2. TLS + role tokens: generated certificate mounted read-only with a `viewer`/`operator` tokens file; plain HTTP against the TLS port fails, viewer sees 11 read-only tools and gets `403` on upload, operator sees 13 tools, and `healthcheck --ca` succeeds over HTTPS.

On `v*` tags it publishes multi-arch images to `ghcr.io/amirhosseing/agentsec` with `0.6.0`, `0.6`, `latest` tags, SBOM and build provenance (`provenance: mode=max`).

## Limits

- Role tokens are a single shared credential per named actor with coarse viewer/operator roles; there are no user accounts, OIDC, RBAC per tool, per-user workspaces or session cookies.
- Plain HTTP is the default for loopback; `--tls-cert`/`--tls-key` add HTTPS but there is no automatic HTTP→HTTPS redirect, ACME or certificate reload. Use loopback or a TLS reverse proxy for remote access if you do not enable TLS.
- Jobs are in-memory and best-effort: restarting the server drops job history (at most 32 jobs and 2000 lines per job are kept), and cancelling kills the tool process and reports exit `124`. `/metrics` counters reset on restart.
- Uploads are raw file writes capped at 2 MiB; there is no virus scanning, file-type allowlist or quota beyond the existing-parent and no-symlink rules. Previews return at most 64 KiB of text and skip binary files.
- The GUI only exposes the thirteen allowlisted tools; it does not expose arbitrary CLI flags such as `mcpmap scan --active` or `--bin-dir` changes. Use the CLI or the API for the built-in actions.
- `--workspace` is the only directory tools may read or write; run the server under a dedicated user/container and do not point it at directories you would not let the model read (or, without `--read-only`, write).
