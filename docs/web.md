# AgentSec Web GUI and Docker image

AgentSec ships two local interfaces on top of the same twelve allowlisted tools: the MCP server (`agentsec mcp serve`) and a browser GUI (`agentsec web`). The GUI is one embedded, offline single-page app plus a small JSON API; there is no CDN, no external asset, no database and no third-party Go dependency. The official Docker image packages the bundle, the GUI, the MCP server and the CLI for container hosts.

![AgentSec web GUI](web-ui.png)

## Run the web GUI

```sh
# Loopback only, no sign-in needed (default http://127.0.0.1:8080/)
agentsec web --workspace /path/to/projects

# Read-only deployment: only the ten read-only tools are exposed
agentsec web --listen 127.0.0.1:8080 --read-only --workspace /srv/workspace

# Non-loopback listens require a token; pass it through the environment or a file
export AGENTSEC_WEB_TOKEN="$(openssl rand -hex 32)"
agentsec web --listen 0.0.0.0:8080 --workspace /workspace
agentsec web --listen 0.0.0.0:8080 --token-file /run/secrets/agentsec-web-token --workspace /workspace
```

Open the URL, paste the token if one is configured, and use the GUI. You can also open `http://127.0.0.1:8080/#token=...`; the page moves the token into `sessionStorage` and strips it from the address bar immediately.

### Flags

| Flag | Default | Purpose |
|---|---|---|
| `--listen ADDR` | `127.0.0.1:8080` | Listen address. Non-loopback addresses require a token. |
| `--workspace DIR` | `.` | Directory tools may access. Every action path is relative to it. |
| `--read-only` | off | Expose only the ten read-only tools; hide and reject `agentsec_run_catalog` and `agentsec_run_incident`, and disable uploads (`403`). |
| `--tools NAMES` | all twelve | Comma-separated allowlist of tool names (unknown/disabled names fail at startup). |
| `--token TOKEN` | — | Bearer token. Prefer `AGENTSEC_WEB_TOKEN` or `--token-file`; `--token` is visible in process listings. |
| `--token-file FILE` | — | Read the bearer token from a file (trimmed; mutually exclusive with `--token`). |
| `--timeout DUR` | `2m` | Per tool-call timeout (Go duration). |
| `--bin-dir DIR` | bundle/PATH | Tool binary directory, same as `AGENTSEC_BIN_DIR`. |
| `--audit-log FILE` | — | Append one JSON line per tool call to `FILE` (created with mode `0600`): `{time, tool, args, exit_code, is_error, duration_ms}`. `args` is truncated to 512 bytes; tokens are never written. |
| `--rate-limit N` | `0` (off) | Token bucket (capacity `max(1, N)`, refill `N`/s) on tool calls, job creation/cancel and uploads. Rejected requests get `429` with `Retry-After: 1`. Listings, health and SSE streams are not rate-limited. |

`agentsec web healthcheck [--url URL] [--timeout DUR]` probes `GET /healthz` (default `http://127.0.0.1:8080/healthz`) and exits 0 on a 2xx response; it is used by the Docker `HEALTHCHECK`.

### What the GUI does

- **Stack health** — runs `agentsec_tools` and shows all eight tools with version, source (`bundled`, `bin-dir`, `path`) and resolved path.
- **Doctor** — runs the aggregated offline self-tests with an optional *Require all eight tools* switch and displays pass/fail/missing chips.
- **Actions** — forms generated from each tool's MCP `inputSchema` (required fields first):
  - read-only: `agentsec_validate_preflight`, `agentsec_trustgate_scan`, `agentsec_preflight_detect_scan`, `agentsec_mcpmap_plan`, `agentsec_aig_analyze`, `agentsec_preflight_check`, `agentsec_catalog_list`, `agentsec_catalog_diff`;
  - writing (inside the workspace only): `agentsec_run_catalog`, `agentsec_run_incident`.
- **Live progress and cancel** — every run starts an async job and streams its output over Server-Sent Events. Child tool output (and recipe step lines) appears line by line while the tool runs; **Cancel** calls `DELETE /api/jobs/<id>`, which cancels the tool's context (`exit 124`, `canceled`) and still delivers a final result.
- **Results** — exit-code badge (`OK`, `findings`, `tool error`, `canceled/timeout`), duration, raw text output, a collapsible pretty-printed `structuredContent.report` JSON, **Copy output**, **Download output** (`.txt`) and **Download report JSON** (`.json`, client-side Blob).
- **Workspace files** — **Browse files** opens a read-only directory browser rooted at `--workspace` (folders first, sizes, symlinks shown but never followed, copy-path button). When not in `--read-only` mode, **Upload** sends a file (≤ 2 MiB) into the current workspace directory.
- **Workspace confinement** — every path argument goes through the same validation as MCP: relative only, no `..`/drive/absolute paths, symlinks must resolve inside `--workspace`.

## JSON API

The GUI is a thin client over the MCP tool layer. All `/api/*` calls require `Authorization: Bearer <token>` when a token is configured. Without a token (loopback only), cross-origin browser requests are rejected and same-origin/loopback requests are allowed.

| Endpoint | Description |
|---|---|
| `GET /healthz` | Public liveness probe: `{"ok":true,"service":"agentsec","version":"..."}` |
| `GET /api/tools` | `{"schema":"agentsec.web.tools/v1","version","workspace","read_only","enabled","tools":[ToolDef...]}` |
| `POST /api/tool/<name>` | Synchronous call: body is the JSON arguments object. Returns the MCP `CallResult` (`content`, `structuredContent`, `isError`). Unknown tool `404`; disabled tool `403`; wrong method `405`; non-JSON body `415`; body > 1 MiB `413`. |
| `POST /api/jobs` | Start an async call: body `{"tool":"<name>","arguments":{...}}` → `202 {"id":"<32 hex>","tool":"..."}`. Same validation as `/api/tool/<name>` (`404` unknown, `403` disabled, `400` bad body, `415`, `413`). |
| `GET /api/jobs/<id>/events` | Server-Sent Events stream: `event: progress` (JSON string line) for each output line, then `event: result` (the MCP `CallResult` JSON), then `event: done` (`{"id":"..."}`). Replays lines already produced, so a late subscriber sees everything. `404` for unknown/malformed ids. |
| `DELETE /api/jobs/<id>` | Cancel a running job → `200 {"id":"...","canceled":true}`; the tool's context is canceled and the SSE stream still ends with a result (`exit_code: 124`). |
| `GET /api/workspace?path=DIR` | List a workspace directory (`""`/`.` = root) → `{"path":"<clean rel>","entries":[{"name","path","dir","size","symlink"}],"truncated":bool}`. Dirs first, hidden files included, symlinks reported but not followed, capped at 1000 entries. `400` for traversal, non-directories or missing paths. |
| `POST /api/upload?path=FILE[&overwrite=1]` | Raw body (`Content-Type: application/octet-stream`, ≤ 2 MiB) written to a workspace file → `201 {"path","size"}`. Parent directory must already exist inside the workspace; existing files are refused (`400`) unless `overwrite=1`; symlinks and directories are never overwritten. `403` in `--read-only` mode, `413` over 2 MiB, `415` for other content types. |

```sh
TOKEN="$(openssl rand -hex 32)"
AGENTSEC_WEB_TOKEN="$TOKEN" agentsec web --listen 127.0.0.1:8080 --workspace /srv/workspace &
AUTH="Authorization: Bearer $TOKEN"

curl -fsS -H "$AUTH" http://127.0.0.1:8080/api/tools | jq '.enabled'
curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"path":"agent-preflight/clean"}' \
  http://127.0.0.1:8080/api/tool/agentsec_validate_preflight | jq '.structuredContent.exit_code'

# Async job + live SSE stream
JOB=$(curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"tool":"agentsec_doctor","arguments":{"require_all":true}}' \
  http://127.0.0.1:8080/api/jobs | jq -r '.id')
curl -fsS -N -H "$AUTH" "http://127.0.0.1:8080/api/jobs/$JOB/events"

# Browse and upload into the workspace
curl -fsS -H "$AUTH" 'http://127.0.0.1:8080/api/workspace?path=.'
curl -fsS -H "$AUTH" -H 'Content-Type: application/octet-stream' \
  --data-binary @local-config.json 'http://127.0.0.1:8080/api/upload?path=uploads/local-config.json'
```

Notes:

- `POST /api/tool/<name>` and the `event: result` payload return tool-level results (including `isError: true` validation failures) as data, so the GUI can display the tool's message. Only transport/protocol errors use non-2xx HTTP status codes.
- Jobs live only in memory: the store keeps at most 32 jobs (the oldest is evicted and canceled when a new one starts) and at most 2000 progress lines per job. Job ids are random 128-bit hex strings and every job endpoint requires auth when a token is configured.
- The GUI streams SSE with `fetch` + `ReadableStream` rather than `EventSource` because `EventSource` cannot send the `Authorization` header. If a server without `/api/jobs` is targeted, the GUI falls back to the synchronous `/api/tool/<name>` endpoint.

### Security model

- **Same tool layer as MCP.** Jobs and direct calls both go through `mcpserver.Server.CallTool`, so they inherit the allowlist, workspace confinement, read-only filtering, per-call timeout, locking and the same `structuredContent` contract. Directory listing and upload validation also live in `mcpserver` (`ListWorkspace`, `PrepareUpload`).
- **Concurrency.** Read-only tools take a shared read lock and may run in parallel; the two writing tools (`agentsec_run_catalog`, `agentsec_run_incident`) take the exclusive write lock, so workspace writes never race reads within the process.
- **Auth and origins.** With a token, every API request (including SSE streams, workspace listing, jobs and uploads) must carry the bearer token (constant-time compare); browsers never attach it cross-origin. Without a token, the server should only be bound to loopback and rejects non-loopback/cross-origin `Origin` headers on API requests.
- **Uploads and listing stay inside the workspace.** Uploads require an existing parent directory inside `--workspace` after symlink resolution, never follow or overwrite symlinks, are capped at 2 MiB, and are refused entirely under `--read-only`. The browser never serves file contents — only names/sizes from the workspace — and tool paths still go through the normal confinement checks.
- **Strict browser hardening.** Embedded HTML/CSS/JS only (no inline scripts or external URLs), `Content-Security-Policy: default-src 'self'; script-src 'self'; ...; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API/health responses, 1 MiB JSON body cap (2 MiB upload cap), 64 KiB header cap, read/write/idle timeouts, graceful shutdown. All dynamic content is inserted with `textContent`/DOM nodes, never `innerHTML`.
- **Audit and throttling.** `--audit-log FILE` records one JSON line per `CallTool` invocation (stdio, HTTP and web alike) with tool name, truncated arguments, exit code, error flag and duration; tokens and request headers are never included. `--rate-limit N` bounds abusive callers with `429` + `Retry-After`.
- **Not multi-user.** The GUI is an operator tool with a single shared bearer token; there are no accounts, roles or per-user audit trail. Put it behind your own SSO/auth proxy if multiple people need access, or keep it on loopback.

## Docker

The official image is `ghcr.io/amirhosseing/agentsec` (linux/amd64 and linux/arm64). It is built from this repository with the same pinned, SHA-256-verified tools, includes `sbom.cdx.json`, runs as the nonroot user `65532`, uses a distroless runtime with no shell or package manager, and exposes port `8080`.

```sh
docker run --rm -d --name agentsec \
  -p 127.0.0.1:8080:8080 \
  -e AGENTSEC_WEB_TOKEN="$(openssl rand -hex 32)" \
  -v "$PWD/workspace:/workspace" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges:true \
  ghcr.io/amirhosseing/agentsec:0.5.0
docker logs agentsec      # shows the listen line, never the token
```

- Put the files you want to inspect in `./workspace`; the container workspace is `/workspace`, and every path in the GUI/API is relative to it.
- The image listens on `0.0.0.0:8080` inside the container, so a token is mandatory; the server refuses to start without `AGENTSEC_WEB_TOKEN` (or `--token-file`). Override the command to use a secret file: `docker run ... ghcr.io/amirhosseing/agentsec:0.5.0 web --listen 0.0.0.0:8080 --workspace /workspace --token-file /run/secrets/agentsec-web-token`.
- **Read-only host mounts:** the container runs as UID/GID `65532`. Read-only scans and workspace browsing work with a read-only bind mount or read-only rootfs; `agentsec_run_catalog`, `agentsec_run_incident` and GUI uploads need write access to `/workspace` (and the host mount). On Linux, either `chown -R 65532:65532 ./workspace` or use a named volume (Docker copies the `/workspace` ownership from the image into a new named volume).
- **MCP in the same image:** `docker run ... ghcr.io/amirhosseing/agentsec:0.5.0 mcp serve --http 0.0.0.0:8765 --workspace /workspace --token-file /run/secrets/agentsec-mcp-token` (expose `8765` instead). MCP tokens use `AGENTSEC_MCP_TOKEN` or `--token`/`--token-file`.
- **CLI in the same image:** `docker run --rm -v "$PWD/workspace:/workspace" ghcr.io/amirhosseing/agentsec:0.5.0 version` or `... doctor --require-all`.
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
docker build --build-arg VERSION=0.5.0 --build-arg COMMIT="$(git rev-parse --short HEAD)" -t agentsec:local .
```

Base images can be overridden for mirrors or air-gapped registries with `--build-arg GO_IMAGE=... --build-arg RUNTIME_IMAGE=...`.

### CI and release

`.github/workflows/docker.yml` builds the image on every push/PR and runs a container smoke test: read-only rootfs, tmpfs `/tmp`, token required (`401` without it), `/healthz`, `/api/tools` (12 tools), `agentsec_tools` (8/8), `agentsec_validate_preflight` on a synthetic clean config, workspace listing, an SSE job stream (progress/result/done), a headless Chrome DOM render of the GUI (stack health, action forms, catalog actions, auth overlay hidden), and the image's own `agentsec web healthcheck`. On `v*` tags it publishes multi-arch images to `ghcr.io/amirhosseing/agentsec` with `0.5.0`, `0.5`, `latest` tags, SBOM and build provenance (`provenance: mode=max`).

## Limits

- Single shared bearer token; no user accounts, OIDC, CSRF tokens beyond the bearer header/Origin model, or per-user attribution in the audit log.
- Plain HTTP; use loopback or put a TLS reverse proxy in front for remote access.
- Jobs are in-memory and best-effort: restarting the server drops job history (at most 32 jobs and 2000 lines per job are kept), and cancelling kills the tool process and reports exit `124`.
- Uploads are raw file writes capped at 2 MiB; there is no virus scanning, file-type allowlist or quota beyond the existing-parent and no-symlink rules.
- The GUI only exposes the twelve allowlisted tools; it does not expose arbitrary CLI flags such as `mcpmap scan --active` or `--bin-dir` changes. Use the CLI or the API for the built-in actions.
- `--workspace` is the only directory tools may read or write; run the server under a dedicated user/container and do not point it at directories you would not let the model read (or, without `--read-only`, write).
