# AgentSec Web GUI and Docker image

AgentSec ships two local interfaces on top of the same nine allowlisted tools: the MCP server (`agentsec mcp serve`) and a browser GUI (`agentsec web`). The GUI is one embedded, offline single-page app plus a small JSON API; there is no CDN, no external asset, no database and no third-party Go dependency. The official Docker image packages the bundle, the GUI, the MCP server and the CLI for container hosts.

![AgentSec web GUI](web-ui.png)

## Run the web GUI

```sh
# Loopback only, no sign-in needed (default http://127.0.0.1:8080/)
agentsec web --workspace /path/to/projects

# Read-only deployment: only the seven read-only tools are exposed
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
| `--read-only` | off | Expose only the seven read-only tools; hide and reject `agentsec_run_catalog` and `agentsec_run_incident`. |
| `--tools NAMES` | all nine | Comma-separated allowlist of tool names (unknown/disabled names fail at startup). |
| `--token TOKEN` | — | Bearer token. Prefer `AGENTSEC_WEB_TOKEN` or `--token-file`; `--token` is visible in process listings. |
| `--token-file FILE` | — | Read the bearer token from a file (trimmed; mutually exclusive with `--token`). |
| `--timeout DUR` | `2m` | Per tool-call timeout (Go duration). |
| `--bin-dir DIR` | bundle/PATH | Tool binary directory, same as `AGENTSEC_BIN_DIR`. |

`agentsec web healthcheck [--url URL] [--timeout DUR]` probes `GET /healthz` (default `http://127.0.0.1:8080/healthz`) and exits 0 on a 2xx response; it is used by the Docker `HEALTHCHECK`.

### What the GUI does

- **Stack health** — runs `agentsec_tools` and shows all eight tools with version, source (`bundled`, `bin-dir`, `path`) and resolved path.
- **Doctor** — runs the aggregated offline self-tests with an optional *Require all eight tools* switch and displays pass/fail/missing chips.
- **Actions** — forms generated from each tool's MCP `inputSchema`:
  - read-only: `agentsec_validate_preflight`, `agentsec_trustgate_scan`, `agentsec_preflight_detect_scan`, `agentsec_mcpmap_plan`, `agentsec_aig_analyze`;
  - writing (inside the workspace only): `agentsec_run_catalog`, `agentsec_run_incident`.
- **Results** — exit-code badge (`OK`, `findings`, `tool error`), duration, raw text output, and a collapsible pretty-printed `structuredContent.report` JSON.
- **Workspace confinement** — every path argument goes through the same validation as MCP: relative only, no `..`/drive/absolute paths, symlinks must resolve inside `--workspace`.

## JSON API

The GUI is a thin client over the MCP tool layer. All `/api/*` calls require `Authorization: Bearer <token>` when a token is configured. Without a token (loopback only), cross-origin browser requests are rejected and same-origin/loopback requests are allowed.

| Endpoint | Description |
|---|---|
| `GET /healthz` | Public liveness probe: `{"ok":true,"service":"agentsec","version":"..."}` |
| `GET /api/tools` | `{"schema":"agentsec.web.tools/v1","version","workspace","read_only","enabled","tools":[ToolDef...]}` |
| `POST /api/tool/<name>` | Body is the JSON arguments object for that tool. Returns the MCP `CallResult` (`content`, `structuredContent`, `isError`). Unknown tools → `404`; disabled tools in `--read-only`/`--tools` mode → `403`; wrong method → `405`; non-JSON body → `415`; body > 1 MiB → `413`. |

```sh
TOKEN="$(openssl rand -hex 32)"
AGENTSEC_WEB_TOKEN="$TOKEN" agentsec web --listen 127.0.0.1:8080 --workspace /srv/workspace &

curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/tools | jq '.enabled'
curl -fsS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"path":"agent-preflight/clean"}' \
  http://127.0.0.1:8080/api/tool/agentsec_validate_preflight | jq '.structuredContent.exit_code'
```

Note: `POST /api/tool/<name>` returns HTTP 200 for tool-level results, including `isError: true` validation failures, so the GUI can display the tool's message. Only transport/protocol errors use non-2xx status codes.

### Security model

- **Same tool layer as MCP.** The GUI calls `mcpserver.Server.CallTool`, so it inherits the allowlist, workspace confinement, read-only filtering, per-call timeout, serialization mutex and the same `structuredContent` contract.
- **Auth and origins.** With a token, every API request must carry the bearer token (constant-time compare); browsers never attach it cross-origin. Without a token, the server should only be bound to loopback and rejects non-loopback/cross-origin `Origin` headers on API requests.
- **Strict browser hardening.** Embedded HTML/CSS/JS only (no inline scripts or external URLs), `Content-Security-Policy: default-src 'self'; script-src 'self'; ...; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API/health responses, 1 MiB body cap, 64 KiB header cap, read/write/idle timeouts, graceful shutdown. All dynamic content is inserted with `textContent`/DOM nodes, never `innerHTML`.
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
  ghcr.io/amirhosseing/agentsec:0.4.0
docker logs agentsec      # shows the listen line, never the token
```

- Put the files you want to inspect in `./workspace`; the container workspace is `/workspace`, and every path in the GUI/API is relative to it.
- The image listens on `0.0.0.0:8080` inside the container, so a token is mandatory; the server refuses to start without `AGENTSEC_WEB_TOKEN` (or `--token-file`). Override the command to use a secret file: `docker run ... ghcr.io/amirhosseing/agentsec:0.4.0 web --listen 0.0.0.0:8080 --workspace /workspace --token-file /run/secrets/agentsec-web-token`.
- **Read-only host mounts:** the container runs as UID/GID `65532`. Read-only scans work with a read-only bind mount; `agentsec_run_catalog` / `agentsec_run_incident` need write access to `/workspace`. On Linux, either `chown -R 65532:65532 ./workspace` or use a named volume (Docker copies the `/workspace` ownership from the image into a new named volume).
- **MCP in the same image:** `docker run ... ghcr.io/amirhosseing/agentsec:0.4.0 mcp serve --http 0.0.0.0:8765 --workspace /workspace --token-file /run/secrets/agentsec-mcp-token` (expose `8765` instead). MCP tokens use `AGENTSEC_MCP_TOKEN` or `--token`/`--token-file`.
- **CLI in the same image:** `docker run --rm -v "$PWD/workspace:/workspace" ghcr.io/amirhosseing/agentsec:0.4.0 version` or `... doctor --require-all`.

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
docker build --build-arg VERSION=0.4.0 --build-arg COMMIT="$(git rev-parse --short HEAD)" -t agentsec:local .
```

Base images can be overridden for mirrors or air-gapped registries with `--build-arg GO_IMAGE=... --build-arg RUNTIME_IMAGE=...`.

### CI and release

`.github/workflows/docker.yml` builds the image on every push/PR and runs a container smoke test: read-only rootfs, tmpfs `/tmp`, token required (`401` without it), `/healthz`, `/api/tools` (9 tools), `agentsec_tools` (8/8), `agentsec_validate_preflight` on a synthetic clean config, and the image's own `agentsec web healthcheck`. On `v*` tags it publishes multi-arch images to `ghcr.io/amirhosseing/agentsec` with `0.4.0`, `0.4`, `latest` tags, SBOM and build provenance (`provenance: mode=max`).

## Limits

- Single shared bearer token; no user accounts, OIDC, CSRF tokens beyond the bearer header/Origin model, or per-user audit log.
- Plain HTTP; use loopback or put a TLS reverse proxy in front for remote access.
- The GUI only exposes the nine allowlisted tools; it does not expose arbitrary CLI flags such as `mcpmap scan --active` or `--bin-dir` changes. Use the CLI or the API for the built-in actions.
- `--workspace` is the only directory tools may read or write; run the server under a dedicated user/container and do not point it at directories you would not let the model read (or, without `--read-only`, write).
