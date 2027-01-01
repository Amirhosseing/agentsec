# Installing and verifying AgentSec

AgentSec is distributed as a single release archive per platform (launcher + all eight pinned tool binaries + `share/` self-test data + docs, examples, integrations and schemas), a Docker image, and package manifests stored in this repository.

## Release archives (recommended)

Download `agentsec_<version>_<os>_<arch>.tar.gz` (Linux/macOS) or `agentsec_<version>_windows_amd64.zip` from the [releases page](https://github.com/Amirhosseing/agentsec/releases), extract it, and run `agentsec doctor --require-all` to confirm all eight tools work offline.

## Homebrew (this repository is the tap)

```sh
brew tap Amirhosseing/agentsec https://github.com/Amirhosseing/agentsec
brew install agentsec
agentsec version
```

The formula lives at [`Formula/agentsec.rb`](../Formula/agentsec.rb) and installs the launcher plus the eight bundled tool binaries on macOS and Linux (arm64 and amd64). It is refreshed from the release `checksums.txt` by the release workflow (`scripts/update_packaging.py`), so `brew upgrade agentsec` picks up new releases.

## Scoop (this repository is the bucket)

```powershell
scoop bucket add agentsec https://github.com/Amirhosseing/agentsec
scoop install agentsec
```

The manifest lives at [`bucket/agentsec.json`](../bucket/agentsec.json) and installs all nine executables from the Windows zip archive.

## winget

A portable-package manifest (zip + nested installers for all nine executables) is generated at [`packaging/winget/Amirhosseing.Agentsec.yaml`](../packaging/winget/Amirhosseing.Agentsec.yaml) and refreshed on every release. Submitting it to [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) is a manual step (`wingetcreate submit`); until then, install from the release zip or Scoop.

## Docker

```sh
docker pull ghcr.io/amirhosseing/agentsec:0.9.2
docker run --rm ghcr.io/amirhosseing/agentsec:0.9.2 version
```

The image is multi-arch (linux/amd64, linux/arm64), distroless and runs as nonroot. See [`web.md`](web.md#docker) for the web GUI/MCP/CLI flags, healthcheck with `--ca`, and `--tokens-file` usage. The image carries the `io.modelcontextprotocol.server.name="io.github.Amirhosseing/agentsec"` label used for MCP Registry ownership.

## Go

```sh
go install github.com/Amirhosseing/agentsec/cmd/agentsec@latest
```

This installs only the `agentsec` launcher; it finds the tools in `AGENTSEC_BIN_DIR`, beside the `agentsec` binary, or on `PATH`. Use a release archive or Docker for the full pinned bundle.

## Shell completion

```sh
agentsec completion bash       # or zsh, fish, powershell
source <(agentsec completion bash)
```

## Verifying releases

Every release publishes:

- `checksums.txt` — SHA-256 of every archive and SBOM (`checksums.txt` itself is covered by `checksums.txt.sigstore.json` and the provenance attestation);
- `*.cdx.json` — a CycloneDX 1.5 SBOM per bundle archive (every bundled file with SHA-256 and size);
- `*.sigstore.json` — keyless Sigstore (cosign) bundles for every archive, SBOM, provenance file and `checksums.txt`;
- `*.intoto.jsonl` — SLSA build provenance for every archive, SBOM and `checksums.txt`, also available through GitHub's attestation API;
- GitHub build-provenance attestations for every archive, SBOM and `checksums.txt`.

```sh
sha256sum -c checksums.txt --ignore-missing

gh attestation verify agentsec_0.9.2_linux_amd64.tar.gz --repo Amirhosseing/agentsec

slsa-verifier verify-artifact agentsec_0.9.2_linux_amd64.tar.gz \
  --provenance-path agentsec_0.9.2_linux_amd64.tar.gz.intoto.jsonl \
  --source-uri github.com/Amirhosseing/agentsec \
  --source-tag v0.9.2

cosign verify-blob \
  --bundle agentsec_0.9.2_linux_amd64.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/agentsec/.github/workflows/release.yml@refs/tags/v0.9.2" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  agentsec_0.9.2_linux_amd64.tar.gz
```

After extracting, `agentsec verify <bundle-dir>` checks the launcher and all eight tool binaries offline against `sbom.cdx.json` (SHA-256 + size) and exits 1 on any mismatch.

## GitHub Marketplace

The composite Action is declared in [`action.yml`](../action.yml) with Marketplace metadata (name, description, branding). Publishing the Action to the GitHub Marketplace is a manual step in the GitHub UI: create/edit the release for the version tag and tick **Publish this Action to the GitHub Marketplace** (the first Marketplace release must be created through the UI). After that the Action is listed as **AgentSec Scan**; it can always be referenced directly as `uses: Amirhosseing/agentsec@v0.9.2`.

## MCP Registry

[`server.json`](../server.json) describes AgentSec for the official [MCP Registry](https://registry.modelcontextprotocol.io) (schema `2025-12-11`):

- name `io.github.Amirhosseing/agentsec`
- OCI package `ghcr.io/amirhosseing/agentsec:0.9.2`, stdio transport, arguments `mcp serve --stdio --read-only`
- the image label `io.modelcontextprotocol.server.name` proves package ownership.

Publishing is authenticated with GitHub OIDC in [`publish-mcp.yml`](../.github/workflows/publish-mcp.yml). The workflow validates `server.json`, downloads and verifies a pinned `mcp-publisher` with cosign, publishes it, and asserts that registry search returns the exact name and version. For a manual alternative:

```sh
mcp-publisher login github          # device/browser flow as @Amirhosseing
mcp-publisher validate server.json
mcp-publisher publish server.json
curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.Amirhosseing/agentsec"
```

The registry accepted `io.github.Amirhosseing/agentsec` version `0.9.0` on 2026-12-27 in [workflow run 52109416862](https://github.com/Amirhosseing/agentsec/actions/runs/52109416862). Registry search returned exactly that server name; the image's canonical ownership annotation was verified independently on both linux/amd64 and linux/arm64 before publication.

**Glama:** indexes public GitHub MCP repositories automatically; [`glama.json`](../glama.json) claims maintainership for `@Amirhosseing`. **Smithery:** publishing is manual (web or `smithery mcp publish` over a remote Streamable HTTP URL or `.mcpb` bundle; Smithery's hosted proxy was retired in October 2026), so no automated listing is provided here.

## The rest of the stack

The other six stack tools follow the same pattern in their own repositories (`Formula/<tool>.rb`, `bucket/<tool>.json`, `packaging/winget/...`, release verification with SBOM + cosign + `gh attestation verify`), and `preflight` / `agent-preflight` additionally ship install scripts, docs sites and Marketplace listings. Use each repository's README for its exact tap/bucket names and commands.
