# AgentSec image: verified tool bundle + web GUI / MCP server + `agentsec` CLI.
# Build: docker build -t agentsec:local .
# Run:   docker run --rm -p 127.0.0.1:8080:8080 -e AGENTSEC_WEB_TOKEN=... \
#          -v "$PWD/workspace:/workspace" agentsec:local
#
# Base images can be overridden for mirrors/air-gapped registries with
# --build-arg GO_IMAGE=... --build-arg RUNTIME_IMAGE=...
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# The official golang image already provides bash, curl, tar/gzip, CA
# certificates and python3 (for the SBOM generator and zip packaging), so no
# apt-get installation is needed in the build stage.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETARCH=amd64
ARG VERSION=0.9.2
ARG COMMIT=unknown
ARG DATE=
# Allow an older override GO_IMAGE to fetch the pinned Go toolchain (go.mod
# requires 1.27.5); the default golang:1.27.5-bookworm image needs no download.
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY . .
RUN set -eux; \
    OS=linux ARCH="${TARGETARCH}" VERSION="${VERSION}" COMMIT="${COMMIT}" \
      DATE="${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}" bash scripts/build-release.sh; \
    bash scripts/bundle-tools.sh --os linux --arch "${TARGETARCH}" --bundle-dir dist/bundle; \
    mkdir -p /dist; \
    cp -R dist/bundle /dist/bundle; \
    python3 scripts/make-sbom.py --bundle /dist/bundle --version "${VERSION}" \
      --platform "linux/${TARGETARCH}" --output /dist/bundle/sbom.cdx.json; \
    mkdir -p /out/workspace /out/tmp; \
    chmod 1777 /out/tmp; \
    chmod -R a+rX /dist/bundle

FROM ${RUNTIME_IMAGE}
ARG VERSION=0.9.2
ARG COMMIT=unknown
LABEL org.opencontainers.image.title="AgentSec" \
      org.opencontainers.image.description="One CLI, MCP server and web GUI for the Agent Security Stack" \
      org.opencontainers.image.source="https://github.com/Amirhosseing/agentsec" \
      org.opencontainers.image.url="https://github.com/Amirhosseing/agentsec" \
      org.opencontainers.image.documentation="https://github.com/Amirhosseing/agentsec#docker" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      io.modelcontextprotocol.server.name="io.github.Amirhosseing/agentsec"
WORKDIR /workspace
COPY --from=build --chown=65532:65532 /dist/bundle/ /app/
COPY --from=build --chown=65532:65532 /out/workspace /workspace
COPY --from=build --chown=65532:65532 /out/tmp /tmp
ENV HOME=/tmp \
    TMPDIR=/tmp
EXPOSE 8080
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/app/agentsec", "web", "healthcheck", "--url", "http://127.0.0.1:8080/healthz"]
ENTRYPOINT ["/app/agentsec"]
CMD ["web", "--listen", "0.0.0.0:8080", "--workspace", "/workspace"]
