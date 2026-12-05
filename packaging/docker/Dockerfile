# syntax=docker/dockerfile:1
#
# The agent-tag gateway as a minimal image: one static binary on distroless, running as a
# non-root user, with no shell and no package manager.
#
#   docker build -f packaging/docker/Dockerfile -t agent-tag-gateway .
#
# The binary is built by scripts/build-release.sh, with the same flags as a release, so for the same
# version, commit and SOURCE_DATE_EPOCH it is byte-identical to the release asset
# agent-tag-linux-<arch>. To rebuild a release's image, pass the values in its BUILD-INFO:
#
#   docker build -f packaging/docker/Dockerfile -t agent-tag-gateway \
#     --build-arg VERSION=v1.2.3 --build-arg COMMIT=<commit> --build-arg SOURCE_DATE_EPOCH=<epoch> .
#
# Run it (docs/install.md and docs/gateway.md have the whole story). The trust the gateway checks
# proofs against, the owner keys in trusted/ and any revocation lists, is a directory you mount
# read-only at /etc/agent-tag; arguments after the image name are agent-tag gateway flags:
#
#   docker run --rm -p 8443:8443 -v "$PWD/trust:/etc/agent-tag:ro" agent-tag-gateway \
#     --mode require --public-url https://gw.example.com
#
# Pins, as of 2026-12-05. Bump them together with go.mod's toolchain line: the build refuses a Go
# that go.mod does not name.
#   golang:1.27.3                             multi-arch index digest
#   gcr.io/distroless/static-debian13:nonroot multi-arch index digest

FROM --platform=$BUILDPLATFORM golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e AS build
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
# Build time, as Unix seconds. The default is the Unix epoch, so an image built without a value
# says 1970-01-01 rather than a time that would differ from build to build.
ARG SOURCE_DATE_EPOCH=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN scripts/build-release.sh --out /out --targets "linux/${TARGETARCH}" \
      --version "${VERSION}" --commit "${COMMIT}" --epoch "${SOURCE_DATE_EPOCH}" \
 && cp "/out/agent-tag-linux-${TARGETARCH}" /out/agent-tag

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/agent-tag /usr/local/bin/agent-tag
# The store the gateway reads its trust from; mount your own over it.
ENV AGENT_TAG_HOME=/etc/agent-tag
EXPOSE 8443
# 0.0.0.0 is needed to be reachable from outside the container. Without --tls-cert the gateway
# warns that it speaks plain HTTP: put a TLS terminator in front, or pass --tls-cert and --tls-key.
ENTRYPOINT ["/usr/local/bin/agent-tag", "gateway", "--listen", "0.0.0.0:8443"]
