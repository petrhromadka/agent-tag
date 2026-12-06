# syntax=docker/dockerfile:1
#
# The demo lab image: agent-tag, the fake model API and the sample agent (examples/), built from
# this tree, on Alpine so that the lab scripts have a shell. One image serves every service of
# compose.yaml; the stage "edr" is the image of compose.edr.yaml. It is a demo, not a deployment:
# for the gateway as a minimal image see packaging/docker/Dockerfile.
#
#   docker compose -f deploy/demo/compose.yaml up --build
#   docker compose -f deploy/demo/compose.edr.yaml up --build --abort-on-container-exit
#
# Pins, as of 2026-12-06 (the Go toolchain is the one go.mod names):
#   golang:1.27.3     multi-arch index digest (the same pin as packaging/docker/Dockerfile)
#   alpine:3.24.4     multi-arch index digest

FROM --platform=$BUILDPLATFORM golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -buildvcs=false -o /out/ ./cmd/agent-tag ./examples/fake-model-api ./examples/sample-agent

# The EDR lab image (build target "edr" of deploy/demo/compose.edr.yaml): the same binaries on the
# same Alpine, plus curl and jq to talk to Elasticsearch (the two Alpine packages are installed
# from the repository of the pinned release when the image is built), the lab scripts of
# deploy/demo/edr, two copies of the sample agent that are named like the agents they stand for
# (the catalog recognizes `claude` and `codex` by their image name) and the shipped Elastic rules.
# This stage comes before the last one, which stays the default target of compose.yaml.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS edr
RUN apk add --no-cache curl jq
COPY --from=build /out/agent-tag /usr/local/bin/agent-tag
COPY --from=build /out/sample-agent /edr/bin/claude
COPY --from=build /out/sample-agent /edr/bin/codex
COPY deploy/demo/edr/ /edr/
COPY rules/elastic/llm-egress.ndjson /edr/llm-egress.ndjson
RUN chmod 0755 /edr/*.sh /edr/impostor/agent-tag \
 && mkdir -p /state && chown 65532:65532 /state
USER 65532:65532
ENV PATH=/edr/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    AGENT_TAG_HOME=/state/owner \
    AGENT_TAG_MARKER_DIR=/tmp/agent-tag/active \
    AGENT_TAG_LAUNCH_LOG=/state/launches.jsonl \
    NO_COLOR=1
CMD ["/edr/lab.sh"]

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
COPY --from=build /out/ /usr/local/bin/
COPY deploy/demo/lab/ /demo/
# /state is a named volume in compose.yaml: the owner's agent-tag home, the gateway's trust, the tag
# id and the launch log. It belongs to the user the lab runs as, which a new named volume copies from
# here. The agent's marker files go to /tmp, a tmpfs there.
RUN chmod 0755 /demo/*.sh \
 && mkdir -p /state && chown 65532:65532 /state
USER 65532:65532
ENV AGENT_TAG_HOME=/state/owner \
    AGENT_TAG_MARKER_DIR=/tmp/agent-tag/active \
    AGENT_TAG_LAUNCH_LOG=/state/launches.jsonl \
    NO_COLOR=1
