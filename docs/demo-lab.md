# Demo lab: the gateway, a fake model API and an agent, with one command

The lab is the [gateway](gateway.md) story in containers, for a visitor who wants to see it work
before reading about it. It needs Docker with Compose v2 and nothing else: no account, no API key and
no internet beyond the two base images of the build. Everything runs on one loopback address inside
the containers, and the one port it publishes, `127.0.0.1:8443`, is bound to loopback on your
machine.

```sh
docker compose -f deploy/demo/compose.yaml up --build
```

The first start builds the image (about a minute). Watch the output:

```text
setup-1       | demo-setup: creating an owner key (in /state/owner) and trusting it for the gateway
setup-1       | demo-setup: tag agt2_3f2a...
gateway-1     | agent-tag gateway: listening on http://0.0.0.0:8443 (require)
fake-model-1  | fake-model-api: listening on http://127.0.0.1:9000 (Anthropic /v1/messages, OpenAI /v1/chat/completions)
agent-1       | demo-agent: launching sample-agent under the tag agt2_3f2a...
agent-1       | sample-agent: running under tag agt2_3f2a...
agent-1       | sample-agent: HTTP 200, the model says: Hello from the fake model API. No model ran and no real API key was used.
fake-model-1  | fake-model-api: POST /v1/messages - agent-tag fields seen: none
gateway-1     | {"v":1,...,"decision":"forwarded","status":200,"verdict":"verified","mine":true,...}
rogue-1       | demo-rogue: the sample agent again, started by hand, without agent-tag
rogue-1       | sample-agent: refused with HTTP 401: agent-tag gateway: untagged: the request carries no agent-tag launch proof
gateway-1     | {"v":1,...,"decision":"rejected","status":401,"verdict":"untagged",...}
rogue-1       | demo-rogue: refused, as it should be
```

(The log lines are shortened; the ids and the times differ.) Stop it with Ctrl-C, and remove the
containers, the network and the volume with:

```sh
docker compose -f deploy/demo/compose.yaml down --volumes
```

## What runs

| Service | What it is |
| --- | --- |
| `setup` | Runs once: creates an owner key, a tag for the sample agent, and a trust store for the gateway that holds the owner's public key. Writes to the `state` volume. |
| `gateway` | `agent-tag gateway --mode require`, routes `/anthropic/` and `/openai/` to the fake model API, log lines on standard output, `/healthz` and `/metrics` on an ops listener. It owns the network namespace; the three services below join it, so that everything talks over `127.0.0.1` (the gateway allows plain http to a loopback upstream only, and the sidecar of `run --proxy` to a loopback gateway only). |
| `fake-model` | [`examples/fake-model-api`](../examples/fake-model-api/main.go): answers the Anthropic and the OpenAI API with a fixed text, checks no credentials, prints which agent-tag fields each request carried. |
| `agent` | Runs once: `agent-tag run --tag <id> --proxy http://127.0.0.1:8443 -- sample-agent`, for the Anthropic API and for the OpenAI API. |
| `rogue` | Runs once, after `agent`: the same sample agent started without agent-tag. The gateway must refuse it, and the service fails if it does not. |

The containers run as a non-root user with a read-only root file system, no capabilities and
`no-new-privileges`. The image is [`deploy/demo/Dockerfile`](../deploy/demo/Dockerfile): Alpine
with `agent-tag`, the fake model API and the sample agent, built from this tree. For the gateway as
a minimal image to deploy, see [Install](install.md#gateway-image).

## Try things

With the lab running (or after it ran, as long as you did not use `down`):

```sh
# the gateway's log, one JSON line per request
docker compose -f deploy/demo/compose.yaml logs --no-log-prefix gateway | grep '^{'

# a request without a launch proof, from your machine: 401 and the reason
curl -si -X POST http://127.0.0.1:8443/anthropic/v1/messages -d '{}'

# the gateway's metrics (on the ops listener inside the container)
docker compose -f deploy/demo/compose.yaml exec gateway wget -q -O - http://127.0.0.1:9464/metrics | grep requests_total

# the launch log of the agent: the launch ids are the ones in the gateway log
docker compose -f deploy/demo/compose.yaml exec gateway cat /state/launches.jsonl
```

Look at the gateway log in the dashboard, with the binary you built or installed
([Dashboard](dashboard.md)):

```sh
docker compose -f deploy/demo/compose.yaml logs --no-log-prefix gateway | grep '^{' > gateway.jsonl
agent-tag dashboard --gateway-log gateway.jsonl     # open its Gateway page
```

Run the sample agent again, under the same tag:

```sh
docker compose -f deploy/demo/compose.yaml run --rm agent
```

## What it proves, and what it does not

It shows the mechanism: a request is accepted with a launch proof that was signed for that launch,
refused without one, and the provider never sees the proof. It does not show a deployment. The gateway
speaks plain http on a loopback address, the owner key and the gateway's trust live in one volume, and
the "provider" is a fixed answer. For a real deployment read [Gateway](gateway.md), in particular
[Deploying the gateway](gateway.md#deploying-the-gateway) and [Operations](gateway.md#operations).

## CI

[`scripts/validate-demo.sh`](../scripts/validate-demo.sh) is the smoke test, and the `demo-lab` job
of CI runs it on every change: it starts the lab, waits for `agent` and `rogue`, and checks that

- the agent reached the fake model API twice, under its tag, and the fake model saw no agent-tag
  field;
- the gateway logged two verified requests and one refused as `untagged`;
- the one published port is `127.0.0.1:8443`, and a plain request from the host gets 401;
- every launch id in the gateway log is in the launch log, and the metrics count the requests;

and then removes the containers, the network and the volume. Run it yourself with
`scripts/validate-demo.sh`; `AGENT_TAG_DEMO_KEEP=1` leaves the lab running.

The same scenario without containers is [`examples/04-gateway.sh`](../examples/04-gateway.sh), and
`go test ./e2e -run TestExamples` runs it on Linux and macOS.
