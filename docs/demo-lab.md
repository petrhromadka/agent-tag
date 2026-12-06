# Demo lab: the gateway, a fake model API and an agent, with one command

The lab is the [gateway](gateway.md) story in containers, for a visitor who wants to see it work
before reading about it. It needs Docker with Compose v2 and nothing else: no account, no API key and
no internet beyond the two base images of the build. Everything runs on one loopback address inside
the containers, and the one port it publishes, `127.0.0.1:8443`, is bound to loopback on your
machine.

A second lab, for the EDR side (Elasticsearch, a sample endpoint and `reconcile`), is
[further down](#edr-detection-lab-elastic).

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

## EDR detection lab (Elastic)

The second lab is the [reconcile](reconcile.md) story: what an EDR can and cannot tell about an agent
that claims a tag, with Elasticsearch as the EDR's store. It needs Docker with Compose v2 and 2 GB of memory
for Elasticsearch (the container is limited to that). No account, no licence and no internet beyond
the images of the build: the Elastic image, which is large, and the Go and Alpine images of the lab's.

```sh
docker compose -f deploy/demo/compose.edr.yaml up --build --abort-on-container-exit
```

The first start builds the image and pulls Elasticsearch 9.5.7 (a few minutes on a slow connection),
then Elasticsearch needs about 30 seconds to come up. The command ends with exit code 0 when what it
shows is what it should show, and stops Elasticsearch with it. Remove the volume with
`docker compose -f deploy/demo/compose.edr.yaml down --volumes`. The output, shortened:

```text
lab-1  | === 3/5 The endpoint runs three agents; its sensor ships ECS process events
lab-1  | endpoint: what the sensor recorded for the agents (the launch of each, as an EDR sees it):
lab-1  |   tagged    pid 31  sha256 1c0f6e0b5a7e  /usr/local/bin/agent-tag
lab-1  |     $ agent-tag run --tag agt2_3f2a...  -- claude --idle 300s
lab-1  |   tagged    pid 38  sha256 d148823d3911  /edr/bin/claude
lab-1  |   impostor  pid 32  sha256 8c7b0f4d2e19  /bin/busybox
lab-1  |     $ /bin/sh /edr/impostor/agent-tag run --tag agt2_3f2a...  -- claude --idle 300s
lab-1  |   impostor  pid 36  sha256 d148823d3911  /edr/bin/claude
lab-1  |   untagged  pid 33  sha256 d148823d3911  /edr/bin/codex
lab-1  | === 4/5 The owner reconciles the events and pushes the verdicts
lab-1  | 3 agents: 1 verified (1 mine), 0 other owner, 1 claim invalid, 1 untagged
lab-1  | agent-tag: es-lookup: agent-tag-verdicts: 5 verdicts indexed, 0 rows of earlier runs removed
lab-1  | === 5/5 The SOC reads the verdicts and the rule hits
lab-1  | labels.lab_role| process.name  |  process.pid  |    parent     |    verdict    |   verdict_reason   |       tag       |...
lab-1  | impostor       |claude         |36             |busybox        |claim-invalid  |launcher-not-genuine|agt2_3f2a...     |...
lab-1  | tagged         |claude         |38             |agent-tag      |verified       |null                |agt2_3f2a...     |...
lab-1  | untagged       |codex          |33             |busybox        |untagged       |null                |null             |...
lab-1  | == Rule hits: agent-tag-llm-egress-verdicts (a process asked for a model API host and has no verified verdict)
lab-1  | codex          |33             |untagged       |null                |api.openai.com   |null             
lab-1  | claude         |36             |claim-invalid  |launcher-not-genuine|api.anthropic.com|agt2_3f2a...     
lab-1  | ok: the tagged agent is verified
lab-1  | ok: the impostor agent is claim-invalid (launcher-not-genuine)
lab-1  | ok: the untagged agent is untagged
lab-1  | ok: the rule hits the impostor and the untagged agent, and not the verified one
lab-1  | edr lab: verified=1 claim-invalid=1 untagged=1 - all checks passed
lab-1 exited with code 0
Aborting on container exit...
```

(The ids, hashes and process ids differ on every run, and compose may print the columns of the
tables wider than here.)

### What runs

Two containers. `elasticsearch` is the stock image, with security on, one node and nothing published
to your machine. `lab` joins its network namespace (the connectors send credentials over plain http to
a loopback address only, so the two must share `127.0.0.1`, as the gateway lab's services do) and runs
five steps, one script each in [`deploy/demo/edr`](../deploy/demo/edr):

| Step | Who | What happens |
| --- | --- | --- |
| 1 `setup.sh` | The owner | `keygen` and `issue`: an owner key and a tag for the agent. |
| 2 `provision.sh` | The security team | Index templates for Defend-style process and DNS events, and three identities with least privilege ([Elastic connectors](connectors/elastic.md#privileges-least-privilege)): a user that may write the events, an API key that may only read the process events (the `reconcile` source), and a user that may only manage `agent-tag-verdicts` (the target). The administrator is used for the setup and the report only. |
| 3 `endpoint.sh` | The endpoint | Runs three agents for real: **tagged**, `agent-tag run --tag <id> -- claude`; **impostor**, the same words on the command line behind a launcher that is not agent-tag (`impostor/agent-tag`, a shell script that starts the agent and checks nothing); **untagged**, `codex`, which nobody launched. A sensor records each process as an ECS `process` start event with its parent and ships it to Elasticsearch. |
| 4 `reconcile.sh` | The owner | `agent-tag reconcile --from es --push es-lookup --launcher /usr/local/bin/agent-tag`: pulls the events by ES\|QL, decides a verdict per agent process and pushes the verdicts to the lookup index. |
| 5 `report.sh` | The SOC | Joins the process events with the lookup index (`LOOKUP JOIN`), prints a verdict per agent and the hits of the shipped rule, and fails the lab if the answer is not one `verified`, one `claim-invalid` (`launcher-not-genuine`) and one `untagged`. |

The impostor is the point of the lab. Its command line is the tagged agent's, tag id and all, and an
EDR rule that reads the tag id off a command line (a [detection rule](detection.md)) cannot tell them
apart: both are "tagged". Only `reconcile` can, because the EDR also recorded what a process cannot
write about itself, the SHA-256 of the image that ran: one launcher is the build the owner vouches for
(`--launcher`), the other is `/bin/busybox`.

The rule hits are the rule `agent-tag-llm-egress-verdicts` of
[`rules/elastic/llm-egress.ndjson`](../rules/elastic/llm-egress.ndjson), "a process asked for a model
API host and has no verified verdict", whose ES|QL text the report reads out of that file and runs over
the DNS events of the endpoint, with two columns added for the table. It hits the impostor and the
untagged agent, and not the verified one. In a deployment Kibana runs that rule on a schedule; the lab
has no Kibana, so it runs the query once.

### Try things

Read the whole run again without starting anything (the containers stay until `down`):

```sh
docker compose -f deploy/demo/compose.edr.yaml logs --no-log-prefix lab
```

Run the lab as often as you like: every run starts from nothing (the lab deletes its indices and its
state). To see what the impostor changes, edit `deploy/demo/edr/impostor/agent-tag` or the three
commands in `deploy/demo/edr/endpoint.sh`, for instance run the agent as `--idle 20s` or give the
untagged agent a launcher, and run the command above again; it rebuilds the image. The expectations
of `report.sh` (one `verified`, one `claim-invalid`, one `untagged`) are in that script too: change
them with the scenario.

### What it proves, and what it does not

It shows the loop on one machine: an EDR's process events, `reconcile` over the Elastic connector, the
lookup index, and a detection rule that uses the verdicts. The processes and their facts are real
(image path and hash, parent, command line, account and start time come from `/proc`). The sensor is a
shell script that reads `/proc`, not Elastic Defend, and not an agent of the Elastic Stack: the events
have Defend's field names, nothing else of Defend. The DNS events are written by the script, one per
agent, for the model API host that agent's catalog entry names; no name is resolved and the container
has no route anywhere. There is no Kibana, so no alert is raised, only the rule's query is run. It is one
host, one launcher build, three processes and a throwaway password. For a real deployment read
[Elastic connectors](connectors/elastic.md), [Reconcile](reconcile.md) and
[`rules/elastic/install.txt`](../rules/elastic/install.txt).

### CI (EDR lab)

[`scripts/validate-edr-lab.sh`](../scripts/validate-edr-lab.sh) is the smoke test, and the `edr-lab` job
of CI runs it on every change: it pulls Elasticsearch while the lab image builds, runs the command above
and checks that it exits 0, that the lab says one `verified`, one `claim-invalid` (`launcher-not-genuine`)
and one `untagged`, that reconcile counted the same, that the rule hit the two unverified agents and not
the verified one, and that no port is published; then it removes everything. Run it yourself with
`scripts/validate-edr-lab.sh`; `AGENT_TAG_DEMO_KEEP=1` leaves the lab as it is.
