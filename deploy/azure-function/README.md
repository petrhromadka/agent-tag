# agent-tag reconcile as an Azure Function (recipe)

A PowerShell function app with one timer-triggered function, `AgentTagReconcile`, that runs
`agent-tag reconcile --from ... --push ...` every hour. It suits a Microsoft-only setup: the app
pulls from Defender and pushes the Sentinel watchlist and the `externaldata` CSV, with its secrets
in Key Vault.

**Status:** a recipe. It follows the Azure Functions documentation (PowerShell, timer trigger,
Flex Consumption plan) as read on 2026-12-04; it has not been deployed. The connectors themselves
are contract-tested, not live-tested.

## Layout

```
host.json                       extension bundle [4.0.0, 5.0.0), 30 minute timeout
AgentTagReconcile/function.json timer trigger, "0 17 * * * *" (minute 17 of every hour, UTC)
AgentTagReconcile/run.ps1       copies bin/agent-tag to the temporary directory and runs it
bin/agent-tag                   you add it: the Linux build of agent-tag (see below)
agent-tag/connectors.json       you add it: the connector configuration (secrets as env:NAME)
agent-tag/keys/*.pub            you add them: public keys of the owners whose tags count
```

## Steps

1. Build agent-tag for the app's platform from a checkout of the version you want (the release's
   `agent-tag-linux-amd64` from [Install](../../docs/install.md) works too; this builds `main`):

   ```sh
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o deploy/azure-function/bin/agent-tag ./cmd/agent-tag
   ```

2. Write `agent-tag/connectors.json` (see [docs/connectors.md](../../docs/connectors.md) and
   [connectors.example.json](../connectors.example.json)). Every secret is `env:NAME`.
3. Create a function app on the Flex Consumption plan with the PowerShell runtime (Linux), for
   example `az functionapp create ... --flexconsumption-location <region> --runtime powershell
   --runtime-version 7.6`.
4. App settings:
   - one per secret that `connectors.json` names, as a Key Vault reference
     (`@Microsoft.KeyVault(SecretUri=...)`), so the secret lives in Key Vault and reaches the
     process only as an environment variable;
   - `AGENT_TAG_REGISTRY`: the URL of your published registry;
   - `AGENT_TAG_LAUNCHER_SHA256` (optional): the SHA-256 of the agent-tag build your endpoints
     run, if the registry does not list it;
   - `AGENT_TAG_STATE` (optional): the mount path of an Azure Files share (Flex Consumption
     supports SMB shares), so checkpoints and pulled events survive between runs. Without it the
     state is in the temporary directory, which is not guaranteed to survive; a run without
     state pulls the whole lookback (24 hours) again, which costs API calls but loses nothing.
5. Deploy the folder (zip deployment, `func azure functionapp publish`, or your pipeline).
6. Watch the first runs in the function's invocation log: each run prints one line per source and
   target and the verdict counts. A failing source or target makes the invocation fail.

The state directory's lock makes a second, overlapping run fail at once. Keep the timer at the
reconcile cadence the rules assume (hourly).
