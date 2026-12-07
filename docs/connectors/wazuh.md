# Wazuh

Get agent-tag's findings into Wazuh: alerts for agents without a tag, foreign agents and forged,
stolen or revoked tags, with MITRE ATT&CK ids, a dashboard, and an active response that is off until
you switch it on. This page is a guide you can follow in about 15 minutes, then the reference.

Status. `scripts/validate-wazuh.sh` runs against a real `wazuh/wazuh-manager` 4.14.11 container
(CI job "wazuh manager (rules, agents, API, active response)"):

- every sample event of [rules/wazuh/testdata/logtest.txt](../../rules/wazuh/testdata/logtest.txt) and
  every event a real agent-tag wrote (a genuine launch, refused launches with a revoked and an expired
  tag, `watch`, `scan`, a gateway in front of a stub upstream) fires the expected rule, level and MITRE ids
  in `wazuh-logtest`;
- the same events, appended to files the shared agent configuration names, are read by the manager's log
  collector and arrive in `alerts.json` with the same rule, the group `agent_tag` and every member of
  the record under `data.`;
- `deploy/wazuh/agent.conf` passes `verify-agent-conf`, and `deploy/wazuh/install-manager.sh` installs
  twice with the same result;
- `agent-tag reconcile --push` uploads the verdicts through the manager's real API (`wazuh-cdb`), and a
  rule reads the list;
- the active response stops an untagged stub agent through the manager's `execd`.

Not tested: a live fleet, a Wazuh cluster, the macOS and Windows endpoint blocks (they pass
`verify-agent-conf` only), the dashboard file in a running Wazuh dashboard (its structure and its
queries are checked against the rules, see [The dashboard](#the-dashboard)), and the `wazuh` indexer
source (contract-tested against documented response shapes).

## Set up in 15 minutes

You need a Wazuh 4.x manager (root on it), Wazuh agents on the endpoints, and `agent-tag` on the
endpoints you want verdicts from. The files are in the repository: `rules/wazuh/` and `deploy/wazuh/`.

### 1. The manager: rules and lists (2 minutes)

```sh
cd agent-tag/rules/wazuh        # or the unpacked files of a release
sudo sh ../../deploy/wazuh/install-manager.sh
```

The script copies `agent-tag_rules.xml` to `/var/ossec/etc/rules/`, creates the two CDB lists the rules
read (`agent-tag-revoked`, `agent-tag-verdicts`, empty), adds them to `<ruleset>` in `ossec.conf`
(a copy of the file stays next to it as `ossec.conf.agent-tag-backup`), checks the configuration with
`wazuh-analysisd -t` and restarts the manager. Run it again whenever the rules change. A manager that
lists a CDB list it does not find does not start, which is why the lists exist before the rules do.
`--root` names another installation directory, `--no-restart` leaves the restart to you. In a cluster,
run it on the master node.

There is no decoder file to install. See [Why there is no decoder](#why-there-is-no-decoder).

### 2. The endpoints: ship the logs (3 minutes)

Append the blocks of [deploy/wazuh/agent.conf](../../deploy/wazuh/agent.conf) to
`/var/ossec/etc/shared/default/agent.conf` on the manager (or the `agent.conf` of your own group):

```sh
sudo sh -c 'cat deploy/wazuh/agent.conf >> /var/ossec/etc/shared/default/agent.conf'
sudo /var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/default/agent.conf
```

Every agent of the group then collects, from its next keepalive on, the launch log of each account
(`~/.local/state/agent-tag/launches.jsonl`, macOS `~/Library/Application Support/agent-tag/`, Windows
`%LOCALAPPDATA%\agent-tag\`) and every `*.jsonl` in one directory for the machine (`/var/log/agent-tag/`,
Windows `C:\ProgramData\agent-tag\`). Nothing is installed on the endpoints. The blocks are per
operating system (`os="Linux"`, `os="Darwin|macOS|Mac OS"`, `os="Windows"`). A file that does not exist
yet is looked for again later.

What each file holds:

| File | Written by | Holds |
| --- | --- | --- |
| `launches.jsonl` of an account | `agent-tag run`, `wrap`, `attach` | `start`, `stop`, `refused`, `attach`: what the launcher says about itself |
| the same file | `agent-tag watch`, run by that account | `agent-start`, `agent-change`, `agent-stop`: the verdict of the machine's own `agent-tag` about every agent running there |
| a file in the machine directory | `agent-tag scan --jsonl FILE`, `agent-tag reconcile --jsonl FILE` | `agent-verdict`: one record per agent and verdict |
| a file in the machine directory | `agent-tag gateway --log FILE` | one record per request: the decision, the verdict of the launch proof |

The cheapest start is `agent-tag watch` as a service for each account that runs agents. Without a
launcher's log or a watcher, Wazuh sees nothing: an agent that nobody launched through agent-tag and
nobody watches leaves no record on its own.

Check an endpoint with `agent-tag doctor`: on a machine with a Wazuh agent it says whether the agent's
configuration collects this account's launch log, with the fix when it does not. `agent-tag init`
prints the same hint.

### 3. See the first alerts (2 minutes)

On an endpoint: `agent-tag run --tag <id> -- <agent>` once, or start `agent-tag watch --interval 30s`
beside an agent that has no tag. On the manager, in the dashboard under Threat Hunting, or in
`/var/ossec/logs/alerts/alerts.json`, search for `rule.groups: agent_tag`. A launch with a valid tag is
level 3, an agent without a tag level 7. To test a rule without an endpoint:

```sh
sudo /var/ossec/bin/wazuh-logtest
# paste a line of rules/wazuh/testdata/logtest.txt (without its "rule:level" prefix)
```

### 4. Revoked tags and reconcile verdicts (4 minutes, optional)

Rule 100820 (level 12) fires on a record of a revoked tag id. Write the ids to the list on the manager
and keep it fresh, for example from a timer:

```sh
agent-tag pull https://example.com/alice/registry      # the owners' registries, with their revocation lists
agent-tag list --revoked --cdb | sudo tee /var/ossec/etc/lists/agent-tag-revoked >/dev/null
sudo chown wazuh:wazuh /var/ossec/etc/lists/agent-tag-revoked    # the manager reads the list at its next reload
```

Rules 100830-100833 look the launch id up in the verdicts list that `reconcile` pushes; see
[Target `wazuh-cdb`](#target-wazuh-cdb). Both lists are optional: without them those rules never fire,
the others work.

### 5. The dashboard (2 minutes)

In the Wazuh dashboard: Dashboard management, Dashboards management, Saved objects, Import. Choose
[deploy/wazuh/dashboard/agent-tag.ndjson](../../deploy/wazuh/dashboard/agent-tag.ndjson) and keep the
default of overwriting. Open the dashboard "agent-tag". See [The dashboard](#the-dashboard).

### 6. The active response (optional, off by default)

Read [Active response](#active-response) first.

## What the rules see

The rules are in [rules/wazuh/agent-tag_rules.xml](../../rules/wazuh/agent-tag_rules.xml), ids 100800 to
100899. Every alert of them is in the group `agent_tag`, and every member of the record is a field under
`data.` (Wazuh stores JSON numbers and booleans as text there).

| Family | Rules | Records |
| --- | --- | --- |
| Launcher | 100801-100806 | `start`, `stop`, `attach`, `refused` of `run`, `wrap`, `attach` (self-reported) |
| Verdicts of the endpoint | 100810-100822 | `agent-start`, `agent-change`, `agent-stop` of `watch`; `agent-verdict` of `scan` and `reconcile`; `enforced` of `watch` (the enforce flag) and `agent-tag enforce` |
| Revoked tag ids | 100820 | any record of a tag id in the list `agent-tag-revoked` |
| Reconcile verdict list | 100830-100833 | records of a launch id in the list `agent-tag-verdicts` |
| Gateway | 100840-100850 | one record per request of `agent-tag gateway` |
| Active response | 100860-100863 | the results of `agent-tag respond` |

Levels and MITRE ATT&CK ids of the alerts that matter (a rule of level 2 or less raises no alert, Wazuh
stores from level 3):

| Level | Meaning | Rules | MITRE |
| --- | --- | --- | --- |
| 3-4 | An agent that checks out, or an event worth keeping (an enforcement that had nothing to stop, 100822) | 100801, 100803, 100810, 100822, 100832, 100833 | none |
| 5 | A foreign agent: a trusted tag of another owner | 100811, 100842 | none |
| 6-7 | An agent without a tag, a refused launch, a gateway request without a launch proof or with an out-of-date one | 100804, 100813, 100843, 100848, 100850 (policy denial, 6), 100831 | T1059 for an untagged agent (100813) |
| 8-9 | A tag that is out of date (expired, not yet valid); an agent that enforcement only reported (report mode); a gateway that cannot verify a proof | 100817, 100818, 100849 | T1550.001 for 100817 and 100818 |
| 10-11 | A claim that does not hold; an agent that enforcement stopped | 100805, 100812, 100821, 100845, 100830 | T1550.001 for a refused revoked or expired tag (100805) and for a stop (100821), T1036 for the others |
| 12 | A forged, stolen, replayed or revoked tag; five refused launches in ten minutes; an agent that enforcement could not stop | 100806, 100815, 100816, 100819, 100820, 100846, 100847 | T1036 (forged), T1550.001 (revoked, replayed, refused five times) |

The mapping is the closest technique of what the evidence is, not a claim that ATT&CK describes AI
agents: a process that shows a tag it has no right to is Masquerading (T1036), the use of a revoked,
expired, replayed or stolen tag is Use Alternate Authentication Material: Application Access Token
(T1550.001), and an untagged agent that runs commands is Command and Scripting Interpreter (T1059). The
ids are in the manager's own `mitre.db`; a rule that names one the manager does not know keeps it from
starting, which the CI job would catch.

Fields. The records are those of `agent-tag`; the ones the rules, the dashboard and the response use:

| Field (`data.`) | In | Meaning |
| --- | --- | --- |
| `v`, `event`, `time` | launch log, verdict records | format version (1), the event, its time |
| `host` | same | the machine's own name |
| `verdict` | `agent-start`, `agent-change`, `agent-stop`, `agent-verdict` | `verified`, `other-owner`, `claim-invalid`, `untagged` |
| `reason` | same and `refused` | why a claim does not hold (`launcher-not-genuine`, `binding-mismatch:exe`, `revoked`, `expired`, ...) or a launch was refused |
| `tag_id`, `owner`, `agent`, `kind`, `purpose` | same | what the tag says |
| `agent_pid`, `agent_start`, `exe_path`, `exe_sha256`, `catalog_agent` | `agent-*` | the process: id, start time, image, SHA-256, name in the agent catalog |
| `launch_id`, `launch`, `exit_code` | launcher and verdict records | the launch the record belongs to |
| `action`, `outcome`, `pids` | `enforced` | what enforcement was set to do (`report`, `stop`), what came of it (`terminated`, `killed`, `denied`, `failed`, ...) and the process ids of the agent's tree |
| `decision`, `route`, `remote`, `policy_rule`, `request_bytes` | gateway | what the gateway did with a request, and for whom |

[Scan and watch](../scan.md) and [Gateway](../gateway.md) describe the records.

### Self-reported records

`start`, `stop`, `refused` and `attach` are written by the agent-tag launcher about itself: anything that
runs as the user can write such a line, and an alert from them is evidence of what the user's processes
claim, not proof. The verdict records are the endpoint's own `agent-tag` checking the process table
against signed tags, and reconcile's verdicts check the launches against EDR telemetry. Weigh them in that
order, and never tie an irreversible action to a launcher record alone.

### Why there is no decoder

A decoder file is the usual way to teach Wazuh a log format. For these events it cannot work in Wazuh
4.14.11: the built-in `json` decoder is tried first for any line that starts with `{"`, and a decoder file in
`etc/decoders/` is loaded after it. A child decoder of `json` drops the fields the parent decoded, and a
decoder that matches first can only live in `ruleset/decoders/`, which an upgrade and the Docker image
replace. So the rules recognize the events by their members (`v`, `event`, `time`; `v`, `decision`,
`request_bytes` for the gateway) and use the fields of the built-in decoder, which is the decoder
`json` of every alert. Three more findings from the same experiments: a rule cannot match the field
`status` (it is a static field of Wazuh), XML comments of a rule file cannot contain two hyphens, and the
alert fields of JSON numbers are strings.

## The dashboard

[deploy/wazuh/dashboard/agent-tag.ndjson](../../deploy/wazuh/dashboard/agent-tag.ndjson) holds 14 saved
objects for the index pattern `wazuh-alerts-*`: four counters (alerts, agents without a tag, foreign
agents, forged, stolen or revoked tags), alerts over time by level, the verdicts and the MITRE
techniques as rings, tables of the agents without a tag by host, of the claims that do not hold by
reason, of the foreign agents by owner, of the gateway requests that fail or lack a proof and of the
active response results, a saved search "agent-tag alerts", and the dashboard "agent-tag" that arranges
them (default range: the last 7 days). The file is generated by `internal/wazuhdash` (`WAZUHDASH_UPDATE=1
go test ./internal/wazuhdash` rewrites it); do not edit the JSON inside the lines by hand.

`go test` checks that every line is a saved object, that every reference resolves, that the embedded JSON
parses, and that every query names a rule group the rules file has. The objects use the saved-object
formats of OpenSearch Dashboards 2.19.3 (the version of Wazuh 4.14) and have not been imported into a
running Wazuh dashboard: if an import reports an error, the message names the object, and the
file is yours to adjust. The dashboard needs the alerts of the rules, so it stays empty until step 3 of
the guide produced some.

## Active response

`agent-tag respond --wazuh` is the script behind a Wazuh active response. It is off: the shipped
[deploy/wazuh/active-response.conf](../../deploy/wazuh/active-response.conf) defines the two commands
`agent-tag-flag` and `agent-tag-kill`, and both `<active-response>` blocks are commented out. The
commands alone do nothing, and Wazuh runs no script until a block is on.

What it does. When rule 100813 fires (a known agent runs without a tag), Wazuh tells the agent that
raised the alert to run `agent-tag-ar`, which runs `agent-tag respond --wazuh` and passes it the alert on
standard input. The command acts only when all of these hold, and logs why it did not otherwise:

1. the alert is a verdict record of an agent process, with a process id, a start time and an executable
   hash, and its verdict is one of `--verdicts` (default `untagged`);
2. the alert is about this machine (the `host` of the record is this machine's name);
3. this machine has that very process: the same id, the same start time, the same SHA-256 of its
   executable (a reused process id, or a record that is not true, ends here), and it is not the response
   itself or its parent;
4. the process is a program of the agent catalog.

Then `--action flag` writes one line to `active-responses.log` and touches nothing, and `--action kill`
sends SIGTERM, waits `--grace` (5 s) and sends SIGKILL (Windows: ends the process). The line of each run,
`flagged`, `killed`, `failed` or `skipped` with a reason, is read by Wazuh's own decoder and raises the alerts
100860-100863 (levels 6, 8, 7 and 5 for a process that is not the one named).

Turn it on:

1. Install `agent-tag` on the endpoints as `/usr/local/bin/agent-tag` (Windows `C:\Program Files\agent-tag\`),
   or set `AGENT_TAG_BIN` in the environment of the Wazuh agent.
2. Install the script: `install -o root -g wazuh -m 750 deploy/wazuh/active-response/agent-tag-ar
   /var/ossec/active-response/bin/` (macOS `/Library/Ossec/`; Windows `agent-tag-ar.cmd` into
   `C:\Program Files (x86)\ossec-agent\active-response\bin\`, not run on Windows yet).
3. Add [deploy/wazuh/active-response.conf](../../deploy/wazuh/active-response.conf) to the manager's
   `ossec.conf` as another `<ossec_config>` block, remove the comment markers around one block (start
   with `agent-tag-flag`), check with `wazuh-analysisd -t`, restart the manager.

Risks, read them before you use `kill`:

- The alert is evidence the endpoint produced about itself. Anyone who can write the launch log can write
  an `agent-start` line with an `untagged` verdict, but the response then finds the process it names
  only if it exists, with that start time and hash, and is a catalog agent: a forged line can at most
  end an agent that really is running without a tag. It cannot name another program.
- An untagged agent may be a developer's, mid-task. Start with `flag`, read the alerts for a week,
  and add `kill` for hosts where unowned agents are not welcome.
- `<rules_id>` names the rule ids that trigger it (100813). Other ids make it act on other verdicts
  (with `--verdicts`); never put a gateway rule there: a gateway record names no process, so the
  response skips it.
- The response runs as root on the endpoint, as every Wazuh active response. To read the executable of a process it needs the privilege to inspect processes of other accounts: root on a host has it, a container started without `--cap-add SYS_PTRACE` does not, and the response then skips with that reason (the CI job found this in the manager container).
- Its message is a JSON line
  from `wazuh-execd`; it reads the first line only, at most 1 MiB, and ignores a `delete` command (a
  stateless response has none).
- It does not restart or contain anything else: the agent's children and the files it wrote stay.

Status: the CI job runs `agent-tag-kill` through the real `execd` of a manager on a stub program named
`claude` that `agent-tag scan` found untagged, and checks that it ends and that rule 100861 fires. Not
tested on a live fleet or on Windows.

Everything above is Linux. macOS works the same way and has not been run.

## Connectors

Two connector types read and write Wazuh from `agent-tag reconcile`, see [Connectors](../connectors.md):

| Type | Direction | What it does | Tested |
| --- | --- | --- | --- |
| `wazuh` | source | Pulls Windows Sysmon event 1 and agent-tag launch log records from the Wazuh indexer. | against documented response shapes |
| `wazuh-cdb` | target | Uploads the verdicts as a CDB list to the Wazuh server API, where rules 100830-100833 look them up. | against the real API of a 4.14.11 manager (authentication, upload, reload) |

### Configuration

```json
{
  "v": 1,
  "sources": {
    "wazuh-prod": {
      "type": "wazuh",
      "url": "https://wazuh-indexer.example.com:9200",
      "username": "agent-tag-reader",
      "password": "env:WAZUH_INDEXER_PASSWORD",
      "index": "wazuh-archives-4.x-*",
      "page_size": 1000,
      "tls": { "ca_file": "root-ca.pem" }
    }
  },
  "targets": {
    "wazuh-verdicts": {
      "type": "wazuh-cdb",
      "url": "https://wazuh-manager.example.com:55000",
      "username": "agent-tag",
      "password": "file:/etc/agent-tag/wazuh-api-password",
      "list": "agent-tag-verdicts",
      "reload": "analysisd",
      "tls": { "ca_file": "root-ca.pem" }
    }
  }
}
```

`agent-tag reconcile --from wazuh-prod --push wazuh-verdicts` (add `--interval 10m` to repeat). Without
an indexer, feed reconcile the files of the endpoints instead and push only: `agent-tag reconcile
--input launchlog:launches.jsonl --input events:telemetry.jsonl --push wazuh-verdicts`.

### Source `wazuh`

| Option | Default | Meaning |
| --- | --- | --- |
| `url` | required | The indexer, `https://host[:9200]` (port 9200 when omitted). |
| `username`, `password` | required | Basic authentication. `password` is `env:NAME` or `file:PATH`, never the secret itself. |
| `index` | `wazuh-alerts-4.x-*` | Index name or pattern (lower case, commas allowed). Use `wazuh-archives-4.x-*` for Sysmon, see below. Do not list both alerts and archives: an event in both is delivered twice. |
| `page_size` | 1000 | Documents per page, 1 to 10000 (the indexer's `index.max_result_window`). |
| `tls.ca_file` | system roots | PEM file of the CA to trust. Wazuh installs sign the indexer with their own root CA (`root-ca.pem` of the installation assistant's `wazuh-install-files.tar`). There is no option to skip verification. |

What is read. The Wazuh indexer is OpenSearch (Wazuh 4.14 ships OpenSearch 2.19.3). The source creates a
point in time (`POST /<index>/_search/point_in_time?keep_alive=2m`), pages with `search_after`
(`POST /_search`, sorted by `timestamp`, `id`, `agent.id`: a total order; OpenSearch has no
`_shard_doc` tiebreaker), and deletes the point in time at the end. The window `[From, To)` applies to
the document's `timestamp`, the time the manager raised the alert or archived the event, not the time
on the endpoint. After each page the checkpoint moves to the last timestamp seen, so a failure in a
later page keeps the earlier pages.

Selected documents:

- Sysmon event 1 from the eventchannel: `data.win.system.eventID` 1 and `providerName`
  `Microsoft-Windows-Sysmon`. Wazuh camel-cases the event data names (`data.win.eventdata.processGuid`,
  `parentProcessGuid`, `parentImage`, `commandLine`, `originalFileName`, `utcTime`, `hashes`, `user`,
  ...), so putting the first letter back in upper case restores Sysmon's names. The record is written
  in the `evtx_dump` JSON form and read by the `sysmon` adapter; the adapter's limits apply (no SID, no
  code signature, the parent has no start time).
- Launch log records `start`, `refused` and `attach` that Wazuh's JSON decoder decoded (`data.v`,
  `data.event`, `data.time`, `data.launch_id`, `data.tag_id`, ...). The original line is taken from
  `full_log` when it is there, else rebuilt from `data` (numbers Wazuh wrote as text are converted
  back), and read by the `launchlog` adapter. `stop` and the `agent-*` records of `agent-tag watch`
  describe no launch claim and are not pulled.

Sysmon and the default ruleset. Rule 61603 (`Sysmon - Event 1: Process creation`) has level 0 in
Wazuh 4.14, and analysisd stores an alert only from level 3 (`log_alert_level`). So
`wazuh-alerts-4.x-*` holds a Sysmon process creation only when another rule of level 3 or more matched
it (some of the MITRE rules do); the rest is not there. To see every process creation either

- enable archives: in `/var/ossec/etc/ossec.conf` of the manager set `<logall_json>yes</logall_json>`
  in `<global>`, restart the manager, set `archives: enabled: true` in `/etc/filebeat/filebeat.yml`
  (module `wazuh`), restart Filebeat, and use `"index": "wazuh-archives-4.x-*"` (archives hold all
  events and take disk space accordingly), or
- add a local rule that lifts event 1 to level 3 and keep the alerts index:

```xml
<rule id="100900" level="3">
  <if_sid>61603</if_sid>
  <description>Sysmon process creation</description>
  <options>no_full_log</options>
</rule>
```

Launch log records of the shipped rules (levels 3, 3 and 7 for `start`, `attach`, `refused`) are in
the alerts index. For archives, the endpoint's `localfile` must send the launch log (see the
[Wazuh rules](../scan.md#wazuh)).

Device names. The device is `data.win.system.computer` of the Sysmon event (the name Windows gives the
machine, usually fully qualified, the same as in an EVTX export), and for a launch log record its
`host` (the machine's own name as agent-tag wrote it), or `agent.name` (the name the machine enrolled
under in Wazuh) when the record has none. The reconciler compares device names case-insensitively and
joins a short name to a unique fully qualified name that starts with it, so `build-1` (launch log)
joins `build-1.example.com` (Sysmon). Names that differ otherwise (a Wazuh agent enrolled as
`web-prod-01` on a machine called `ip-10-0-0-5`) do not join: enrol agents under the machine's name.

Not read: Linux auditd process records (EXECVE and SYSCALL records, whose arguments are spread over
several lines, are out of scope), Sysmon for Linux, and Sysmon events 3, 5 and 11.

Permissions. Create a read-only role and user in the indexer's security plugin (the Wazuh dashboard,
Indexer management, Security; or `PUT /_plugins/_security/api/roles/agent_tag_reader`):

```json
{
  "cluster_permissions": [],
  "index_permissions": [{
    "index_patterns": ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"],
    "allowed_actions": [
      "indices:data/read/search",
      "indices:data/read/point_in_time/create",
      "indices:data/read/point_in_time/delete"
    ]
  }]
}
```

Map the role to the user (`PUT /_plugins/_security/api/rolesmapping/agent_tag_reader`). The point in
time actions are those the OpenSearch security model lists for the PIT API.

### Target `wazuh-cdb`

| Option | Default | Meaning |
| --- | --- | --- |
| `url` | required | The server API, `https://host[:55000]` (port 55000 when omitted). |
| `username`, `password` | required | A Wazuh API user. `password` is `env:NAME` or `file:PATH`. |
| `list` | `agent-tag-verdicts` | The file under `etc/lists`. The API accepts letters, digits, `-` and `_`. |
| `reload` | `none` | What to ask of the manager after the upload: `none` (analysisd reads the new list at its next reload or restart), `analysisd` (`PUT /manager/analysisd/reload`) or `restart` (`PUT /manager/restart`). |
| `cluster` | false | Send the reload or restart to every node (`/cluster/analysisd/reload`, `/cluster/restart`). The list is uploaded to the node of `url`, which a cluster's master synchronizes to its workers. |
| `tls.ca_file` | system roots | As above. |

Flow: `POST /security/user/authenticate?raw=true` with basic authentication returns a JWT (valid
`auth_token_exp_timeout` seconds, default 900; the connector caches it and fetches a new one when the
API answers 401), then `PUT /lists/files/<list>?overwrite=true&wait_for_complete=true` with content
type `application/octet-stream` replaces the file. The upload replaces the old list: the list is the
current state of the last run. If the upload fails, nothing of the old list changes and the error
names the failed items.

The list. One line per launch id: `<launch id>:<value>`, ordered by launch id. The value is the verdict
(`verified`, `other-owner`, `claim-invalid`, `untagged`) and for `claim-invalid` the reason as
`"claim-invalid:<reason>"`. The Wazuh API refuses a line whose key or value holds a colon unless it is
in double quotes, and a quoted part may hold only letters, digits, `_`, `-`, `:` and space, so other
characters of a reason become `_`. When several rows share a launch id (the launcher, the agent, its
descendants) the worst verdict is kept (claim-invalid, untagged, other-owner, verified).

```
aaaa1111aaaa1111aaaa1111aaaa1111:"claim-invalid:binding-mismatch:exe"
bbbb2222bbbb2222bbbb2222bbbb2222:verified
```

Rows without a launch id (untagged agents, processes the launch log did not join, descendants) cannot
be keyed. The run logs how many there were. A run with no keyed row writes the single line
`agent-tag-empty:none`, because the API refuses an empty list and the old verdicts must not stay. The
API's request limit is `max_upload_size`, 10 MiB by default (413 above it), over 100,000 entries
here; `max_request_per_minute` is 300 and a 429 is waited out with its `Retry-After`.

Rules (rules/wazuh/agent-tag_rules.xml, ids 100830-100839; 100830-100833 are used). They look the
`launch_id` of a launch log record up in `etc/lists/agent-tag-verdicts` and take precedence over the
launcher rules 100801-100804 and the watch rules 100810-100813 for a launch in the list; the revoked tag
rule 100820 still comes first.

| Rule | Level | Fires on |
| --- | --- | --- |
| 100830 | 11 | `start`, `attach`, `agent-start` or `agent-change` of a launch that is claim-invalid in the list |
| 100831 | 6 | `stop` of a claim-invalid launch |
| 100832 | 3 | a record of a launch that is verified in the list |
| 100833 | 4 | a record of a launch under a tag of another owner |

Install: `deploy/wazuh/install-manager.sh` (step 1) creates the file and adds it to `<ruleset>`. A launch
id that is not in the list (not reconciled yet) matches none of these rules.

Permissions. Create a Wazuh API role with the actions `lists:update` and `lists:delete` (the
specification names both for `PUT /lists/files/{filename}`) on resource `*:*`, and with
`manager:read` and `manager:restart` if `reload` is `analysisd` or `restart` (`cluster:read` and
`cluster:restart` with `cluster`), then a policy and a user mapped to it (Wazuh dashboard, Server
management, Security; or `POST /security/roles`, `/security/policies`, `/security/users`). Check the
action names on your version: they are those of the RBAC reference of 4.14 and have not been exercised
against a live server.

## Limits

- The launcher records are self-reported, and a machine without `watch`, a launcher or a scan leaves
  Wazuh no record of an untagged agent at all. The verdicts are as good as the machine that wrote them,
  and as the telemetry reconcile reads.
- Rules key on the members of the built-in JSON decoder, so another product's JSON line that happens to
  have `v: 1`, an `event` of one of the eight names and an ISO `time` would match 100800. Nothing else
  of agent-tag's looks like that.
- Wazuh stores JSON numbers as text under `data.`; the dashboard's tables group by those fields.
- The alerts come from the endpoint's clock and the manager's: the `wazuh` source uses the alert time.
  The window is the alert time. A document the indexer received after the checkpoint passed its
  timestamp (a late agent, a Filebeat backlog) is missed by an incremental run unless it arrives within
  `--overlap` (15 minutes by default) of the checkpoint; raise `--overlap`, or re-run a wider window with
  `--since`.
- A point in time that expires between two pages (the indexer restarted, keep-alive 2 minutes) fails
  the run with an error; what was delivered up to the last page is kept.
- Pages with a failed shard, a timeout or a rate limit that outlasts 15 minutes are errors, never
  short results.
- Linux process telemetry (auditd) is not read.
- The Wazuh agent on macOS and Windows: the blocks of `agent.conf` pass `verify-agent-conf`; no macOS or
  Windows agent has collected a file with them. The Wazuh documentation names only `*` as a wildcard and
  gives file-name examples only, so check the user directory pattern on one Windows agent
  (`agent-tag doctor` says whether the launch log is covered).
- Wazuh clusters: the install script is for the master node; workers get the rules and lists by the
  cluster's synchronization. Not run.

## Sources (read 2026-12-04 and 2026-12-06)

| URL | Date, version | Finding |
| --- | --- | --- |
| https://documentation.wazuh.com/current/user-manual/api/reference.html and `api/api/spec/spec.yaml` of wazuh/wazuh | v4.14.0 | `POST /security/user/authenticate` (`raw`), JWT default 900 s; `PUT /lists/files/{filename}` takes `application/octet-stream`, query `overwrite`, answers `{"data": {...}, "message": "CDB list file uploaded successfully", "error": 0}`; `PUT /manager/analysisd/reload` exists; `x-rbac-actions` of the upload are `lists:update` and `lists:delete`. |
| `framework/wazuh/core/cdb_list.py`, `api/api/validator.py` of wazuh/wazuh | v4.14.0 | `validate_cdb_list` regex `(?:^"([\w\-: ]+?)"\|^[^:"\s]+):(?:"([\w\-: ]*?)"$\|[^:\"]*$)`; empty list is error 1112; file name `^[\-\w]+$`; `max_upload_size` 10485760. |
| `src/analysisd/lists_make.c` of wazuh/wazuh | v4.14.0 | The list compiler strips the quotes of a quoted value, so `key:"a:b"` is stored as `a:b`; the rule's `check_value` regex sees `a:b`. |
| https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html | current | `lookup="match_key_value"` with `check_value` regex. |
| `ruleset/rules/0595-win-sysmon_rules.xml` of wazuh/wazuh | v4.14.11 | `<rule id="61603" level="0">` Sysmon event 1. |
| https://documentation.wazuh.com/current/user-manual/manager/event-logging.html, `.../wazuh-indexer/wazuh-indexer-indices.html` | current | `logall_json`, Filebeat archives module; alerts pipeline sets `@timestamp` from `timestamp`. |
| `extensions/elasticsearch/7.x/wazuh-template.json` of wazuh/wazuh | v4.14.0 | Dynamic strings are keywords; `timestamp` is `date_optional_time\|\|epoch_millis`; `id` and `agent.id` keywords; 3 shards, so a stable tiebreaker is needed. |
| `gradle/libs.versions.toml` of wazuh/wazuh-indexer | v4.14.0 | `opensearch = "2.19.3"`. |
| https://docs.opensearch.org/latest/api-reference/search-apis/point-in-time-api/ | current | Create PIT (`keep_alive` required), search with `pit` and `search_after`, delete by `pit_id`, security actions `indices:data/read/point_in_time/create` and `.../delete`. |
| `ruleset/decoders/0001-*`, `etc/decoders` order, logtest of a `wazuh/wazuh-manager` 4.14.11 container | tested 2026-12-06 | The `json` decoder wins for lines that start with `{"`; a child decoder of it drops the JSON fields; `status` is a static field a rule cannot match; XML comments cannot hold `--`; `<mitre><id>` must be in `mitre.db`. |
| https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html | current | A script gets one JSON line on standard input: `version`, `origin`, `command` (`add`, `delete`), `parameters` with `extra_args` and `alert`; `timeout_allowed` `no` makes it stateless. |
| https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html | current | `<agent_config os="...">` blocks, checked with `verify-agent-conf`; the shared file is `etc/shared/<group>/agent.conf`. |
| https://docs.opensearch.org/latest/dashboards/management/saved-objects/ | current | Saved objects import as NDJSON, one object per line, ending with the export summary. |
