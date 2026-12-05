# Wazuh

Status: connector contract-tested against documented response shapes, not live-tested against a Wazuh
deployment. The rules and the sample verdict list are validated by `scripts/validate-wazuh.sh` in a
`wazuh/wazuh-manager` 4.14.11 container (CI job "wazuh rules (wazuh-logtest)").

Two connector types:

| Type | Direction | What it does |
| --- | --- | --- |
| `wazuh` | source | Pulls Windows Sysmon event 1 and agent-tag launch log records from the Wazuh indexer. |
| `wazuh-cdb` | target | Uploads the verdicts as a CDB list to the Wazuh server API, where rules 100830-100833 look them up. |

## Configuration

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

`agent-tag reconcile --from wazuh-prod --push wazuh-verdicts` (add `--interval 10m` to repeat).

## Source `wazuh`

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

## Target `wazuh-cdb`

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

Install: add `<list>etc/lists/agent-tag-verdicts</list>` to `<ruleset>` in `ossec.conf` next to the
revoked list, and create the file before the manager starts (`touch /var/ossec/etc/lists/agent-tag-verdicts;
chown wazuh:wazuh ...`): a rule that names a list the manager does not load keeps the manager from
starting. A launch id that is not in the list (not reconciled yet) matches none of these rules.

Permissions. Create a Wazuh API role with the actions `lists:update` and `lists:delete` (the
specification names both for `PUT /lists/files/{filename}`) on resource `*:*`, and with
`manager:read` and `manager:restart` if `reload` is `analysisd` or `restart` (`cluster:read` and
`cluster:restart` with `cluster`), then a policy and a user mapped to it (Wazuh dashboard, Server
management, Security; or `POST /security/roles`, `/security/policies`, `/security/users`). Check the
action names on your version: they are those of the RBAC reference of 4.14 and have not been exercised
against a live server.

## Limits

- Contract-tested against documented response shapes, not live-tested. The list format is checked in the
  contract tests against the API's own line regex, and the rules by `validate-wazuh` in CI (a manager
  container, `wazuh-logtest`), not against a running cluster.
- The window is the alert time. A document the indexer received after the checkpoint passed its
  timestamp (a late agent, a Filebeat backlog) is missed by an incremental run unless it arrives within
  `--overlap` (15 minutes by default) of the checkpoint; raise `--overlap`, or re-run a wider window with
  `--since`.
- A point in time that expires between two pages (the indexer restarted, keep-alive 2 minutes) fails
  the run with an error; what was delivered up to the last page is kept.
- Pages with a failed shard, a timeout or a rate limit that outlasts 15 minutes are errors, never
  short results.
- Linux process telemetry (auditd) is not read.

## Sources (read 2026-12-04)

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
