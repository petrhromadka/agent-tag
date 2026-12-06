# Splunk connector (HTTP Event Collector, add-on for the CIM Alerts model)

The `splunk-hec` event target sends the events of [`agent-tag forward`](../connectors.md#event-targets-agent-tag-forward)
to a Splunk HTTP Event Collector (HEC): the verdicts, findings, enforcement records, tool calls,
approvals and gateway decisions that agent-tag writes, as they are written. `agent-tag rules
--format splunk` writes a small add-on that reads them and maps them to the Common Information
Model's Alerts data model.

**Status: contract-tested, not live-tested.** The target is tested against an `httptest` server
that replays the documented HEC shapes. It has not been run against a live Splunk Enterprise or
Splunk Cloud Platform, and the add-on has not been installed in one.

## Set up

1. In Splunk, create an index (`agent_tag`) and an HEC token that is allowed to write to it
   (Settings > Data inputs > HTTP Event Collector). Leave "Enable indexer acknowledgement" off:
   the target does not use it.
2. Put the token where agent-tag reads secrets from, never in the configuration:

   ```sh
   export AGENT_TAG_SPLUNK_HEC_TOKEN=...      # or "file:/etc/agent-tag/hec-token" in the configuration
   ```

3. Add the target to `connectors.json` (see [the example](../../deploy/connectors.example.json)):

   ```json
   {
     "v": 1,
     "sources": {},
     "targets": {
       "splunk": {
         "type": "splunk-hec",
         "url": "https://splunk.example.com:8088",
         "token": "env:AGENT_TAG_SPLUNK_HEC_TOKEN",
         "index": "agent_tag"
       }
     }
   }
   ```

4. Send: `agent-tag forward --to splunk --once` (cron), or `agent-tag forward --to splunk` as a
   service. `agent-tag doctor` shows the sink: reachable, last success, records behind.
5. Install the add-on on the search head (and the indexers, for `props.conf`):

   ```sh
   agent-tag rules --format splunk --out /opt/splunk/etc/apps
   ```

   and restart Splunk. The directory `TA-agent-tag` it writes has `default/props.conf`,
   `eventtypes.conf`, `tags.conf`, `app.conf`, `metadata/default.meta` and a README.

## Options

| Option | Meaning |
| --- | --- |
| `url` | The base URL of the collector, such as `https://splunk.example.com:8088` or a Splunk Cloud `https://http-inputs-<stack>.splunkcloud.com`. No path: the target adds `/services/collector/event`. Plain `http` only to a loopback address. |
| `token` | The HEC token, as `env:NAME` or `file:PATH`. Sent as `Authorization: Splunk <token>`. |
| `index` | The index of the events. Without it the token's default index takes them. |
| `source` | The `source` of the events, default `agent-tag`. |
| `host` | The `host` of the events. Without it the device the event is about (the host name in the log) is the host. |
| `max_batch_bytes` | The size of one request, default 1,000,000. HEC refuses a request over its `max_content_length` with 413; the default of older releases is 1,000,000 and newer ones take more, so raise it only when you know yours. |
| `max_batch_events` | The events of one request, default 500. |
| `tls.ca_file` | A private CA for the collector's certificate. There is no option to skip verification. |

## What is sent

One HEC event object per record, stacked in the body of `POST /services/collector/event`:

```json
{"time":1796566800.123,"host":"build-07.corp","source":"agent-tag","sourcetype":"agent-tag:action","index":"agent_tag",
 "event":{"kind":"action","event_id":"3f2a...","seq":412,"device":"build-07.corp","tag_id":"agt2_...","launch_id":"...",
          "tool":"Bash","tool_class":"shell","decision":"allow","summary":"git","severity":"Informational","severity_id":1,
          "event_title":"agent-tag action: Bash allow (pre) - claude-code","frameworks":"..."}}
```

The sourcetype is `agent-tag:<kind>`: `verdict`, `finding`, `enforcement`, `action`, `approval` and
`gateway`. The members of `event` are the columns of [the event model](../siem-formats.md) (the
same names are the columns of the [Sentinel table](microsoft.md#sentinel-logs-events-to-agenttag_cl)):
the first ten are the columns of the verdict lookup (`device`, `pid`, `start`, `verdict`, `reason`,
`tag_id`, `owner`, `agent`, `purpose`, `mine`), so a search that reads a verdict reads it under the
name the verdict rules use. Text from an agent (a command, a path, a detail) is cleaned and cut
before it is written, as in every format.

**Retries.** 429 and every 5xx (HEC's 503 "Server is busy" and "HEC is unhealthy, queues are full",
500 "Internal server error") are retried after the wait `Retry-After` names, else 1 s, 2 s, 4 s and
so on up to 2 minutes, at most 8 tries; a request is sent again whole. A 400 (Incorrect index,
Invalid data format) and 401 or 403 (token) are not retried: the forward stops with Splunk's
message and the cursor stays before the batch.

**No deduplication.** HEC does not deduplicate. A batch that Splunk indexed and whose answer was
lost (the process died, or the connection did) is sent again; every event has the same `event_id`
both times, so `| dedup event_id` removes it.

## The add-on

`TA-agent-tag` is search-time knowledge only:

- `KV_MODE = json` extracts the members of the event;
- field aliases and calculated fields for the [Alerts data model](https://docs.splunk.com/Documentation/CIM/latest/User/Alerts):
  `app` (`agent-tag`), `type` (`alert`), `dest` (the device), `id` (`event_id`), `severity`
  (`informational`, `low`, `medium`, `high` or `critical`), `severity_id`, `signature` (the event's
  title), `signature_id` (`kind:what`, such as `verdict:claim-invalid` or `finding:unsafe-mode`),
  `src` (the agent), `user` (the owner), `description` and `vendor_product`;
- the eventtype `agent_tag_alert` and the tag `alert` on it, for the events that are alerts in the
  CIM sense: a verdict that is not `verified`, a finding, an enforcement record, a refused tool call
  and a refused or rejected gateway request. An allowed tool call and a verified verdict are
  events, not alerts, and stay out of the Alerts model.

It creates no index and no token, and it has not been run through Splunk's AppInspect.

Searches to start from:

```
index=agent_tag sourcetype="agent-tag:verdict" verdict="claim-invalid" | table _time device owner agent reason tag_id
index=agent_tag tag=alert | stats count by signature_id severity
index=agent_tag sourcetype="agent-tag:action" decision="denied*" | stats count by tool summary tag_id
```

## Sources read (2026-12-06)

- [Format events for HTTP Event Collector](https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/format-events-for-http-event-collector) (Splunk Enterprise 10.x): `/services/collector/event`, the metadata keys `time`, `host`, `source`, `sourcetype`, `index`, `fields`, batching by stacking event objects.
- [Troubleshoot HTTP Event Collector](https://help.splunk.com/en/splunk-cloud-platform/get-started/get-data-in/10.5.2605/get-data-with-http-event-collector/troubleshoot-http-event-collector) (Splunk Cloud Platform 10.5): the status codes (0 Success, 4 Invalid token, 7 Incorrect index, 9 Server is busy, 12 and 13 Event field required and blank, 17 and 18 health).
- [CIM Alerts data model](https://docs.splunk.com/Documentation/CIM/latest/User/Alerts): the tag `alert` and the fields.
- Not read in a live deployment: the size limit of a request (1,000,000 bytes in the documentation of older releases; newer ones have a larger default).
