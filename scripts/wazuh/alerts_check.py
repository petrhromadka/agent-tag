#!/usr/bin/env python3
"""Checks the alerts a Wazuh manager wrote for agent-tag events that its log collector read from files.

Run inside the manager container with the manager's own Python:

    /var/ossec/framework/python/bin/python3 alerts_check.py CORPUS [CORPUS ...] [--timeout 120]

CORPUS is a file in the format of rules/wazuh/testdata/logtest.txt (lines with "*<times>" are skipped:
they need a logtest session). For every event of level 3 or more, alerts.json must hold an alert with the
event as its full_log, from the rule, with the level and the MITRE technique ids the line expects, the
built-in JSON decoder and the fields the dashboard shows (data.<member> for each member of the event,
agent and location). For every event below level 3 no alert may exist. The check waits until every
alert has arrived, or --timeout seconds.
"""
import json
import sys
import time

ALERTS = "/var/ossec/logs/alerts/alerts.json"


def corpus(path):
    for raw in open(path, encoding="utf-8"):
        line = raw.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        head, _, event = line.partition(" ")
        if "*" in head:
            continue
        want = head.split(":")
        mitre = sorted(want[2].split(",")) if len(want) > 2 and want[2] else []
        yield int(want[0]), int(want[1]), mitre, event


def load():
    by_log = {}
    try:
        lines = open(ALERTS, encoding="utf-8").read().splitlines()
    except FileNotFoundError:
        return by_log
    for line in lines:
        try:
            alert = json.loads(line)
        except ValueError:
            continue
        by_log.setdefault(alert.get("full_log"), []).append(alert)
    return by_log


def flatten(prefix, value, out):
    if isinstance(value, dict):
        for k, v in value.items():
            flatten(prefix + "." + k if prefix else k, v, out)
    else:
        out[prefix] = value


def text(value):
    """The way the JSON decoder stores a scalar in the alert: every value as a string (a list keeps its shape)."""
    if isinstance(value, list):
        return [text(v) for v in value]
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def problems(expected, by_log):
    out = []
    for rule, level, mitre, event in expected:
        alerts = by_log.get(event, [])
        if level < 3:
            if alerts:
                out.append("level %d event raised alert(s) %s: %s" % (level, [a["rule"]["id"] for a in alerts], event[:160]))
            continue
        if not alerts:
            out.append("no alert yet for rule %d: %s" % (rule, event[:160]))
            continue
        a = alerts[-1]
        got = a.get("rule", {})
        if got.get("id") != str(rule) or got.get("level") != level:
            out.append("rule %s level %s, want %d level %d: %s" % (got.get("id"), got.get("level"), rule, level, event[:160]))
            continue
        if sorted(got.get("mitre", {}).get("id", [])) != mitre:
            out.append("rule %d MITRE %s, want %s" % (rule, got.get("mitre", {}).get("id", []), mitre))
        want_decoder = "json" if event.startswith("{") else "ar_log_json"
        if a.get("decoder", {}).get("name") != want_decoder:
            out.append("rule %d decoder %s, want %s" % (rule, a.get("decoder", {}).get("name"), want_decoder))
        if "agent_tag" not in got.get("groups", []):
            out.append("rule %d is not in the group agent_tag: %s" % (rule, got.get("groups")))
        if not a.get("location") or not a.get("agent", {}).get("name"):
            out.append("rule %d alert has no location or agent: %s" % (rule, {k: a.get(k) for k in ("location", "agent")}))
        # Every member of the event is a field of the alert, as the dashboard and active response read them.
        members = {}
        if event.startswith("{"):
            flatten("", json.loads(event), members)
        fields = {}
        flatten("", a.get("data", {}), fields)
        for k, v in members.items():
            if text(fields.get(k)) != text(v):
                out.append("rule %d: data.%s is %r, the event has %r" % (rule, k, fields.get(k), v))
    return out


def main(argv):
    timeout = 120
    paths = []
    it = iter(argv)
    for a in it:
        if a == "--timeout":
            timeout = int(next(it))
        else:
            paths.append(a)
    if not paths:
        raise SystemExit(__doc__)
    expected = [e for p in paths for e in corpus(p)]
    deadline = time.time() + timeout
    while True:
        found = problems(expected, load())
        # Events that must raise nothing are checked once everything else has arrived.
        if not [p for p in found if p.startswith("no alert yet")] or time.time() > deadline:
            break
        time.sleep(3)
    if found:
        for p in found:
            print("FAIL: " + p, file=sys.stderr)
        return 1
    alerts = sum(1 for e in expected if e[1] >= 3)
    print("%d alerts of %d events carry the expected rule, level, MITRE ids and fields" % (alerts, len(expected)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
