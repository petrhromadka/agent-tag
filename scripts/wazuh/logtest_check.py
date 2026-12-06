#!/usr/bin/env python3
"""Runs agent-tag events through the logtest service of a running Wazuh manager and checks what fires.

It talks to the manager's logtest socket (the protocol of wazuh-logtest: a JSON request, framed by
a 4 byte little endian length), so it needs nothing but the Python standard library and runs
inside the manager container with the manager's own Python:

    docker exec -i NAME /var/ossec/framework/python/bin/python3 - CORPUS < logtest_check.py

CORPUS is a file of lines "<rule id>:<level>[:<MITRE ids>][*<times>] <event>" (blank lines and lines
that start with # are comments). Each event goes to the manager as one log line of the log format
"json", from the location /home/user/.local/state/agent-tag/launches.jsonl, the way a Wazuh agent sends
it (a line that is no JSON object, such as one of the active response log, goes in as a line of
/var/ossec/logs/active-responses.log and Wazuh's own decoder ar_log_json reads it); with *<times> the line is sent that many times in one logtest session and the last answer is
checked (rules with a frequency). The check fails when the rule that fires, its level or its MITRE
technique ids differ, when the built-in JSON decoder did not decode the event, or when a level of
3 or more stores no alert. Level 0 means that no alert follows.

Options: --dump prints the manager's complete answer for each line (to write a new expectation).
"""
import json
import os
import socket
import struct
import sys

SOCKET = "/var/ossec/queue/sockets/logtest"
LOCATION = "/home/user/.local/state/agent-tag/launches.jsonl"
DECODER = "json"
# A line of the active response log (not JSON itself) comes from the log of the agent and is read by Wazuh's own decoder.
AR_LOCATION = "/var/ossec/logs/active-responses.log"
AR_DECODER = "ar_log_json"


def ask(event, token=None, log_format=os.environ.get("LT_FORMAT", "json"), location=LOCATION):
    params = {"location": location, "log_format": log_format, "event": event}
    if token:
        params["token"] = token
    request = json.dumps({
        "version": 1,
        "origin": {"name": "agent-tag-check", "module": "agent-tag-check"},
        "command": "log_processing",
        "parameters": params,
    }).encode()
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.connect(SOCKET)
    conn.sendall(struct.pack("<I", len(request)) + request)
    size = struct.unpack("<I", conn.recv(4, socket.MSG_WAITALL))[0]
    reply = json.loads(conn.recv(size, socket.MSG_WAITALL))
    conn.close()
    if reply.get("error"):
        raise RuntimeError("logtest: %s" % reply.get("message"))
    data = reply["data"]
    if data.get("codemsg", 0) < 0:
        raise RuntimeError("logtest: %s" % "; ".join(data.get("messages", [])))
    return data


def parse(path):
    for number, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        head, _, event = line.partition(" ")
        head, _, times = head.partition("*")
        want = head.split(":")
        if (len(want) < 2 or not want[0].isdigit() or not want[1].isdigit() or not (event.startswith("{") or event[:1].isdigit())
                or (times and not times.isdigit())):
            raise SystemExit("%s:%d: want '<rule>:<level>[:<mitre>][*<times>] <json event>'" % (path, number))
        mitre = sorted(want[2].split(",")) if len(want) > 2 and want[2] else []
        yield number, int(want[0]), int(want[1]), mitre, event, int(times or 1)


def main(argv):
    dump = "--dump" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if not paths:
        raise SystemExit(__doc__)
    failures = checked = 0
    for path in paths:
        for number, rule, level, mitre, event, times in parse(path):
            checked += 1
            token = None
            ar = not event.startswith("{")
            for _ in range(times):
                if ar:
                    answer = ask(event, token, "syslog", AR_LOCATION)
                else:
                    answer = ask(event, token)
                token = answer.get("token")
            out = answer["output"]
            if dump:
                print(json.dumps(out, indent=2, sort_keys=True))
            got = out.get("rule", {})
            problems = []
            if got.get("id") != str(rule):
                problems.append("rule %s fires, want %d (%s)" % (got.get("id"), rule, got.get("description")))
            elif got.get("level") != level:
                problems.append("level %s, want %d" % (got.get("level"), level))
            elif sorted(got.get("mitre", {}).get("id", [])) != mitre:
                problems.append("MITRE %s, want %s" % (sorted(got.get("mitre", {}).get("id", [])), mitre))
            want_decoder = AR_DECODER if ar else DECODER
            if (out.get("decoder") or {}).get("name") != want_decoder:
                problems.append("decoder %s, want %s" % ((out.get("decoder") or {}).get("name"), want_decoder))
            if level >= 3 and not answer.get("alert"):
                problems.append("no alert is stored (level %d is below log_alert_level)" % level)
            if problems:
                failures += 1
                print("FAIL %s:%d: %s\n    %s" % (path, number, "; ".join(problems), event[:200]), file=sys.stderr)
    print("%d of %d events fired the expected rule" % (checked - failures, checked))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
