# Recordings and screenshots

The README shows agent-tag at work with three terminal recordings and two screenshots of the
dashboard. They are files in the repository, made by scripts you can run, so that they can be
redone when a command's output changes instead of drifting from the program.

| File | What it shows | Made from |
| --- | --- | --- |
| [`assets/init.gif`](assets/init.gif) | `agent-tag init` sets up an account in one command; the tag is verified and an agent runs under it | [`tapes/init.tape`](assets/tapes/init.tape) |
| [`assets/top.gif`](assets/top.gif) | `agent-tag top`: six agents and their verdicts, a claim that does not hold in detail, an agent of another trusted owner, the launch log | [`tapes/top.tape`](assets/tapes/top.tape) |
| [`assets/report.gif`](assets/report.gif) | `agent-tag reconcile` joins sample EDR telemetry with the tags, `agent-tag report` writes the fleet report | [`tapes/report.tape`](assets/tapes/report.tape) |
| [`assets/dashboard-light.png`](assets/dashboard-light.png), [`assets/dashboard-dark.png`](assets/dashboard-dark.png) | The dashboard overview in light and dark, for the same fleet as `top` | `agent-tag dashboard` in the sandbox below |

Every file is under 1 MB. More screenshots of the dashboard (every page, desktop and phone, light
and dark, the agent page and the search palette) are in [`img/dashboard/`](img/dashboard/), taken
from the same sandbox the same way, and of the fleet report in `img/report-*.png`.

## What the recordings show, and what they do not

The commands are the real ones, run on a real process table, and the output is what they print.
What is staged is the world around them: the six agents of `top` are copies of
[`examples/sample-agent`](../examples/sample-agent/main.go) named after agents of the
[catalog](catalog.md) (`gemini`, `opencode`, `goose`, `crush`, `amp`, `kimi`), the second owner is a
second key in the same sandbox, and the telemetry of `report.gif` is the sample file of
[`examples/data/`](../examples/data/process-events.ndjson.tmpl), not an export from an EDR. They show
the verdicts agent-tag gives for that situation, not a fleet.

## The sandbox

A recording made on a build machine would show the machine: its name, your account, and every agent
that happens to run there. [`scripts/demo-sandbox.sh`](../scripts/demo-sandbox.sh) runs the shell
of a recording (and the dashboard, for the screenshots) under
[bubblewrap](https://github.com/containers/bubblewrap):

- its own process table (`top` and `scan` see only what the recording starts), its own host name
  (`build-01`) and an account called `alice`, with the user id you run as;
- everything read-only but an empty `/tmp`, with `HOME`, `AGENT_TAG_HOME`, the marker directory and
  the launch log inside it, so your own keys, tags and launch log are neither read nor written;
- nothing left running: the sandbox ends with its first process.

[`assets/tapes/session.sh`](assets/tapes/session.sh) is the shell's rc file: it creates the keys,
tags and agents for the mode a tape asks for (`empty`, `fleet`, `telemetry`, `dashboard`).

## Redo the recordings

You need Linux, [`vhs`](https://github.com/charmbracelet/vhs) with its `ttyd`, `ffmpeg` and a Chrome
or Chromium that it finds, bubblewrap and Go:

```sh
scripts/render-demo.sh          # init, top and report
scripts/render-demo.sh top      # one of them
```

The script builds `agent-tag` and the sample agent into a temporary directory, runs each tape, shrinks
the GIF (8 frames per second, a 48 colour palette, rectangle diffs: a terminal changes little between
frames) and fails when a file is 1 MB or more. Look at the three GIFs before you commit them, and
commit the tape with its GIF.

A tape is a few lines of [VHS](https://github.com/charmbracelet/vhs#vhs-command-reference): `Type` what
a reader would type, `Enter`, `Sleep`. The part between `Hide` and `Show` starts the sandbox and is not
recorded. VHS has no way to quote a `$` or a `\` inside `Type "..."`, so a tape that needs a command
with them calls a function that `session.sh` defines (`demo_pick_tag`) instead.

## Redo the screenshots

Start the dashboard in the sandbox, with the fleet and a reconcile report, and open the URL it prints
in a browser:

```sh
AGENT_TAG_DEMO_BIN=<a directory with agent-tag and sample-agent> \
  scripts/demo-sandbox.sh dashboard -- agent-tag dashboard \
    --report /tmp/agent-tag-demo/work/reconcile.json --launcher /tmp/agent-tag-demo/bin/agent-tag
```

Take the overview at 1280 x 860 pixels with the browser set to the light and to the dark colour
scheme (the dashboard follows the operating system's setting, see [Dashboard](dashboard.md)), and
save them as `assets/dashboard-light.png` and `assets/dashboard-dark.png`. The pages of
`img/dashboard/` are 1280 x 900 and a 390 x 844 phone at twice the density, named
`<page>-<desktop|phone>-<light|dark>.png`; for the Gateway page give the dashboard a gateway log too
(`--gateway-log`, a file the command copies into the sandbox's `/tmp` first, so that its path shows
no home directory). Stop the dashboard with Ctrl+C.
