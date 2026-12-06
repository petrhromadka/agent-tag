# agent-tag reconcile and report: sample EDR telemetry (examples/data/process-events.ndjson.tmpl)
# joined with the signed tags, then one fleet report to hand on.
#
# Render all recordings with scripts/render-demo.sh. Not recorded: the part between Hide and Show,
# which starts the sandbox (scripts/demo-sandbox.sh) and creates the tags and the telemetry in it (docs/assets/tapes/session.sh).

Output docs/assets/report.gif

Set Shell "bash"
Set FontFamily "DejaVu Sans Mono"
Set FontSize 14
Set Width 1000
Set Height 600
Set Padding 18
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set BorderRadius 8
Set Margin 0
Set CursorBlink false
Set Framerate 12
Set TypingSpeed 35ms

Hide
Type "exec scripts/demo-sandbox.sh telemetry"
Enter
Sleep 3500ms
Show

Type "agent-tag reconcile --input events:process-events.ndjson --launcher $AT --out verdicts"
Sleep 600ms
Enter
Sleep 3s

Type "agent-tag report verdicts/reconcile.json --out report --title 'Build fleet'"
Sleep 600ms
Enter
Sleep 3s

Type "sed -n '1,13p' report/report.md"
Sleep 600ms
Enter
Sleep 5s
