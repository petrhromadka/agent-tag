# agent-tag top: the agents on a machine and their verdicts, live. Two agents under the owner's tags,
# one of another trusted owner, one that claims a tag from a launcher that is not an agent-tag build,
# and two that nobody launched.
#
# Render all recordings with scripts/render-demo.sh. Not recorded: the part between Hide and Show,
# which starts the sandbox (scripts/demo-sandbox.sh) and the agents in it (docs/assets/tapes/session.sh).

Output docs/assets/top.gif

Set Shell "bash"
Set FontFamily "DejaVu Sans Mono"
Set FontSize 14
Set Width 1000
Set Height 540
Set Padding 18
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set BorderRadius 8
Set Margin 0
Set CursorBlink false
Set Framerate 12
Set TypingSpeed 40ms

Hide
Type "exec scripts/demo-sandbox.sh fleet"
Enter
Sleep 6s
Show

Type "agent-tag top"
Sleep 700ms
Enter
Sleep 3s

# The first row is the claim that does not hold: look at why.
Enter
Sleep 4s
Enter
Sleep 800ms

# Down to an agent of another trusted owner, then to the tagged ones.
Down
Down
Down
Sleep 1500ms
Enter
Sleep 3500ms
Enter
Sleep 800ms

# Tab 2: the launch log.
Tab
Sleep 3500ms
Tab
Sleep 1500ms
Type "q"
Sleep 1s
