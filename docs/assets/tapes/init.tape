# agent-tag init: one command sets up an account (owner, key, trust, a first tag), then the tag is
# verified and an agent runs under it.
#
# Render all recordings with scripts/render-demo.sh. Not recorded: the part between Hide and Show,
# which starts the sandbox (scripts/demo-sandbox.sh) and sets up the account in it (docs/assets/tapes/session.sh).

Output docs/assets/init.gif

Set Shell "bash"
Set FontFamily "DejaVu Sans Mono"
Set FontSize 14
Set Width 1000
Set Height 790
Set Padding 18
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set BorderRadius 8
Set Margin 0
Set CursorBlink false
Set Framerate 12
Set TypingSpeed 40ms

Hide
Type "exec scripts/demo-sandbox.sh empty"
Enter
Sleep 1500ms
Show

Type "agent-tag init --owner 'Platform team' --yes"
Sleep 700ms
Enter
Sleep 7s

Hide
Type "demo_pick_tag"
Enter
Sleep 500ms
Show

Type "agent-tag verify $TAG"
Sleep 600ms
Enter
Sleep 3s

Type "agent-tag run --tag $TAG -- echo 'hello from a tagged agent'"
Sleep 600ms
Enter
Sleep 4s
