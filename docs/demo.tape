# The 20-second README demo, recorded with vhs (https://github.com/charmbracelet/vhs).
#
# Record it as root on a test VM with NexWarden installed and in learn mode:
#   sudo vhs docs/demo.tape          # writes docs/demo.gif
# then replace the demo placeholder in README.md with ![...](docs/demo.gif).
#
# The hidden part starts a Python REPL as the "application" in a tmux pane, lets
# it make one normal connection and waits for the agent to store the flow, so the
# visible part is: generate, apply, enforce, blocked.

Output docs/demo.gif
Require nexwarden
Require tmux
Require python3

Set Shell "bash"
Set FontSize 18
Set Width 1280
Set Height 720
Set Padding 20
Set TypingSpeed 35ms
Set Theme "Catppuccin Mocha"

Hide
Type "nexwarden mode learn >/dev/null; rm -f policy.yaml; clear" Enter
Type "tmux new-session -s demo 'python3 -q' \; split-window -v \; select-pane -t 0" Enter
Sleep 1s
Type `import socket; socket.create_connection(("example.com", 80)).close()` Enter
Sleep 4s
Ctrl+B
Type "o"
Type "clear" Enter
Show

# 1. A policy from what the agent learned.
Type "nexwarden policy generate --since-days 1 --default-action allow -o policy.yaml" Enter
Sleep 1.5s
Type "grep -A4 'python' policy.yaml | head -8" Enter
Sleep 3s

# 2. Install it and enforce.
Type "nexwarden policy apply policy.yaml && nexwarden mode enforce" Enter
Sleep 2.5s

# 3. The application: learned traffic passes, anything new is refused.
Ctrl+B
Type "o"
Type `socket.create_connection(("example.com", 80)).close()` Enter
Sleep 1.5s
Type `socket.create_connection(("1.1.1.1", 80))` Enter
Sleep 2.5s

# 4. Who was blocked, and why.
Ctrl+B
Type "o"
Type "nexwarden events --verdict deny --recent 1" Enter
Sleep 4s

Hide
Type "nexwarden mode learn" Enter
Type "tmux kill-session -t demo" Enter
