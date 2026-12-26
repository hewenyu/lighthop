#!/usr/bin/env bash
set -euo pipefail

archive="${1:-build/linux/Lighthop.tar.gz}"
sandbox="$(mktemp -d)"
trap 'rm -rf "$sandbox"' EXIT
tar -xzf "$archive" -C "$sandbox"
export XDG_RUNTIME_DIR="$sandbox/runtime" XDG_CONFIG_HOME="$sandbox/config" XDG_DATA_HOME="$sandbox/share"
export LIGHTHOP_STATE_DIR="$sandbox/state" GDK_BACKEND=x11 GSK_RENDERER=cairo GTK_A11Y=none
export GSETTINGS_BACKEND=memory XDG_SESSION_TYPE=x11
unset WAYLAND_DISPLAY
mkdir -m 700 "$XDG_RUNTIME_DIR"
cd "$sandbox/Lighthop"
for executable in Lighthop lighthop-ui lighthop_ipc_daemon; do
  if [[ ! -x "$executable" ]]; then echo "Missing $executable" >&2; exit 1; fi
done

timeout 55 xvfb-run -a -s '-screen 0 1088x832x24 -nolisten tcp' bash -eu -c '
  ./Lighthop &
  launcher=$!
  window=$(timeout 15 xdotool search --sync --onlyvisible --name "^Lighthop$")
  test -n "$window"
  test -s "$XDG_RUNTIME_DIR"/lighthop.*/endpoint.json
  sleep 31
  kill -0 "$launcher"
  xdotool windowfocus "$window" key ctrl+q
  wait "$launcher"
'
if compgen -G "$XDG_RUNTIME_DIR/lighthop.*" > /dev/null; then
  echo "Private IPC runtime directory survived exit" >&2
  exit 1
fi
echo 'Linux package: launched UI and core, survived the diagnostic timeout and cleaned up on exit'
