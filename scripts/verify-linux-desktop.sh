#!/usr/bin/env bash
set -euo pipefail

export XDG_SESSION_TYPE=x11
unset WAYLAND_DISPLAY
exec xvfb-run -a -s '-screen 0 640x400x24 -nolisten tcp' bash -eu -c '
  export LH_TEST_HOST_DISPLAY="$DISPLAY" LH_TEST_HOST_AUTHORITY="$XAUTHORITY"
  exec xvfb-run -a -s "-screen 0 1024x768x24 -nolisten tcp" node scripts/verify-desktop-full-e2e.mjs "$@"
' bash "$@"
