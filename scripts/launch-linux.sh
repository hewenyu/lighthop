#!/usr/bin/env bash
set -euo pipefail
umask 077

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
runtime="$(mktemp -d "${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/lighthop.XXXXXXXX")"
endpoint="$runtime/endpoint.json"
core_pid=
ui_pid=

cleanup() {
  for pid in "$ui_pid" "$core_pid"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -f "$endpoint"
  rmdir "$runtime"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

coproc CORE { exec "$dir/lighthop_ipc_daemon" --endpoint-file "$endpoint" --until-stdin-closes; }
core_pid="$CORE_PID"
if ! read -r -t 10 ready port <&"${CORE[0]}" || [[ "$ready" != READY || ! -s "$endpoint" ]]; then
  echo "Lighthop could not start the local core." >&2
  exit 1
fi
LH_ENDPOINT="$(<"$endpoint")" "$dir/lighthop-ui" "$@" &
ui_pid=$!
wait -n "$ui_pid" "$core_pid"
