#!/usr/bin/env bash
set -euo pipefail
umask 077

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
runtime_base="${XDG_RUNTIME_DIR:-}"
if [[ -z "$runtime_base" ]]; then
  if [[ -z "${HOME:-}" ]]; then
    echo "Lighthop could not determine a runtime directory (XDG_RUNTIME_DIR and HOME are unset)." >&2
    exit 1
  fi
  runtime_base="${HOME}/.cache/lighthop/runtime"
  if [[ -L "$runtime_base" ]]; then
    echo "Refusing symlink runtime directory: $runtime_base" >&2
    exit 1
  fi
  mkdir -p -m 700 "$runtime_base"
  if [[ -L "$runtime_base" || ! -d "$runtime_base" || ! -O "$runtime_base" ]]; then
    echo "Runtime directory must be a non-symlink directory owned by the current user: $runtime_base" >&2
    exit 1
  fi
  chmod 700 "$runtime_base"
fi
runtime="$(mktemp -d "$runtime_base/lighthop.XXXXXXXX")"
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
