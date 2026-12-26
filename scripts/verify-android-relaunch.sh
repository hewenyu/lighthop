#!/usr/bin/env bash
set -euo pipefail

component=dev.lighthop.mobile/.MainActivity

start_main() {
  local result
  result="$(adb shell am start -W "$@" -n "$component")"
  echo "$result"
  grep -q '^Status: ok' <<<"$result"
}

main_activities() {
  adb shell dumpsys activity activities | sed -nE \
    's/.*Hist .*ActivityRecord\{([^ ]+) .* dev\.lighthop\.mobile\/\.MainActivity .*/\1/p'
}

start_main
before="$(main_activities)"
if [[ -z "$before" || "$before" == *$'\n'* ]]; then
  echo "Expected one running Lighthop activity on an unlocked test device" >&2
  exit 1
fi
adb shell input keyevent KEYCODE_HOME
start_main -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f 0x10200000
after="$(main_activities)"
if [[ "$after" != "$before" ]]; then
  printf 'Launcher did not reuse MainActivity. Before [%s], after [%s]\n' "$before" "$after" >&2
  exit 1
fi
echo "Launcher reused the original Lighthop activity"
