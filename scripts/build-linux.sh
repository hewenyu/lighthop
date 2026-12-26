#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$root/build/linux"
app="$out/Lighthop"
cd "$root"

cmake -S core -B build/core -DCMAKE_BUILD_TYPE=Release -DLIGHTHOP_CONTROLLER_ONLY=OFF -DLIGHTHOP_ENABLE_X11=ON
cmake --build build/core --target lighthop_ipc_daemon --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}"
runtime="$(dirname "$(readlink -f "$(command -v nsh)")")/../runtime"
if [[ -z "${NSH_RUNTIME:-}" && -x "$runtime/linux/nsh-linux-app" ]]; then
  export NSH_RUNTIME="$runtime"
fi
nsh package --target linux app --out "$out"
mv "$app/Lighthop" "$app/lighthop-ui"
cmake --install build/core --component desktop --prefix "$app"
cmake --install build/core --component client_notices --prefix "$app"
install -m 755 scripts/launch-linux.sh "$app/Lighthop"
tar -C "$out" -czf "$out/Lighthop.tar.gz" Lighthop
echo "Run $app/Lighthop"
