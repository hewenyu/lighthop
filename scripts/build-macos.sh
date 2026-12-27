#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$root/build/macos"
app="$out/Lighthop.app"
cd "$root"

cmake_args=(-S core -B build/core -DCMAKE_BUILD_TYPE=Release -DLIGHTHOP_CONTROLLER_ONLY=OFF)
if [[ ! -f build/core/CMakeCache.txt ]]; then
  if command -v ninja >/dev/null 2>&1; then
    cmake_args+=(-G Ninja)
  fi
  if command -v sccache >/dev/null 2>&1; then
    cmake_args+=(-DCMAKE_C_COMPILER_LAUNCHER=sccache -DCMAKE_CXX_COMPILER_LAUNCHER=sccache)
  fi
fi
cmake "${cmake_args[@]}"
cmake --build build/core --target lighthop_ipc_daemon lighthop_macos_launcher --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}"

runtime="$(dirname "$(readlink -f "$(command -v nsh)")")/../runtime"
if [[ -z "${NSH_RUNTIME:-}" && -d "$runtime/macos" ]]; then
  export NSH_RUNTIME="$runtime"
fi

rm -rf "$app" "$out/Lighthop.zip"
nsh package --target macos app --out "$out"
mv "$app/Contents/MacOS/Lighthop" "$app/Contents/MacOS/lighthop-ui"
cmake --install build/core --component desktop --prefix "$app/Contents/MacOS"
cmake --install build/core --component client_notices --prefix "$app/Contents/Resources"

codesign --force --sign - "$app/Contents/MacOS/lighthop_ipc_daemon"
codesign --force --sign - "$app/Contents/MacOS/lighthop-ui"
codesign --force --sign - "$app"

ditto -c -k --sequesterRsrc --keepParent "$app" "$out/Lighthop.zip"
echo "Built macOS package: $out/Lighthop.zip"
