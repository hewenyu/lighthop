#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$root/build/macos"
app="$out/Lighthop.app"
dmg="$out/Lighthop.dmg"
dmg_stage="$out/dmg-stage"
notary_zip="$out/Lighthop-notary.zip"
sign_mode="${MACOS_SIGN_MODE:-adhoc}"
notary_profile="${NOTARY_PROFILE:-kiln-notary}"
team_id="${APPLE_TEAM_ID:-H6C3ZX4NPQ}"
min_macos="14.0"

raw_version="${APP_VERSION:-${RELEASE_TAG:-0.1.0}}"
app_version="${raw_version#v}"
semver_re='^([0-9]+\.[0-9]+\.[0-9]+)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$'
if [[ ! "$app_version" =~ $semver_re ]]; then
  echo "Invalid macOS APP_VERSION: $app_version" >&2
  exit 1
fi
bundle_version="${BASH_REMATCH[1]}"

if [[ "$sign_mode" != "adhoc" && "$sign_mode" != "developer-id" ]]; then
  echo "Invalid MACOS_SIGN_MODE: $sign_mode (expected adhoc or developer-id)" >&2
  exit 1
fi

sign_hash=""
if [[ "$sign_mode" == "developer-id" ]]; then
  if [[ -z "${KILN_KEYCHAIN:-}" || ! -f "$KILN_KEYCHAIN" ]]; then
    echo "KILN_KEYCHAIN must point to an existing temporary keychain in developer-id mode" >&2
    exit 1
  fi
  sign_hash="$(security find-identity -v -p codesigning "$KILN_KEYCHAIN" \
    | awk -v team="($team_id)" 'index($0, "Developer ID Application:") && index($0, team) { print $2; exit }')"
  if [[ ! "$sign_hash" =~ ^[0-9A-Fa-f]{40}$ ]]; then
    echo "Developer ID Application certificate for team $team_id not found in KILN_KEYCHAIN" >&2
    exit 1
  fi
  xcrun notarytool history --keychain "$KILN_KEYCHAIN" --keychain-profile "$notary_profile" >/dev/null
fi

cd "$root"

cmake_args=(
  -S core
  -B build/core
  -DCMAKE_BUILD_TYPE=Release
  -DLIGHTHOP_CONTROLLER_ONLY=OFF
  -DLIGHTHOP_CORE_VERSION="$app_version"
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$min_macos"
)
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

rm -rf "$app" "$dmg" "$dmg_stage" "$notary_zip" "$out/Lighthop.zip" "$out/notary-app.json" "$out/notary-dmg.json"
nsh package --target macos app --out "$out"
mv "$app/Contents/MacOS/Lighthop" "$app/Contents/MacOS/lighthop-ui"
cmake --install build/core --component desktop --prefix "$app/Contents/MacOS"
cmake --install build/core --component client_notices --prefix "$app/Contents/Resources"

find "$app" -name "*.dSYM" -exec rm -rf {} +
find "$app" -name ".DS_Store" -delete

if [[ ! -s "$app/Contents/Resources/AppIcon.icns" ]]; then
  echo "Missing or empty AppIcon.icns in $app/Contents/Resources" >&2
  exit 1
fi

plist="$app/Contents/Info.plist"
escape_plist_value() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}
set_plist_string() {
  local key="$1"
  local value
  value="$(escape_plist_value "$2")"
  /usr/libexec/PlistBuddy -c "Set :$key \"$value\"" "$plist" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :$key string \"$value\"" "$plist"
}
set_plist_bool() {
  local key="$1"
  local value="$2"
  /usr/libexec/PlistBuddy -c "Set :$key $value" "$plist" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :$key bool $value" "$plist"
}

set_plist_string CFBundleIdentifier "io.github.hewenyu.lighthop"
set_plist_string CFBundleName "Lighthop"
set_plist_string CFBundleDisplayName "Lighthop"
set_plist_string CFBundleExecutable "Lighthop"
set_plist_string CFBundlePackageType "APPL"
set_plist_string CFBundleInfoDictionaryVersion "6.0"
set_plist_string CFBundleIconFile "AppIcon"
set_plist_string CFBundleShortVersionString "$app_version"
set_plist_string CFBundleVersion "$bundle_version"
set_plist_string LSMinimumSystemVersion "$min_macos"
set_plist_string LSApplicationCategoryType "public.app-category.utilities"
set_plist_bool NSHighResolutionCapable "true"
set_plist_string NSPrincipalClass "NSApplication"
set_plist_string NSScreenCaptureUsageDescription "Lighthop 需要屏幕录制权限，以便在您开启远程共享时采集桌面画面并端到端加密传输给您的主控设备。"
set_plist_string NSAccessibilityUsageDescription "Lighthop 需要辅助功能权限，以便在您允许远程控制时响应主控设备的键盘与鼠标操作。"
plutil -lint "$plist"

python3 - "$app" "$min_macos" <<'PY'
import os
import shutil
import subprocess
import sys

bundle = os.path.abspath(sys.argv[1])
max_minos = tuple(int(p) for p in sys.argv[2].split("."))
magics = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}
frameworks_dir = os.path.join(bundle, "Contents", "Frameworks")
allowed_bundled_dylibs: set[str] = set()


def is_macho(path: str) -> bool:
    if not os.path.isfile(path) or os.path.islink(path):
        return False
    with open(path, "rb") as f:
        return f.read(4) in magics


def collect_machos(root: str) -> list[str]:
    found: list[str] = []
    for d, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            p = os.path.join(d, name)
            if is_macho(p):
                found.append(p)
    return found


def parse_load_commands(path: str) -> tuple[list[str], list[str]]:
    out = subprocess.run(["/usr/bin/otool", "-l", path], check=True, capture_output=True, text=True).stdout
    minos: list[str] = []
    rpaths: list[str] = []
    cmd = None
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[0] == "cmd":
            cmd = parts[1]
        elif cmd == "LC_BUILD_VERSION" and len(parts) == 2 and parts[0] == "minos":
            minos.append(parts[1])
        elif cmd == "LC_VERSION_MIN_MACOSX" and len(parts) == 2 and parts[0] == "version":
            minos.append(parts[1])
        elif cmd == "LC_RPATH" and len(parts) >= 2 and parts[0] == "path":
            rpaths.append(parts[1])
    return minos, rpaths


def parse_deps(path: str) -> list[str]:
    out = subprocess.run(["/usr/bin/otool", "-L", path], check=True, capture_output=True, text=True).stdout
    lines = out.splitlines()[1:]
    deps: list[str] = []
    for idx, line in enumerate(lines):
        s = line.strip()
        if not s:
            continue
        dep = s.split(" (", 1)[0]
        if idx == 0 and path.endswith(".dylib") and os.path.basename(dep) == os.path.basename(path):
            continue
        deps.append(dep)
    return deps


def is_system_dep(dep: str) -> bool:
    return dep.startswith("/System/Library/") or dep.startswith("/usr/lib/")


def resolve_dep(dep: str, rpaths: list[str], binary: str) -> str:
    if dep.startswith("@rpath/"):
        rel = dep[len("@rpath/"):]
        for rp in rpaths:
            base = rp.replace("@executable_path", os.path.join(bundle, "Contents", "MacOS")).replace("@loader_path", os.path.dirname(binary))
            cand = os.path.join(base, rel)
            if os.path.exists(cand):
                return os.path.realpath(cand)
    elif dep.startswith("@loader_path/"):
        cand = os.path.join(os.path.dirname(binary), dep[len("@loader_path/"):])
        if os.path.exists(cand):
            return os.path.realpath(cand)
    elif os.path.exists(dep):
        return os.path.realpath(dep)
    raise RuntimeError(f"Unresolvable non-system dependency {dep} in {binary}")


queue = collect_machos(bundle)
processed: set[str] = set()
while queue:
    target = queue.pop(0)
    if target in processed:
        continue
    processed.add(target)
    minos, rpaths = parse_load_commands(target)
    if not minos:
        raise RuntimeError(f"No minimum macOS version found in {target}")
    for v in minos:
        if tuple(int(p) for p in v.split(".")) > max_minos:
            raise RuntimeError(f"{os.path.relpath(target, bundle)}: minos {v} exceeds {sys.argv[2]}")
    deps = parse_deps(target)
    for dep in deps:
        if is_system_dep(dep):
            continue
        if dep.startswith("@executable_path/../Frameworks/"):
            bundled = os.path.join(frameworks_dir, os.path.basename(dep))
            if not os.path.isfile(bundled):
                raise RuntimeError(f"Missing bundled framework dylib {dep} referenced by {target}")
            continue
        src = resolve_dep(dep, rpaths, target)
        if os.path.basename(src) not in allowed_bundled_dylibs:
            raise RuntimeError(f"Unapproved non-system dylib {dep} ({src}) referenced by {target}")
        os.makedirs(frameworks_dir, exist_ok=True)
        dst = os.path.join(frameworks_dir, os.path.basename(src))
        if not os.path.exists(dst):
            shutil.copy2(src, dst)
            os.chmod(dst, 0o755)
            subprocess.run(["/usr/bin/install_name_tool", "-id", f"@executable_path/../Frameworks/{os.path.basename(dst)}", dst], check=True)
            queue.append(dst)
        subprocess.run(["/usr/bin/install_name_tool", "-change", dep, f"@executable_path/../Frameworks/{os.path.basename(dst)}", target], check=True)
    for rp in rpaths:
        if rp.startswith("/"):
            subprocess.run(["/usr/bin/install_name_tool", "-delete_rpath", rp, target], check=True)

for target in collect_machos(bundle):
    minos, rpaths = parse_load_commands(target)
    for rp in rpaths:
        if rp.startswith("/"):
            raise RuntimeError(f"Leaked absolute LC_RPATH {rp} in {target}")
    for dep in parse_deps(target):
        if is_system_dep(dep):
            continue
        if dep.startswith("@executable_path/../Frameworks/") and os.path.isfile(os.path.join(frameworks_dir, os.path.basename(dep))):
            continue
        raise RuntimeError(f"Non-portable dependency {dep} remaining in {target}")
print(f"Mach-O dependency and minos audit passed ({len(collect_machos(bundle))} binaries, minos <= {sys.argv[2]})")
PY

notarize_and_staple() {
  local submit_path="$1"
  local staple_path="$2"
  local report_json="$3"
  xcrun notarytool submit "$submit_path" \
    --keychain "$KILN_KEYCHAIN" \
    --keychain-profile "$notary_profile" \
    --wait \
    --output-format json > "$report_json"
  local status
  status="$(plutil -extract status raw -o - "$report_json")"
  if [[ "$status" != "Accepted" ]]; then
    local sub_id
    sub_id="$(plutil -extract id raw -o - "$report_json" 2>/dev/null || true)"
    echo "Notarization failed for $submit_path (status=$status, id=$sub_id)" >&2
    if [[ -n "$sub_id" ]]; then
      xcrun notarytool log "$sub_id" --keychain "$KILN_KEYCHAIN" --keychain-profile "$notary_profile" >&2 || true
    fi
    exit 1
  fi
  rm -f "$report_json"
  xcrun stapler staple "$staple_path"
  xcrun stapler validate "$staple_path"
}

codesign_timestamp() {
  local attempt delay=2
  for attempt in 1 2 3 4; do
    if codesign "$@"; then
      return 0
    fi
    if [[ "$attempt" -eq 4 ]]; then
      return 1
    fi
    echo "codesign --timestamp failed (attempt $attempt/4), retrying in ${delay}s..." >&2
    sleep "$delay"
    delay=$((delay * 2))
  done
}

if [[ "$sign_mode" == "developer-id" ]]; then
  if [[ -d "$app/Contents/Frameworks" ]]; then
    while IFS= read -r -d '' fw; do
      codesign_timestamp --force --sign "$sign_hash" --keychain "$KILN_KEYCHAIN" --options runtime --timestamp "$fw"
    done < <(find "$app/Contents/Frameworks" -maxdepth 1 -type f -name "*.dylib" -print0)
  fi
  codesign_timestamp --force --sign "$sign_hash" --keychain "$KILN_KEYCHAIN" --options runtime --timestamp \
    --identifier io.github.hewenyu.lighthop.daemon "$app/Contents/MacOS/lighthop_ipc_daemon"
  codesign_timestamp --force --sign "$sign_hash" --keychain "$KILN_KEYCHAIN" --options runtime --timestamp \
    --identifier io.github.hewenyu.lighthop.ui "$app/Contents/MacOS/lighthop-ui"
  codesign_timestamp --force --sign "$sign_hash" --keychain "$KILN_KEYCHAIN" --options runtime --timestamp "$app"
  codesign --verify --deep --strict --verbose=2 "$app"
  touch "$app"

  ditto -c -k --sequesterRsrc --keepParent "$app" "$notary_zip"
  notarize_and_staple "$notary_zip" "$app" "$out/notary-app.json"
  rm -f "$notary_zip"
  spctl --assess --type execute --verbose "$app"
else
  if [[ -d "$app/Contents/Frameworks" ]]; then
    while IFS= read -r -d '' fw; do
      codesign --force --sign - --options runtime "$fw"
    done < <(find "$app/Contents/Frameworks" -maxdepth 1 -type f -name "*.dylib" -print0)
  fi
  codesign --force --sign - --options runtime \
    --identifier io.github.hewenyu.lighthop.daemon "$app/Contents/MacOS/lighthop_ipc_daemon"
  codesign --force --sign - --options runtime \
    --identifier io.github.hewenyu.lighthop.ui "$app/Contents/MacOS/lighthop-ui"
  codesign --force --sign - --options runtime "$app"
  codesign --verify --deep --strict --verbose=2 "$app"
  touch "$app"
fi

mkdir -p "$dmg_stage"
ditto "$app" "$dmg_stage/Lighthop.app"
ln -s /Applications "$dmg_stage/Applications"
hdiutil create -quiet -volname "Lighthop" -srcfolder "$dmg_stage" -fs HFS+ -format UDZO -ov "$dmg"
rm -rf "$dmg_stage"

if [[ "$sign_mode" == "developer-id" ]]; then
  codesign_timestamp --force --sign "$sign_hash" --keychain "$KILN_KEYCHAIN" --timestamp "$dmg"
  notarize_and_staple "$dmg" "$dmg" "$out/notary-dmg.json"
  codesign --verify --verbose=2 "$dmg"
  spctl --assess --type open --context context:primary-signature --verbose "$dmg"
fi

hdiutil verify -quiet "$dmg"
echo "Built macOS DMG ($sign_mode, version $app_version): $dmg"
