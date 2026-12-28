#!/usr/bin/env bash
set -euo pipefail

require_notarized=0
dmg="build/macos/Lighthop.dmg"
team_id="${APPLE_TEAM_ID:-H6C3ZX4NPQ}"
min_macos="14.0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --require-notarized)
      require_notarized=1
      shift
      ;;
    -*)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
    *)
      dmg="$1"
      shift
      ;;
  esac
done

if [[ ! -f "$dmg" ]]; then
  echo "macOS DMG not found: $dmg" >&2
  exit 1
fi

sandbox="$(mktemp -d)"
mnt="$sandbox/mnt"
mounted=0
launcher=""

cleanup() {
  if [[ -n "$launcher" ]] && kill -0 "$launcher" 2>/dev/null; then
    kill -TERM "$launcher" 2>/dev/null || true
    for _ in $(seq 1 40); do
      kill -0 "$launcher" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL "$launcher" 2>/dev/null || true
  fi
  if [[ "$mounted" -eq 1 ]]; then
    hdiutil detach "$mnt" -quiet 2>/dev/null || hdiutil detach "$mnt" -force -quiet 2>/dev/null || true
    mounted=0
  fi
  rm -rf "$sandbox"
}
trap cleanup EXIT

hdiutil verify -quiet "$dmg"

if [[ "$require_notarized" -eq 1 ]]; then
  codesign --verify --verbose=2 "$dmg"
  dmg_sig="$(codesign -dvv "$dmg" 2>&1)"
  grep -qF "Authority=Developer ID Application:" <<<"$dmg_sig" || { echo "DMG missing Developer ID Application authority" >&2; exit 1; }
  grep -qF "TeamIdentifier=$team_id" <<<"$dmg_sig" || { echo "DMG missing TeamIdentifier=$team_id" >&2; exit 1; }
  grep -qE "^Timestamp=" <<<"$dmg_sig" || { echo "DMG missing secure timestamp" >&2; exit 1; }
  xcrun stapler validate "$dmg"
  spctl --assess --type open --context context:primary-signature --verbose "$dmg"
fi

mkdir -p "$mnt"
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$mnt" "$dmg" >/dev/null
mounted=1

if [[ ! -L "$mnt/Applications" || "$(readlink "$mnt/Applications")" != "/Applications" ]]; then
  echo "DMG missing /Applications symlink" >&2
  exit 1
fi
if [[ ! -d "$mnt/Lighthop.app" ]]; then
  echo "DMG missing Lighthop.app" >&2
  exit 1
fi

app="$sandbox/Lighthop.app"
ditto "$mnt/Lighthop.app" "$app"
hdiutil detach "$mnt" -quiet
mounted=0

codesign --verify --deep --strict --verbose=2 "$app"

for exe in Lighthop lighthop-ui lighthop_ipc_daemon; do
  bin="$app/Contents/MacOS/$exe"
  if [[ ! -x "$bin" ]]; then
    echo "Missing executable: Contents/MacOS/$exe" >&2
    exit 1
  fi
  sig_info="$(codesign -dvv "$bin" 2>&1)"
  grep -qE "flags=0x[0-9a-fA-F]+\(.*runtime" <<<"$sig_info" || { echo "Missing Hardened Runtime on $exe" >&2; exit 1; }
  if [[ "$require_notarized" -eq 1 ]]; then
    grep -qF "Authority=Developer ID Application:" <<<"$sig_info" || { echo "Missing Developer ID authority on $exe" >&2; exit 1; }
    grep -qF "TeamIdentifier=$team_id" <<<"$sig_info" || { echo "Missing TeamIdentifier=$team_id on $exe" >&2; exit 1; }
    grep -qE "^Timestamp=" <<<"$sig_info" || { echo "Missing secure timestamp on $exe" >&2; exit 1; }
  fi
done

if [[ "$require_notarized" -eq 1 ]]; then
  xcrun stapler validate "$app"
  spctl --assess --type execute --verbose "$app"
fi

plist="$app/Contents/Info.plist"
plutil -lint "$plist"
check_plist_eq() {
  local key="$1"
  local expected="$2"
  local actual
  actual="$(/usr/libexec/PlistBuddy -c "Print :$key" "$plist")"
  if [[ "$actual" != "$expected" ]]; then
    echo "Info.plist $key='$actual', expected '$expected'" >&2
    exit 1
  fi
}
check_plist_nonempty() {
  local key="$1"
  local actual
  actual="$(/usr/libexec/PlistBuddy -c "Print :$key" "$plist")"
  if [[ -z "$actual" ]]; then
    echo "Info.plist $key is empty" >&2
    exit 1
  fi
}

check_plist_eq CFBundleIdentifier "io.github.hewenyu.lighthop"
check_plist_eq CFBundleExecutable "Lighthop"
check_plist_eq CFBundleIconFile "AppIcon"
check_plist_eq LSMinimumSystemVersion "$min_macos"
check_plist_nonempty CFBundleShortVersionString
check_plist_nonempty CFBundleVersion
check_plist_nonempty NSScreenCaptureUsageDescription
check_plist_nonempty NSAccessibilityUsageDescription
if /usr/libexec/PlistBuddy -c "Print :NSAudioCaptureUsageDescription" "$plist" >/dev/null 2>&1; then
  echo "Unexpected NSAudioCaptureUsageDescription in Info.plist" >&2
  exit 1
fi
short_version="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$plist")"
bundle_version="$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$plist")"
semver_re='^([0-9]+\.[0-9]+\.[0-9]+)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$'
if [[ ! "$short_version" =~ $semver_re ]]; then
  echo "Invalid CFBundleShortVersionString: $short_version" >&2
  exit 1
fi
if [[ "$bundle_version" != "${BASH_REMATCH[1]}" ]]; then
  echo "Info.plist CFBundleVersion='$bundle_version', expected '${BASH_REMATCH[1]}' from '$short_version'" >&2
  exit 1
fi
if [[ -n "${APP_VERSION:-${RELEASE_TAG:-}}" ]]; then
  expected_ver="${APP_VERSION:-${RELEASE_TAG:-}}"
  expected_ver="${expected_ver#v}"
  if [[ "$short_version" != "$expected_ver" ]]; then
    echo "Info.plist CFBundleShortVersionString='$short_version', expected '$expected_ver'" >&2
    exit 1
  fi
fi

for res in AppIcon.icns LICENSE licenses/libsodium.txt licenses/opus.txt licenses/nsh.txt; do
  if [[ ! -s "$app/Contents/Resources/$res" ]]; then
    echo "Missing or empty package file: Contents/Resources/$res" >&2
    exit 1
  fi
done

python3 - "$app" "$min_macos" <<'PY'
import os
import subprocess
import sys

bundle = os.path.abspath(sys.argv[1])
max_minos = tuple(int(p) for p in sys.argv[2].split("."))
magics = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}
frameworks_dir = os.path.join(bundle, "Contents", "Frameworks")
checked = 0

for d, dirs, names in os.walk(bundle):
    dirs.sort()
    for name in sorted(names):
        path = os.path.join(d, name)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        with open(path, "rb") as f:
            if f.read(4) not in magics:
                continue
        checked += 1
        rel = os.path.relpath(path, bundle)
        lout = subprocess.run(["/usr/bin/otool", "-l", path], check=True, capture_output=True, text=True).stdout
        minos = []
        cmd = None
        for line in lout.splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and parts[0] == "cmd":
                cmd = parts[1]
            elif cmd == "LC_BUILD_VERSION" and len(parts) == 2 and parts[0] == "minos":
                minos.append(parts[1])
            elif cmd == "LC_VERSION_MIN_MACOSX" and len(parts) == 2 and parts[0] == "version":
                minos.append(parts[1])
            elif cmd == "LC_RPATH" and len(parts) >= 2 and parts[0] == "path" and parts[1].startswith("/"):
                raise SystemExit(f"Leaked absolute LC_RPATH {parts[1]} in {rel}")
        if not minos:
            raise SystemExit(f"Missing minimum macOS version in {rel}")
        for v in minos:
            if tuple(int(p) for p in v.split(".")) > max_minos:
                raise SystemExit(f"{rel}: minos {v} > {sys.argv[2]}")
        deps = subprocess.run(["/usr/bin/otool", "-L", path], check=True, capture_output=True, text=True).stdout.splitlines()[1:]
        for idx, line in enumerate(deps):
            s = line.strip()
            if not s:
                continue
            dep = s.split(" (", 1)[0]
            if idx == 0 and path.endswith(".dylib") and os.path.basename(dep) == os.path.basename(path):
                continue
            if dep.startswith("/System/Library/") or dep.startswith("/usr/lib/"):
                continue
            if dep.startswith("@executable_path/../Frameworks/") and os.path.isfile(os.path.join(frameworks_dir, os.path.basename(dep))):
                continue
            raise SystemExit(f"Non-portable dependency {dep} in {rel}")

if checked < 3:
    raise SystemExit(f"Expected at least 3 Mach-O binaries in bundle, found {checked}")
PY

run_tmp="$sandbox/tmp"
state_dir="$sandbox/state"
mkdir -m 700 "$run_tmp" "$state_dir"

TMPDIR="$run_tmp" LIGHTHOP_STATE_DIR="$state_dir" LIGHTHOP_DISABLE_OS_KEYCHAIN=1 \
  "$app/Contents/MacOS/Lighthop" >/dev/null 2>&1 &
launcher=$!

endpoint_file=""
for _ in $(seq 1 150); do
  if ! kill -0 "$launcher" 2>/dev/null; then
    echo "Lighthop launcher exited prematurely" >&2
    exit 1
  fi
  for candidate in "$run_tmp"/lighthop.*/endpoint.json; do
    if [[ -s "$candidate" ]]; then
      endpoint_file="$candidate"
      break
    fi
  done
  if [[ -n "$endpoint_file" ]]; then
    break
  fi
  sleep 0.1
done

if [[ -z "$endpoint_file" ]]; then
  echo "Timed out waiting for endpoint.json under $run_tmp" >&2
  exit 1
fi

mode="$(stat -f '%Lp' "$endpoint_file")"
if [[ "$mode" != "600" ]]; then
  echo "Expected endpoint.json mode 600, got $mode" >&2
  exit 1
fi

probe_ipc() {
  node -e '
const fs = require("node:fs");
const http = require("node:http");
const crypto = require("node:crypto");
const ep = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const expectedVersion = process.argv[2];
const u = new URL(ep.url);
const key = crypto.randomBytes(16).toString("base64");
const req = http.request({
  hostname: "127.0.0.1",
  port: Number(u.port),
  path: u.pathname,
  method: "GET",
  headers: {
    Host: `127.0.0.1:${u.port}`,
    Upgrade: "websocket",
    Connection: "Upgrade",
    "Sec-WebSocket-Key": key,
    "Sec-WebSocket-Version": "13",
    Authorization: `Bearer ${ep.token}`,
  },
});
req.on("upgrade", (_res, sock) => {
  const payload = Buffer.from(JSON.stringify({ v: 1, id: 1, method: "engine.status", params: {} }));
  const mask = crypto.randomBytes(4);
  const hdr = Buffer.alloc(6);
  hdr[0] = 0x81;
  hdr[1] = 0x80 | payload.length;
  mask.copy(hdr, 2);
  const masked = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i & 3];
  sock.write(Buffer.concat([hdr, masked]));
  let rx = Buffer.alloc(0);
  sock.on("data", (chunk) => {
    rx = Buffer.concat([rx, chunk]);
    if (rx.length < 2) return;
    let len = rx[1] & 0x7f;
    let off = 2;
    if (len === 126) { if (rx.length < 4) return; len = rx.readUInt16BE(2); off = 4; }
    if (rx.length < off + len) return;
    const msg = JSON.parse(rx.subarray(off, off + len).toString("utf8"));
    if (!msg.result || msg.result.abiVersion !== 1 || msg.result.coreVersion !== expectedVersion || msg.result.hostSupported !== true) {
      console.error("Unexpected engine.status:", msg);
      process.exit(1);
    }
    sock.destroy();
    process.exit(0);
  });
});
req.on("response", (res) => { console.error("HTTP", res.statusCode); process.exit(1); });
req.on("error", (err) => { console.error(err); process.exit(1); });
setTimeout(() => { console.error("IPC probe timed out"); process.exit(1); }, 5000);
req.end();
' "$endpoint_file" "$short_version"
}

probe_ipc
sleep 31
if ! kill -0 "$launcher" 2>/dev/null; then
  echo "Lighthop launcher exited before 30s diagnostic timeout" >&2
  exit 1
fi
probe_ipc

if ! pgrep -P "$launcher" -f lighthop-ui >/dev/null 2>&1; then
  echo "lighthop-ui child process was not running" >&2
  exit 1
fi

kill -TERM "$launcher"
exited=0
for _ in $(seq 1 100); do
  if ! kill -0 "$launcher" 2>/dev/null; then
    exited=1
    break
  fi
  sleep 0.1
done
if [[ "$exited" -ne 1 ]]; then
  echo "Lighthop launcher did not exit after SIGTERM" >&2
  exit 1
fi
wait "$launcher" || true
launcher=""

if compgen -G "$run_tmp/lighthop.*" >/dev/null; then
  echo "Private IPC runtime directory survived exit" >&2
  exit 1
fi

if [[ "$require_notarized" -eq 1 ]]; then
  echo "macOS DMG verified: Developer ID signed, notarized, stapled, Gatekeeper approved, and runtime smoke passed"
else
  echo "macOS DMG verified: unsigned PR/local package passed structure, Hardened Runtime, and 30s runtime smoke"
fi
