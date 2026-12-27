#!/usr/bin/env bash
set -euo pipefail

archive="${1:-build/macos/Lighthop.zip}"
if [[ ! -f "$archive" ]]; then
  echo "macOS package archive not found: $archive" >&2
  exit 1
fi

sandbox="$(mktemp -d)"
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
  rm -rf "$sandbox"
}
trap cleanup EXIT

ditto -x -k "$archive" "$sandbox"
app="$sandbox/Lighthop.app"
if [[ ! -d "$app" ]]; then
  echo "Missing Lighthop.app in archive" >&2
  exit 1
fi

codesign --verify --deep --strict "$app"

for exe in Lighthop lighthop-ui lighthop_ipc_daemon; do
  if [[ ! -x "$app/Contents/MacOS/$exe" ]]; then
    echo "Missing executable: Contents/MacOS/$exe" >&2
    exit 1
  fi
done

for notice in LICENSE licenses/libsodium.txt licenses/opus.txt licenses/nsh.txt; do
  if [[ ! -s "$app/Contents/Resources/$notice" ]]; then
    echo "Missing or empty package file: Contents/Resources/$notice" >&2
    exit 1
  fi
done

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
    if (!msg.result || msg.result.abiVersion !== 1 || msg.result.coreVersion !== "0.1.0") {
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
' "$endpoint_file"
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

echo "macOS package: launched UI and core, survived the diagnostic timeout and cleaned up on exit"
