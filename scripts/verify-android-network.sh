#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out=build/mobile-android/network-test
mkdir -p "$out"
javac --release 17 -d "$out" \
  mobile/android/src/main/java/dev/lighthop/mobile/AndroidNetBridge.java \
  mobile/android/src/test/java/dev/lighthop/mobile/AndroidNetBridgeTest.java
java -cp "$out" dev.lighthop.mobile.AndroidNetBridgeTest
