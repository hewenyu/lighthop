#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out=build/mobile-android/network-test
mkdir -p "$out"
javac --release 17 -d "$out" \
  mobile/android/src/main/java/dev/lighthop/mobile/AndroidNetBridge.java \
  mobile/android/src/main/java/dev/lighthop/mobile/VideoTouchState.java \
  mobile/android/src/test/java/dev/lighthop/mobile/AndroidNetBridgeTest.java \
  mobile/android/src/test/java/dev/lighthop/mobile/VideoTouchStateTest.java
java -cp "$out" dev.lighthop.mobile.AndroidNetBridgeTest
java -cp "$out" dev.lighthop.mobile.VideoTouchStateTest
