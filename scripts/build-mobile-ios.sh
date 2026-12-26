#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${ROOT_DIR}/build/cache"
OUT_DIR="${ROOT_DIR}/build/mobile-ios"
CORE_BUILD="${OUT_DIR}/core"
APP_DIR="${OUT_DIR}/LighthopMobile.app"
XCF_EXTRACT="${CACHE_DIR}/nsh-embed-ios-v0.6.1"

NSH_VERSION="v0.6.1"
IOS_ZIP="${CACHE_DIR}/nsh-embed-ios-${NSH_VERSION}.zip"
IOS_URL="https://github.com/longbridge/nsh/releases/download/${NSH_VERSION}/nsh-embed-ios.zip"
IOS_SHA256="35df68e58cb05de5e802d4fb9bd92b9bace0b3cf5dc480b3a68c6ab5f103c478"

verify_sha256() {
  local file="$1"
  local expected="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    echo "${expected}  ${file}" | sha256sum -c -
  else
    echo "${expected}  ${file}" | shasum -a 256 -c -
  fi
}

mkdir -p "${CACHE_DIR}" "${OUT_DIR}" "${APP_DIR}"

if [ ! -f "${IOS_ZIP}" ]; then
  curl -fSL -o "${IOS_ZIP}" "${IOS_URL}"
fi
verify_sha256 "${IOS_ZIP}" "${IOS_SHA256}"

if [ ! -d "${XCF_EXTRACT}/nsh-embed-ios/NativeShell.xcframework" ]; then
  mkdir -p "${XCF_EXTRACT}"
  unzip -o -q "${IOS_ZIP}" "nsh-embed-ios/NativeShell.xcframework/*" -d "${XCF_EXTRACT}"
fi

SIM_FW_DIR="${XCF_EXTRACT}/nsh-embed-ios/NativeShell.xcframework/ios-arm64-simulator"
if [ ! -d "${SIM_FW_DIR}/NativeShell.framework" ]; then
  echo "NativeShell.framework simulator slice not found at ${SIM_FW_DIR}" >&2
  exit 1
fi

cmake -S "${ROOT_DIR}/core" -B "${CORE_BUILD}" -G "Unix Makefiles" \
  -DCMAKE_SYSTEM_NAME=iOS \
  -DCMAKE_OSX_SYSROOT=iphonesimulator \
  -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0 \
  -DCMAKE_C_FLAGS="-target arm64-apple-ios15.0-simulator" \
  -DCMAKE_CXX_FLAGS="-target arm64-apple-ios15.0-simulator" \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
  -DCMAKE_BUILD_TYPE=Release \
  -DLIGHTHOP_CONTROLLER_ONLY=ON
cmake --build "${CORE_BUILD}" --target lighthop_core --config Release -j

CORE_LIB="$(find "${CORE_BUILD}" -name "liblighthop_core.a" | head -n 1)"
OPUS_LIB="$(find "${CORE_BUILD}" -name "libopus.a" | head -n 1)"
SODIUM_LIB="$(find "${CORE_BUILD}" -name "liblighthop_sodium.a" | head -n 1)"
if [ -z "${CORE_LIB}" ] || [ -z "${OPUS_LIB}" ] || [ -z "${SODIUM_LIB}" ]; then
  echo "Missing static libs: CORE=${CORE_LIB} OPUS=${OPUS_LIB} SODIUM=${SODIUM_LIB}" >&2
  exit 1
fi

export PATH="${HOME}/.local/bin:${PATH}"
rm -rf "${APP_DIR}/nsh"
(cd "${ROOT_DIR}/app" && nsh build --release --out "${APP_DIR}/nsh")
cp "${ROOT_DIR}/mobile/ios/Info.plist" "${APP_DIR}/Info.plist"

SDK_PATH="$(xcrun --sdk iphonesimulator --show-sdk-path)"
xcrun --sdk iphonesimulator clang++ -std=c++20 -fobjc-arc -O2 \
  -target arm64-apple-ios15.0-simulator \
  -isysroot "${SDK_PATH}" \
  -I "${ROOT_DIR}/core/include" \
  -I "${ROOT_DIR}/mobile/ios/Bridge" \
  -c "${ROOT_DIR}/mobile/ios/Bridge/LighthopCoreBridge.mm" \
  -o "${OUT_DIR}/LighthopCoreBridge.o"

xcrun --sdk iphonesimulator swiftc \
  -target arm64-apple-ios15.0-simulator \
  -sdk "${SDK_PATH}" \
  -O \
  -import-objc-header "${ROOT_DIR}/mobile/ios/Bridge/LighthopCoreBridge.h" \
  -F "${SIM_FW_DIR}" \
  -framework NativeShell \
  "${ROOT_DIR}/mobile/ios/Sources/LighthopVideoComponent.swift" \
  "${ROOT_DIR}/mobile/ios/Sources/LighthopViewController.swift" \
  "${ROOT_DIR}/mobile/ios/Sources/main.swift" \
  "${OUT_DIR}/LighthopCoreBridge.o" \
  "${CORE_LIB}" \
  "${OPUS_LIB}" \
  "${SODIUM_LIB}" \
  -lc++ -lresolv -lz \
  -framework UIKit \
  -framework Foundation \
  -framework CoreFoundation \
  -framework Security \
  -framework QuartzCore \
  -framework Metal \
  -framework VideoToolbox \
  -framework CoreMedia \
  -framework CoreVideo \
  -framework AVFoundation \
  -framework AudioToolbox \
  -framework WebKit \
  -framework AuthenticationServices \
  -framework IOSurface \
  -framework ImageIO \
  -framework CoreText \
  -framework CoreGraphics \
  -framework UniformTypeIdentifiers \
  -framework PhotosUI \
  -framework LinkPresentation \
  -o "${APP_DIR}/LighthopMobile"

codesign --force --sign - "${APP_DIR}"
echo "Built and signed iOS Simulator controller-only app: ${APP_DIR}"
