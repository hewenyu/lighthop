#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${ROOT_DIR}/build/cache"
OUT_DIR="${ROOT_DIR}/build/mobile-android"
ABI="${ANDROID_ABI:-arm64-v8a}"
case "${ABI}" in
  arm64-v8a) ;;
  x86_64) OUT_DIR="${OUT_DIR}/x86_64" ;;
  *) echo "Unsupported ANDROID_ABI: ${ABI} (use arm64-v8a or x86_64)" >&2; exit 2 ;;
esac
CMAKE_DIR="${OUT_DIR}/cmake-${ABI}"
AAR_DIR="${OUT_DIR}/nsh-aar"
ASSETS_DIR="${OUT_DIR}/assets"
GEN_DIR="${OUT_DIR}/gen"
CLASSES_DIR="${OUT_DIR}/classes"

NSH_VERSION="v0.6.1"
ANDROID_ZIP="${CACHE_DIR}/nsh-embed-android-${NSH_VERSION}.zip"
ANDROID_URL="https://github.com/longbridge/nsh/releases/download/${NSH_VERSION}/nsh-embed-android.zip"
ANDROID_SHA256="6da8dfd064e94c033935aed35b643e55581fadeb546000b2a5af18f6ec85701e"

verify_sha256() {
  local file="$1"
  local expected="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    echo "${expected}  ${file}" | sha256sum -c -
  else
    echo "${expected}  ${file}" | shasum -a 256 -c -
  fi
}

mkdir -p "${CACHE_DIR}" "${OUT_DIR}" "${AAR_DIR}" "${ASSETS_DIR}/nsh" "${GEN_DIR}" "${CLASSES_DIR}"

if [ ! -f "${ANDROID_ZIP}" ] || ! verify_sha256 "${ANDROID_ZIP}" "${ANDROID_SHA256}"; then
  archive="$(mktemp "${ANDROID_ZIP}.XXXXXX")"
  trap 'rm -f "$archive"' EXIT
  curl --retry 3 -fSL -o "${archive}" "${ANDROID_URL}"
  verify_sha256 "${archive}" "${ANDROID_SHA256}"
  mv "${archive}" "${ANDROID_ZIP}"
fi

unzip -p "${ANDROID_ZIP}" "nsh-embed-android/nsh.aar" > "${AAR_DIR}/nsh.aar"
unzip -o -q "${AAR_DIR}/nsh.aar" classes.jar "jni/${ABI}/libnsh.so" -d "${AAR_DIR}"

SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/opt/android-sdk}}"
if [ ! -d "${SDK_DIR}" ]; then
  echo "Android SDK not found at ${SDK_DIR}" >&2
  exit 1
fi

NDK_DIR="${ANDROID_NDK_HOME:-${SDK_DIR}/ndk/27.2.12479018}"
if [ ! -d "${NDK_DIR}" ]; then
  NDK_DIR="$(ls -d "${SDK_DIR}"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
fi
if [ -z "${NDK_DIR}" ] || [ ! -f "${NDK_DIR}/build/cmake/android.toolchain.cmake" ]; then
  echo "Android NDK not found under ${SDK_DIR}/ndk" >&2
  exit 1
fi

PLATFORM_JAR="$(find "${SDK_DIR}/platforms" -name android.jar -path '*/android-[0-9]*/android.jar' | sort -V | tail -n 1)"
if [ -z "${PLATFORM_JAR}" ]; then
  echo "android.jar not found under ${SDK_DIR}/platforms" >&2
  exit 1
fi

BT_DIR="$(find "${SDK_DIR}/build-tools" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*' | sort -V | tail -n 1)"
BT_VERSION="${BT_DIR##*/}"
if [[ ! -x "${BT_DIR}/aapt2" || ! "${BT_VERSION}" =~ ^[0-9]+\. || "${BT_VERSION%%.*}" -lt 35 ]]; then
  echo "Android build-tools 35+ required for 16 KiB zip alignment" >&2
  exit 1
fi

cmake -S "${ROOT_DIR}/mobile/android/cpp" -B "${CMAKE_DIR}" \
  -DCMAKE_TOOLCHAIN_FILE="${NDK_DIR}/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI="${ABI}" \
  -DANDROID_PLATFORM=android-26 \
  -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=Release \
  -DLIGHTHOP_CONTROLLER_ONLY=ON
cmake --build "${CMAKE_DIR}" --config Release --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}"

export PATH="${HOME}/.local/bin:${PATH}"
rm -rf "${ASSETS_DIR:?}/nsh"
(cd "${ROOT_DIR}/app" && nsh build --release --out "${ASSETS_DIR}/nsh")
rm -f "${ASSETS_DIR}/nsh/bundle.js" "${ASSETS_DIR}/nsh/bundle.js.map"
cmake --install "${CMAKE_DIR}" --component client_notices --prefix "${ASSETS_DIR}"
cp "${NDK_DIR}/NOTICE" "${ASSETS_DIR}/licenses/android-ndk.txt"
cp "${NDK_DIR}/NOTICE.toolchain" "${ASSETS_DIR}/licenses/android-toolchain.txt"

rm -rf "${CLASSES_DIR:?}"/* "${GEN_DIR:?}"/*
"${BT_DIR}/aapt2" compile --dir "${ROOT_DIR}/mobile/android/res" -o "${OUT_DIR}/res.zip"
"${BT_DIR}/aapt2" link \
  -o "${OUT_DIR}/base.apk" \
  -I "${PLATFORM_JAR}" \
  --manifest "${ROOT_DIR}/mobile/android/AndroidManifest.xml" \
  -A "${ASSETS_DIR}" \
  --java "${GEN_DIR}" \
  "${OUT_DIR}/res.zip"

sources=()
while IFS= read -r -d '' source; do
  sources+=("$source")
done < <(find "${GEN_DIR}" "${ROOT_DIR}/mobile/android/src/main/java" -name "*.java" -print0)
javac --release 17 -encoding UTF-8 -classpath "${PLATFORM_JAR}:${AAR_DIR}/classes.jar" -d "${CLASSES_DIR}" "${sources[@]}"
jar cf "${OUT_DIR}/app-classes.jar" -C "${CLASSES_DIR}" .

"${BT_DIR}/d8" --min-api 26 --lib "${PLATFORM_JAR}" --output "${OUT_DIR}" "${OUT_DIR}/app-classes.jar" "${AAR_DIR}/classes.jar"

STAGE_DIR="${OUT_DIR}/apk-stage"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/lib/${ABI}"
cp "${OUT_DIR}/classes.dex" "${STAGE_DIR}/classes.dex"
cp "${AAR_DIR}/jni/${ABI}/libnsh.so" "${STAGE_DIR}/lib/${ABI}/"
cmake --install "${CMAKE_DIR}" --component apk --prefix "${STAGE_DIR}" --strip

cp "${OUT_DIR}/base.apk" "${OUT_DIR}/unaligned.apk"
(cd "${STAGE_DIR}" && zip -q -0 "${OUT_DIR}/unaligned.apk" classes.dex lib/"${ABI}"/*.so)

"${BT_DIR}/zipalign" -f -P 16 4 "${OUT_DIR}/unaligned.apk" "${OUT_DIR}/aligned.apk"

KEYSTORE="${OUT_DIR}/debug.keystore"
if [ ! -f "${KEYSTORE}" ]; then
  keytool -genkeypair -v -keystore "${KEYSTORE}" -storepass android -alias androiddebugkey \
    -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Lighthop Debug,O=Lighthop,C=US" >/dev/null 2>&1
fi

FINAL_APK="${OUT_DIR}/lighthop-mobile-debug.apk"
"${BT_DIR}/apksigner" sign --ks "${KEYSTORE}" --ks-pass pass:android --key-pass pass:android \
  --out "${FINAL_APK}" "${OUT_DIR}/aligned.apk"
"${BT_DIR}/apksigner" verify "${FINAL_APK}"
"${BT_DIR}/zipalign" -c -P 16 4 "${FINAL_APK}"
echo "Built and verified Android controller-only APK: ${FINAL_APK}"
