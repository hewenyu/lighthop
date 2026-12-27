#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${ROOT_DIR}/build/cache"
OUT_DIR="${ROOT_DIR}/build/mobile-android"
EXPECTED_PACKAGE="dev.lighthop.mobile"
SIGN_MODE="${ANDROID_SIGN_MODE:-debug}"
ABI="${ANDROID_ABI:-arm64-v8a}"

CLEANUP_PATHS=()
cleanup_temp_paths() {
  local p
  for p in "${CLEANUP_PATHS[@]:-}"; do
    if [ -n "${p}" ] && [ -e "${p}" ]; then
      rm -rf "${p}"
    fi
  done
}
trap cleanup_temp_paths EXIT INT TERM

decode_base64() {
  if base64 --decode </dev/null >/dev/null 2>&1; then
    base64 --decode
  elif base64 -d </dev/null >/dev/null 2>&1; then
    base64 -d
  else
    base64 -D
  fi
}

resolve_android_version() {
  local mode="$1"
  local raw_tag="${2:-}"
  local semver_re='^v([0-9]+)\.([0-9]+)\.([0-9]+)(-([0-9A-Za-z.-]+))?$'

  if [ -z "${raw_tag}" ] && command -v git >/dev/null 2>&1; then
    raw_tag="$(git -C "${ROOT_DIR}" describe --tags --exact-match HEAD 2>/dev/null || true)"
  fi

  if [[ "${raw_tag}" =~ ${semver_re} ]]; then
    :
  elif [ "${mode}" = "debug" ]; then
    raw_tag="v0.1.0"
  else
    echo "Release Android APK requires a valid semver Git tag in RELEASE_TAG (vMAJOR.MINOR.PATCH), got: ${raw_tag:-<empty>}" >&2
    exit 1
  fi

  if [[ ! "${raw_tag}" =~ ${semver_re} ]]; then
    echo "Invalid Android version tag: ${raw_tag}" >&2
    exit 1
  fi

  local major=$((10#${BASH_REMATCH[1]}))
  local minor=$((10#${BASH_REMATCH[2]}))
  local patch=$((10#${BASH_REMATCH[3]}))
  local prerelease="${BASH_REMATCH[5]:-}"

  if [ "${major}" -gt 200 ] || [ "${minor}" -gt 99 ] || [ "${patch}" -gt 999 ]; then
    echo "Semver components out of Android versionCode bounds (major<=200, minor<=99, patch<=999): ${raw_tag}" >&2
    exit 1
  fi

  local stage=99
  if [ -n "${prerelease}" ]; then
    local pre_lower pre_num=1 clamped
    pre_lower="$(printf '%s' "${prerelease}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${pre_lower}" =~ ([0-9]+) ]]; then
      pre_num=$((10#${BASH_REMATCH[1]}))
    fi
    case "${pre_lower}" in
      alpha*)
        clamped="${pre_num}"
        [ "${clamped}" -lt 1 ] && clamped=1
        [ "${clamped}" -gt 19 ] && clamped=19
        stage=$((10 + clamped))
        ;;
      beta*)
        clamped="${pre_num}"
        [ "${clamped}" -lt 1 ] && clamped=1
        [ "${clamped}" -gt 29 ] && clamped=29
        stage=$((30 + clamped))
        ;;
      rc*)
        clamped="${pre_num}"
        [ "${clamped}" -lt 1 ] && clamped=1
        [ "${clamped}" -gt 38 ] && clamped=38
        stage=$((60 + clamped))
        ;;
      *)
        clamped="${pre_num}"
        [ "${clamped}" -lt 1 ] && clamped=1
        [ "${clamped}" -gt 9 ] && clamped=9
        stage="${clamped}"
        ;;
    esac
  fi

  VERSION_NAME="${raw_tag#v}"
  VERSION_CODE="$((major * 10000000 + minor * 100000 + patch * 100 + stage))"
}

if [ "${1:-}" = "--print-version" ]; then
  if [ "$#" -ge 2 ]; then
    resolve_android_version "release" "$2"
  else
    resolve_android_version "${SIGN_MODE}" "${RELEASE_TAG:-}"
  fi
  echo "versionName=${VERSION_NAME} versionCode=${VERSION_CODE}"
  exit 0
fi

case "${SIGN_MODE}" in
  debug|unsigned|sign-only|release) ;;
  *) echo "Unsupported ANDROID_SIGN_MODE: ${SIGN_MODE} (use debug, unsigned, sign-only, or release)" >&2; exit 2 ;;
esac

case "${ABI}" in
  arm64-v8a) ;;
  x86_64) OUT_DIR="${OUT_DIR}/x86_64" ;;
  *) echo "Unsupported ANDROID_ABI: ${ABI} (use arm64-v8a or x86_64)" >&2; exit 2 ;;
esac

resolve_android_version "${SIGN_MODE}" "${RELEASE_TAG:-}"

SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/opt/android-sdk}}"
if [ ! -d "${SDK_DIR}" ]; then
  echo "Android SDK not found at ${SDK_DIR}" >&2
  exit 1
fi

BT_DIR="$(find "${SDK_DIR}/build-tools" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*' | sort -V | tail -n 1)"
BT_VERSION="${BT_DIR##*/}"
if [[ ! -x "${BT_DIR}/aapt2" || ! "${BT_VERSION}" =~ ^[0-9]+\. || "${BT_VERSION%%.*}" -lt 35 ]]; then
  echo "Android build-tools 35+ required for 16 KiB zip alignment" >&2
  exit 1
fi

verify_apk_metadata() {
  local apk="$1"
  local badging pkg_line
  if ! badging="$("${BT_DIR}/aapt2" dump badging "${apk}" 2>/dev/null)"; then
    badging="$("${BT_DIR}/aapt" dump badging "${apk}")"
  fi
  pkg_line="$(printf '%s\n' "${badging}" | grep -m1 '^package:' || true)"
  if [[ "${pkg_line}" != *"name='${EXPECTED_PACKAGE}'"* ]] || \
     [[ "${pkg_line}" != *"versionCode='${VERSION_CODE}'"* ]] || \
     [[ "${pkg_line}" != *"versionName='${VERSION_NAME}'"* ]]; then
    rm -f "${apk}"
    echo "APK metadata mismatch: got [${pkg_line}], want name='${EXPECTED_PACKAGE}' versionCode='${VERSION_CODE}' versionName='${VERSION_NAME}'" >&2
    exit 1
  fi
  echo "Verified APK metadata: ${pkg_line}"
}

sign_release_apk() {
  local aligned_apk="${OUT_DIR}/aligned.apk"
  local final_apk="${OUT_DIR}/lighthop-mobile-release.apk"

  rm -f "${final_apk}" "${OUT_DIR}/lighthop-mobile-debug.apk"

  if [ ! -s "${aligned_apk}" ]; then
    echo "Aligned unsigned APK not found: ${aligned_apk}" >&2
    exit 1
  fi

  local missing=()
  [ -n "${ANDROID_KEYSTORE_BASE64:-}" ] || missing+=("ANDROID_KEYSTORE_BASE64")
  [ -n "${ANDROID_KEYSTORE_PASSWORD:-}" ] || missing+=("ANDROID_KEYSTORE_PASSWORD")
  [ -n "${ANDROID_KEY_PASSWORD:-}" ] || missing+=("ANDROID_KEY_PASSWORD")
  [ -n "${ANDROID_KEY_ALIAS:-}" ] || missing+=("ANDROID_KEY_ALIAS")
  [ -n "${ANDROID_CERT_SHA256:-}" ] || missing+=("ANDROID_CERT_SHA256")
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "Missing required Android release signing environment variable(s): ${missing[*]}" >&2
    exit 1
  fi

  local expected_sha256
  expected_sha256="$(printf '%s' "${ANDROID_CERT_SHA256}" | tr -d '[:space:]:' | tr '[:upper:]' '[:lower:]')"
  if [[ ! "${expected_sha256}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ANDROID_CERT_SHA256 must be a 64-character hex SHA-256 digest" >&2
    exit 1
  fi

  local ks_dir ks_file
  ks_dir="$(mktemp -d "${TMPDIR:-/tmp}/lighthop-android-ks.XXXXXX")"
  chmod 700 "${ks_dir}"
  CLEANUP_PATHS+=("${ks_dir}")
  ks_file="${ks_dir}/release.p12"

  if ! printf '%s' "${ANDROID_KEYSTORE_BASE64}" | tr -d '[:space:]' | decode_base64 > "${ks_file}"; then
    rm -rf "${ks_dir}"
    echo "Failed to base64-decode ANDROID_KEYSTORE_BASE64" >&2
    exit 1
  fi
  chmod 600 "${ks_file}"
  if [ ! -s "${ks_file}" ]; then
    rm -rf "${ks_dir}"
    echo "Decoded Android keystore is empty" >&2
    exit 1
  fi

  "${BT_DIR}/apksigner" sign \
    --ks "${ks_file}" \
    --ks-type PKCS12 \
    --ks-key-alias "${ANDROID_KEY_ALIAS}" \
    --ks-pass env:ANDROID_KEYSTORE_PASSWORD \
    --key-pass env:ANDROID_KEY_PASSWORD \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "${final_apk}" \
    "${aligned_apk}"

  rm -rf "${ks_dir}"

  local verify_out
  if ! verify_out="$("${BT_DIR}/apksigner" verify --verbose --print-certs "${final_apk}")"; then
    rm -f "${final_apk}"
    echo "apksigner verify failed on ${final_apk}" >&2
    exit 1
  fi
  printf '%s\n' "${verify_out}"

  if ! printf '%s\n' "${verify_out}" | grep -Fq "Verified using v2 scheme (APK Signature Scheme v2): true"; then
    rm -f "${final_apk}"
    echo "APK Signature Scheme v2 verification failed" >&2
    exit 1
  fi
  if ! printf '%s\n' "${verify_out}" | grep -Fq "Verified using v3 scheme (APK Signature Scheme v3): true"; then
    rm -f "${final_apk}"
    echo "APK Signature Scheme v3 verification failed" >&2
    exit 1
  fi

  local sha_lines signer_count actual_sha256
  sha_lines="$(printf '%s\n' "${verify_out}" | grep -E '^Signer #[0-9]+ certificate SHA-256 digest:' || true)"
  signer_count="$(printf '%s\n' "${sha_lines}" | grep -c '^Signer #' || true)"
  if [ "${signer_count}" -ne 1 ]; then
    rm -f "${final_apk}"
    echo "Expected exactly 1 APK signer certificate, found ${signer_count}" >&2
    exit 1
  fi
  actual_sha256="$(printf '%s\n' "${sha_lines}" | sed -E 's/^Signer #[0-9]+ certificate SHA-256 digest:[[:space:]]*//' | tr -d '[:space:]:' | tr '[:upper:]' '[:lower:]')"
  if [ "${actual_sha256}" != "${expected_sha256}" ]; then
    rm -f "${final_apk}"
    echo "APK signer certificate SHA-256 mismatch: got ${actual_sha256}, want ${expected_sha256}" >&2
    exit 1
  fi

  "${BT_DIR}/zipalign" -c -P 16 4 "${final_apk}"
  verify_apk_metadata "${final_apk}"
  echo "Signed and verified release Android controller-only APK: ${final_apk} (cert SHA-256: ${actual_sha256})"
}

if [ "${SIGN_MODE}" = "sign-only" ]; then
  sign_release_apk
  exit 0
fi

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
rm -f "${OUT_DIR}/lighthop-mobile-release.apk" "${OUT_DIR}/lighthop-mobile-debug.apk" "${OUT_DIR}/aligned.apk"

if [ ! -f "${ANDROID_ZIP}" ] || ! verify_sha256 "${ANDROID_ZIP}" "${ANDROID_SHA256}"; then
  archive="$(mktemp "${ANDROID_ZIP}.XXXXXX")"
  CLEANUP_PATHS+=("${archive}")
  curl --retry 3 -fSL -o "${archive}" "${ANDROID_URL}"
  verify_sha256 "${archive}" "${ANDROID_SHA256}"
  mv "${archive}" "${ANDROID_ZIP}"
fi

unzip -p "${ANDROID_ZIP}" "nsh-embed-android/nsh.aar" > "${AAR_DIR}/nsh.aar"
unzip -o -q "${AAR_DIR}/nsh.aar" classes.jar "jni/${ABI}/libnsh.so" -d "${AAR_DIR}"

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
  --replace-version \
  --version-code "${VERSION_CODE}" \
  --version-name "${VERSION_NAME}" \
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

if [ "${SIGN_MODE}" = "unsigned" ]; then
  "${BT_DIR}/zipalign" -c -P 16 4 "${OUT_DIR}/aligned.apk"
  verify_apk_metadata "${OUT_DIR}/aligned.apk"
  echo "Built unsigned aligned Android controller-only APK: ${OUT_DIR}/aligned.apk"
  exit 0
fi

if [ "${SIGN_MODE}" = "release" ]; then
  sign_release_apk
  exit 0
fi

KEYSTORE="${OUT_DIR}/debug.keystore"
if [ ! -f "${KEYSTORE}" ]; then
  keytool -genkeypair -v -keystore "${KEYSTORE}" -storepass android -alias androiddebugkey \
    -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Lighthop Debug,O=Lighthop,C=US" >/dev/null 2>&1
fi

FINAL_APK="${OUT_DIR}/lighthop-mobile-debug.apk"
"${BT_DIR}/apksigner" sign \
  --ks "${KEYSTORE}" \
  --ks-pass pass:android \
  --key-pass pass:android \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "${FINAL_APK}" \
  "${OUT_DIR}/aligned.apk"
"${BT_DIR}/apksigner" verify --verbose "${FINAL_APK}"
"${BT_DIR}/zipalign" -c -P 16 4 "${FINAL_APK}"
verify_apk_metadata "${FINAL_APK}"
echo "Built and verified Android controller-only APK: ${FINAL_APK}"
