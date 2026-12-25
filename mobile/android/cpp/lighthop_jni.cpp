#include "lighthop_core.h"

#include <android/log.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include <jni.h>
#include <media/NdkMediaCodec.h>
#include <media/NdkMediaFormat.h>

#include <cstdint>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>

namespace {

struct AndroidCoreHost {
    std::mutex mu;
    lh_engine_t* engine = nullptr;
    lh_handle_t session = LH_INVALID_HANDLE;
    ANativeWindow* window = nullptr;
    AMediaCodec* codec = nullptr;
    std::string endpoint_file;
};

std::string read_text_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) return {};
    std::stringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

void release_decoder_locked(AndroidCoreHost* host) {
    if (host->codec != nullptr) {
        AMediaCodec_stop(host->codec);
        AMediaCodec_delete(host->codec);
        host->codec = nullptr;
    }
    if (host->window != nullptr) {
        ANativeWindow_release(host->window);
        host->window = nullptr;
    }
}

std::string jstring_to_utf8(JNIEnv* env, jstring value) {
    if (value == nullptr) return {};
    const char* chars = env->GetStringUTFChars(value, nullptr);
    if (chars == nullptr) return {};
    std::string out(chars);
    env->ReleaseStringUTFChars(value, chars);
    return out;
}

}

extern "C" JNIEXPORT jlong JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeStartEngine(
    JNIEnv* env,
    jclass,
    jstring state_dir_j
) {
    const std::string state_dir = jstring_to_utf8(env, state_dir_j);
    auto* host = new AndroidCoreHost();
    host->endpoint_file = state_dir + "/ipc-endpoint.json";

    lh_engine_config_t cfg{};
    cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
    cfg.abi_version = LH_ABI_VERSION;
    if (lh_engine_create(&cfg, &host->engine) != LH_OK || host->engine == nullptr) {
        delete host;
        return 0;
    }

    std::uint16_t port = 0;
    if (lh_ipc_start(host->engine, host->endpoint_file.c_str(), &port) != LH_OK) {
        (void)lh_engine_destroy(host->engine);
        delete host;
        return 0;
    }
    return reinterpret_cast<jlong>(host);
}

extern "C" JNIEXPORT jstring JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeReadEndpointJson(
    JNIEnv* env,
    jclass,
    jlong handle
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (host == nullptr) return env->NewStringUTF("");
    const std::string json = read_text_file(host->endpoint_file);
    return env->NewStringUTF(json.c_str());
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeOnBackgrounded(
    JNIEnv*,
    jclass,
    jlong handle
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (host == nullptr) return;
    std::lock_guard<std::mutex> lock(host->mu);
    if (host->engine != nullptr && host->session != LH_INVALID_HANDLE) {
        (void)lh_session_emit_event(host->engine, host->session, 0x10FFu, 0u);
    }
    __android_log_print(ANDROID_LOG_INFO, "Lighthop", "backgrounded: input reset dispatched");
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeAttachVideoSurface(
    JNIEnv* env,
    jclass,
    jlong handle,
    jobject surface
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (host == nullptr || surface == nullptr) return;
    std::lock_guard<std::mutex> lock(host->mu);
    release_decoder_locked(host);
    host->window = ANativeWindow_fromSurface(env, surface);
    if (host->window == nullptr) return;
    host->codec = AMediaCodec_createDecoderByType("video/avc");
    if (host->codec == nullptr) return;
    AMediaFormat* fmt = AMediaFormat_new();
    AMediaFormat_setString(fmt, AMEDIAFORMAT_KEY_MIME, "video/avc");
    AMediaFormat_setInt32(fmt, AMEDIAFORMAT_KEY_WIDTH, 1280);
    AMediaFormat_setInt32(fmt, AMEDIAFORMAT_KEY_HEIGHT, 720);
    const media_status_t st = AMediaCodec_configure(host->codec, fmt, host->window, nullptr, 0);
    AMediaFormat_delete(fmt);
    if (st == AMEDIA_OK) {
        AMediaCodec_start(host->codec);
    } else {
        AMediaCodec_delete(host->codec);
        host->codec = nullptr;
    }
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeDetachVideoSurface(
    JNIEnv*,
    jclass,
    jlong handle
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (host == nullptr) return;
    std::lock_guard<std::mutex> lock(host->mu);
    release_decoder_locked(host);
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeStopEngine(
    JNIEnv*,
    jclass,
    jlong handle
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (host == nullptr) return;
    {
        std::lock_guard<std::mutex> lock(host->mu);
        release_decoder_locked(host);
    }
    if (host->engine != nullptr) {
        (void)lh_ipc_stop(host->engine);
        (void)lh_engine_destroy(host->engine);
        host->engine = nullptr;
    }
    delete host;
}
