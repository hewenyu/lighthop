#include "lighthop/http_ws.hpp"
#include "lighthop/keystore.hpp"
#include "lighthop_core.h"
#include "video_decoder.hpp"

#include <android/log.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include <jni.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace {

JavaVM* g_jvm = nullptr;
jclass g_keystore_cls = nullptr;
jclass g_net_cls = nullptr;
jmethodID g_wrap_key = nullptr;
jmethodID g_unwrap_key = nullptr;
jmethodID g_http_req = nullptr;
jmethodID g_ws_connect = nullptr;
jmethodID g_ws_send = nullptr;
jmethodID g_ws_recv = nullptr;
jmethodID g_ws_close = nullptr;
jmethodID g_ws_is_open = nullptr;

struct ThreadJniAttachment {
    JavaVM* vm = nullptr;
    JNIEnv* env = nullptr;
    bool attached = false;

    ~ThreadJniAttachment() noexcept {
        if (attached && vm != nullptr) {
            vm->DetachCurrentThread();
        }
    }
};

class ScopedJniEnv {
public:
    ScopedJniEnv() noexcept {
        if (g_jvm == nullptr) return;
        thread_local ThreadJniAttachment tls;
        if (tls.vm != g_jvm) {
            tls.vm = g_jvm;
            tls.env = nullptr;
            tls.attached = false;
        }
        if (tls.env != nullptr) {
            env_ = tls.env;
            return;
        }
        const jint st = g_jvm->GetEnv(reinterpret_cast<void**>(&env_), JNI_VERSION_1_6);
        if (st == JNI_EDETACHED) {
            if (g_jvm->AttachCurrentThread(&env_, nullptr) == JNI_OK) {
                tls.env = env_;
                tls.attached = true;
            } else {
                env_ = nullptr;
            }
        } else if (st == JNI_OK) {
            tls.env = env_;
        } else {
            env_ = nullptr;
        }
    }

    ScopedJniEnv(const ScopedJniEnv&) = delete;
    ScopedJniEnv& operator=(const ScopedJniEnv&) = delete;

    JNIEnv* get() const noexcept { return env_; }

private:
    JNIEnv* env_ = nullptr;
};

void clear_jni_exception(JNIEnv* env) noexcept {
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
}

jobjectArray make_header_pairs(JNIEnv* env, const std::map<std::string, std::string>& headers) {
    jclass str_cls = env->FindClass("java/lang/String");
    if (str_cls == nullptr) return nullptr;
    const jsize count = static_cast<jsize>(headers.size() * 2u);
    jobjectArray arr = env->NewObjectArray(count, str_cls, nullptr);
    env->DeleteLocalRef(str_cls);
    if (arr == nullptr) return nullptr;
    jsize idx = 0;
    for (const auto& [k, v] : headers) {
        jstring jk = env->NewStringUTF(k.c_str());
        jstring jv = env->NewStringUTF(v.c_str());
        env->SetObjectArrayElement(arr, idx++, jk);
        env->SetObjectArrayElement(arr, idx++, jv);
        if (jk != nullptr) env->DeleteLocalRef(jk);
        if (jv != nullptr) env->DeleteLocalRef(jv);
    }
    return arr;
}

jbyteArray make_byte_array(JNIEnv* env, const std::uint8_t* data, std::size_t len) {
    jbyteArray arr = env->NewByteArray(static_cast<jsize>(len));
    if (arr != nullptr && len > 0u) {
        env->SetByteArrayRegion(arr, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(data));
    }
    return arr;
}

bool android_wrap_master_key(std::span<const std::uint8_t> raw, std::vector<std::uint8_t>& wrapped_out) {
    wrapped_out.clear();
    ScopedJniEnv jni;
    JNIEnv* env = jni.get();
    if (env == nullptr || g_keystore_cls == nullptr || g_wrap_key == nullptr) return false;
    jbyteArray in = make_byte_array(env, raw.data(), raw.size());
    if (in == nullptr) return false;
    auto* out = static_cast<jbyteArray>(env->CallStaticObjectMethod(g_keystore_cls, g_wrap_key, in));
    env->DeleteLocalRef(in);
    clear_jni_exception(env);
    if (out == nullptr) return false;
    const jsize n = env->GetArrayLength(out);
    if (n > 0) {
        wrapped_out.resize(static_cast<std::size_t>(n));
        env->GetByteArrayRegion(out, 0, n, reinterpret_cast<jbyte*>(wrapped_out.data()));
    }
    env->DeleteLocalRef(out);
    return !wrapped_out.empty();
}

bool android_unwrap_master_key(std::span<const std::uint8_t> wrapped, std::vector<std::uint8_t>& raw_out) {
    raw_out.clear();
    ScopedJniEnv jni;
    JNIEnv* env = jni.get();
    if (env == nullptr || g_keystore_cls == nullptr || g_unwrap_key == nullptr) return false;
    jbyteArray in = make_byte_array(env, wrapped.data(), wrapped.size());
    if (in == nullptr) return false;
    auto* out = static_cast<jbyteArray>(env->CallStaticObjectMethod(g_keystore_cls, g_unwrap_key, in));
    env->DeleteLocalRef(in);
    clear_jni_exception(env);
    if (out == nullptr) return false;
    const jsize n = env->GetArrayLength(out);
    if (n > 0) {
        raw_out.resize(static_cast<std::size_t>(n));
        env->GetByteArrayRegion(out, 0, n, reinterpret_cast<jbyte*>(raw_out.data()));
    }
    env->DeleteLocalRef(out);
    return !raw_out.empty();
}

class JniHttpClient final : public lighthop::net::IHttpClient {
public:
    lh_error_t request(
        std::string_view method,
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        std::string_view body,
        const lighthop::net::TlsOptions& tls,
        lighthop::net::HttpResponse& out
    ) override {
        out = {};
        ScopedJniEnv jni;
        JNIEnv* env = jni.get();
        if (env == nullptr || g_net_cls == nullptr || g_http_req == nullptr) return LH_ERR_IO;

        std::string m_str(method);
        std::string u_str(url);
        jstring jmethod = env->NewStringUTF(m_str.c_str());
        jstring jurl = env->NewStringUTF(u_str.c_str());
        jobjectArray jheaders = make_header_pairs(env, headers);
        jbyteArray jbody = make_byte_array(env, reinterpret_cast<const std::uint8_t*>(body.data()), body.size());
        jstring jca = env->NewStringUTF(tls.ca_cert_pem.c_str());

        auto* packed = static_cast<jbyteArray>(env->CallStaticObjectMethod(
            g_net_cls,
            g_http_req,
            jmethod,
            jurl,
            jheaders,
            jbody,
            jca,
            static_cast<jboolean>(tls.allow_insecure_http),
            static_cast<jint>(tls.timeout_ms > 0 ? tls.timeout_ms : 5000)));
        clear_jni_exception(env);

        if (jmethod != nullptr) env->DeleteLocalRef(jmethod);
        if (jurl != nullptr) env->DeleteLocalRef(jurl);
        if (jheaders != nullptr) env->DeleteLocalRef(jheaders);
        if (jbody != nullptr) env->DeleteLocalRef(jbody);
        if (jca != nullptr) env->DeleteLocalRef(jca);

        if (packed == nullptr) return LH_ERR_IO;
        const jsize n = env->GetArrayLength(packed);
        if (n < 4) {
            env->DeleteLocalRef(packed);
            return LH_ERR_IO;
        }
        std::vector<std::uint8_t> buf(static_cast<std::size_t>(n));
        env->GetByteArrayRegion(packed, 0, n, reinterpret_cast<jbyte*>(buf.data()));
        env->DeleteLocalRef(packed);

        const std::int32_t code = static_cast<std::int32_t>(
            (static_cast<std::uint32_t>(buf[0]) << 24)
            | (static_cast<std::uint32_t>(buf[1]) << 16)
            | (static_cast<std::uint32_t>(buf[2]) << 8)
            | static_cast<std::uint32_t>(buf[3]));
        if (code < 0) return static_cast<lh_error_t>(code);
        out.status = code;
        if (buf.size() > 4u) {
            out.body.assign(reinterpret_cast<const char*>(buf.data() + 4u), buf.size() - 4u);
        }
        return LH_OK;
    }
};

class JniWsClient final : public lighthop::net::IWsClient {
public:
    ~JniWsClient() override { close(); }

    lh_error_t connect(
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        const lighthop::net::TlsOptions& tls
    ) override {
        close();
        ScopedJniEnv jni;
        JNIEnv* env = jni.get();
        if (env == nullptr || g_net_cls == nullptr || g_ws_connect == nullptr) return LH_ERR_IO;

        std::string u_str(url);
        jstring jurl = env->NewStringUTF(u_str.c_str());
        jobjectArray jheaders = make_header_pairs(env, headers);
        jstring jca = env->NewStringUTF(tls.ca_cert_pem.c_str());
        const jlong res = env->CallStaticLongMethod(
            g_net_cls,
            g_ws_connect,
            jurl,
            jheaders,
            jca,
            static_cast<jboolean>(tls.allow_insecure_http),
            static_cast<jint>(tls.timeout_ms > 0 ? tls.timeout_ms : 5000));
        clear_jni_exception(env);
        if (jurl != nullptr) env->DeleteLocalRef(jurl);
        if (jheaders != nullptr) env->DeleteLocalRef(jheaders);
        if (jca != nullptr) env->DeleteLocalRef(jca);

        if (res <= 0) return static_cast<lh_error_t>(res == 0 ? LH_ERR_IO : res);
        conn_id_.store(static_cast<std::int64_t>(res));
        return LH_OK;
    }

    lh_error_t send_text(std::string_view text) override {
        return send_opcode(1, reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
    }

    lh_error_t send_binary(std::span<const std::uint8_t> data) override {
        return send_opcode(2, data.data(), data.size());
    }

    lh_error_t recv(lighthop::net::WsMessage& out, int timeout_ms) override {
        out = {};
        const std::int64_t id = conn_id_.load();
        if (id <= 0) return LH_ERR_IO;
        ScopedJniEnv jni;
        JNIEnv* env = jni.get();
        if (env == nullptr || g_net_cls == nullptr || g_ws_recv == nullptr) return LH_ERR_IO;

        auto* arr = static_cast<jbyteArray>(env->CallStaticObjectMethod(
            g_net_cls, g_ws_recv, static_cast<jlong>(id), static_cast<jint>(timeout_ms > 0 ? timeout_ms : 500)));
        clear_jni_exception(env);
        if (arr == nullptr) {
            conn_id_.store(0);
            return LH_ERR_IO;
        }
        const jsize n = env->GetArrayLength(arr);
        if (n == 0) {
            env->DeleteLocalRef(arr);
            return LH_ERR_TIMEOUT;
        }
        std::vector<std::uint8_t> raw(static_cast<std::size_t>(n));
        env->GetByteArrayRegion(arr, 0, n, reinterpret_cast<jbyte*>(raw.data()));
        env->DeleteLocalRef(arr);
        out.opcode = (raw[0] == 2u) ? lighthop::net::WsOpcode::Binary : lighthop::net::WsOpcode::Text;
        out.data.assign(raw.begin() + 1, raw.end());
        return LH_OK;
    }

    void close() noexcept override {
        const std::int64_t id = conn_id_.exchange(0);
        if (id <= 0) return;
        ScopedJniEnv jni;
        JNIEnv* env = jni.get();
        if (env == nullptr || g_net_cls == nullptr || g_ws_close == nullptr) return;
        env->CallStaticVoidMethod(g_net_cls, g_ws_close, static_cast<jlong>(id));
        clear_jni_exception(env);
    }

    bool is_open() const noexcept override {
        const std::int64_t id = conn_id_.load();
        if (id <= 0) return false;
        ScopedJniEnv jni;
        JNIEnv* env = jni.get();
        if (env == nullptr || g_net_cls == nullptr || g_ws_is_open == nullptr) return false;
        const jboolean ok = env->CallStaticBooleanMethod(g_net_cls, g_ws_is_open, static_cast<jlong>(id));
        clear_jni_exception(env);
        return ok == JNI_TRUE;
    }

private:
    lh_error_t send_opcode(int opcode, const std::uint8_t* data, std::size_t len) {
        const std::int64_t id = conn_id_.load();
        if (id <= 0) return LH_ERR_IO;
        ScopedJniEnv jni;
        JNIEnv* env = jni.get();
        if (env == nullptr || g_net_cls == nullptr || g_ws_send == nullptr) return LH_ERR_IO;
        jbyteArray jdata = make_byte_array(env, data, len);
        const jint rc = env->CallStaticIntMethod(
            g_net_cls, g_ws_send, static_cast<jlong>(id), static_cast<jint>(opcode), jdata);
        clear_jni_exception(env);
        if (jdata != nullptr) env->DeleteLocalRef(jdata);
        return static_cast<lh_error_t>(rc);
    }

    std::atomic<std::int64_t> conn_id_{0};
};

struct AndroidCoreHost {
    std::mutex mu;
    lh_engine_t* engine = nullptr;
    std::unique_ptr<lighthop::android::VideoDecoder> decoder;
    jobject video_view = nullptr;
    std::string endpoint_file;
};

std::string read_text_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) return {};
    std::stringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

void release_decoder_locked(JNIEnv* env, AndroidCoreHost* host) {
    if (host->decoder) {
        (void)lh_engine_set_video_sink(host->engine, nullptr, nullptr);
        host->decoder.reset();
    }
    if (host->video_view) {
        env->DeleteGlobalRef(host->video_view);
        host->video_view = nullptr;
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

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    g_jvm = vm;
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        return JNI_VERSION_1_6;
    }
    jclass ks_local = env->FindClass("dev/lighthop/mobile/KeystoreBridge");
    if (ks_local != nullptr) {
        g_keystore_cls = static_cast<jclass>(env->NewGlobalRef(ks_local));
        g_wrap_key = env->GetStaticMethodID(g_keystore_cls, "wrapMasterKey", "([B)[B");
        g_unwrap_key = env->GetStaticMethodID(g_keystore_cls, "unwrapMasterKey", "([B)[B");
        env->DeleteLocalRef(ks_local);
        if (g_wrap_key != nullptr && g_unwrap_key != nullptr) {
            lighthop::crypto::set_platform_master_key_wrapper(android_wrap_master_key, android_unwrap_master_key);
        }
    } else {
        clear_jni_exception(env);
    }

    jclass net_local = env->FindClass("dev/lighthop/mobile/AndroidNetBridge");
    if (net_local != nullptr) {
        g_net_cls = static_cast<jclass>(env->NewGlobalRef(net_local));
        g_http_req = env->GetStaticMethodID(
            g_net_cls, "httpRequest", "(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;[BLjava/lang/String;ZI)[B");
        g_ws_connect = env->GetStaticMethodID(
            g_net_cls, "wsConnect", "(Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;ZI)J");
        g_ws_send = env->GetStaticMethodID(g_net_cls, "wsSend", "(JI[B)I");
        g_ws_recv = env->GetStaticMethodID(g_net_cls, "wsRecv", "(JI)[B");
        g_ws_close = env->GetStaticMethodID(g_net_cls, "wsClose", "(J)V");
        g_ws_is_open = env->GetStaticMethodID(g_net_cls, "wsIsOpen", "(J)Z");
        env->DeleteLocalRef(net_local);
        if (g_http_req != nullptr && g_ws_connect != nullptr && g_ws_send != nullptr &&
            g_ws_recv != nullptr && g_ws_close != nullptr && g_ws_is_open != nullptr) {
            lighthop::net::set_platform_http_ws_factories(
                []() { return std::make_unique<JniHttpClient>(); },
                []() { return std::make_unique<JniWsClient>(); });
        }
    } else {
        clear_jni_exception(env);
    }
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT jlong JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeStartEngine(
    JNIEnv* env,
    jclass,
    jstring state_dir_j
) {
    const std::string state_dir = jstring_to_utf8(env, state_dir_j);
    if (!state_dir.empty()) {
        ::setenv("LIGHTHOP_STATE_DIR", state_dir.c_str(), 1);
    }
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
    (void)lh_engine_reset_input(host->engine);
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativePointer(
    JNIEnv*, jclass, jlong handle, jint action, jint x, jint y
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (!host) return;
    (void)lh_engine_send_pointer(host->engine, static_cast<std::uint32_t>(action), x, y);
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeAttachVideoSurface(
    JNIEnv* env, jclass, jlong handle, jobject surface, jobject component
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (!host || !surface || !component) return;
    std::lock_guard lock(host->mu);
    release_decoder_locked(env, host);
    auto* cls = env->GetObjectClass(component);
    if (!cls) return;
    const auto resized = env->GetMethodID(cls, "onVideoSize", "(II)V");
    env->DeleteLocalRef(cls);
    if (!resized) return;
    auto* window = ANativeWindow_fromSurface(env, surface);
    if (!window) return;
    host->video_view = env->NewGlobalRef(component);
    if (!host->video_view) {
        ANativeWindow_release(window);
        return;
    }
    using Decoder = lighthop::android::VideoDecoder;
    host->decoder = std::make_unique<Decoder>(
        window,
        [host, resized](int w, int h) {
            ScopedJniEnv jni;
            if (auto* thread_env = jni.get()) {
                thread_env->CallVoidMethod(host->video_view, resized, w, h);
                clear_jni_exception(thread_env);
            }
        },
        [engine = host->engine]() {
            if (engine != nullptr) (void)lh_engine_request_keyframe(engine);
        });
    if (lh_engine_set_video_sink(host->engine, Decoder::receive, host->decoder.get()) != LH_OK) {
        release_decoder_locked(env, host);
    }
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeDetachVideoSurface(
    JNIEnv* env, jclass, jlong handle, jobject component
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (!host) return;
    std::lock_guard lock(host->mu);
    if (!env->IsSameObject(host->video_view, component)) return;
    (void)lh_engine_reset_input(host->engine);
    release_decoder_locked(env, host);
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeRequestKeyframe(
    JNIEnv*, jclass, jlong handle
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (!host || !host->engine) return;
    (void)lh_engine_request_keyframe(host->engine);
}

extern "C" JNIEXPORT void JNICALL
Java_dev_lighthop_mobile_LighthopCoreBridge_nativeStopEngine(
    JNIEnv* env,
    jclass,
    jlong handle
) {
    auto* host = reinterpret_cast<AndroidCoreHost*>(handle);
    if (host == nullptr) return;
    {
        std::lock_guard<std::mutex> lock(host->mu);
        release_decoder_locked(env, host);
    }
    if (host->engine != nullptr) {
        (void)lh_ipc_stop(host->engine);
        (void)lh_engine_destroy(host->engine);
        host->engine = nullptr;
    }
    delete host;
}
