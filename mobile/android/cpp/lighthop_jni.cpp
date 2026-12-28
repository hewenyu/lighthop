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
#include <fstream>
#include <limits>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

JavaVM* g_jvm = nullptr;
jclass g_string_cls = nullptr;
jmethodID g_string_from_bytes = nullptr;
jmethodID g_string_get_bytes = nullptr;
jobject g_utf8_charset = nullptr;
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

bool clear_jni_exception(JNIEnv* env) noexcept {
    if (env != nullptr && env->ExceptionCheck()) {
        env->ExceptionClear();
        return true;
    }
    return false;
}

void wipe_jbyte_array(JNIEnv* env, jbyteArray arr, jsize len) noexcept {
    if (env == nullptr || arr == nullptr || len <= 0) return;
    std::vector<jbyte> zeros(static_cast<std::size_t>(len), 0);
    env->SetByteArrayRegion(arr, 0, len, zeros.data());
    clear_jni_exception(env);
}

jbyteArray make_byte_array(JNIEnv* env, const std::uint8_t* data, std::size_t len) {
    if (env == nullptr || len > static_cast<std::size_t>(std::numeric_limits<jsize>::max())) {
        return nullptr;
    }
    jbyteArray arr = env->NewByteArray(static_cast<jsize>(len));
    if (clear_jni_exception(env) || arr == nullptr) {
        if (arr != nullptr) env->DeleteLocalRef(arr);
        return nullptr;
    }
    if (len > 0u && data != nullptr) {
        env->SetByteArrayRegion(arr, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(data));
        if (clear_jni_exception(env)) {
            env->DeleteLocalRef(arr);
            return nullptr;
        }
    }
    return arr;
}

// Explicit UTF-8 byte[] conversion avoids CheckJNI Modified-UTF8 aborts on 4-byte code points.
jstring utf8_to_jstring(JNIEnv* env, std::string_view value) {
    if (env == nullptr || g_string_cls == nullptr || g_string_from_bytes == nullptr || g_utf8_charset == nullptr) {
        return nullptr;
    }
    jbyteArray bytes = make_byte_array(env, reinterpret_cast<const std::uint8_t*>(value.data()), value.size());
    if (bytes == nullptr) return nullptr;
    auto* result = static_cast<jstring>(env->NewObject(g_string_cls, g_string_from_bytes, bytes, g_utf8_charset));
    env->DeleteLocalRef(bytes);
    if (clear_jni_exception(env)) {
        if (result != nullptr) env->DeleteLocalRef(result);
        return nullptr;
    }
    return result;
}

std::string jstring_to_utf8(JNIEnv* env, jstring value) {
    if (env == nullptr || value == nullptr || g_string_get_bytes == nullptr || g_utf8_charset == nullptr) {
        return {};
    }
    auto* bytes = static_cast<jbyteArray>(env->CallObjectMethod(value, g_string_get_bytes, g_utf8_charset));
    if (clear_jni_exception(env) || bytes == nullptr) {
        if (bytes != nullptr) env->DeleteLocalRef(bytes);
        return {};
    }
    const jsize len = env->GetArrayLength(bytes);
    if (clear_jni_exception(env) || len <= 0) {
        env->DeleteLocalRef(bytes);
        return {};
    }
    std::string out(static_cast<std::size_t>(len), '\0');
    env->GetByteArrayRegion(bytes, 0, len, reinterpret_cast<jbyte*>(out.data()));
    const bool failed = clear_jni_exception(env);
    env->DeleteLocalRef(bytes);
    return failed ? std::string{} : out;
}

jobjectArray make_header_pairs(JNIEnv* env, const std::map<std::string, std::string>& headers) {
    if (env == nullptr || g_string_cls == nullptr) return nullptr;
    const jsize count = static_cast<jsize>(headers.size() * 2u);
    jobjectArray arr = env->NewObjectArray(count, g_string_cls, nullptr);
    if (clear_jni_exception(env) || arr == nullptr) {
        if (arr != nullptr) env->DeleteLocalRef(arr);
        return nullptr;
    }
    jsize idx = 0;
    for (const auto& [k, v] : headers) {
        jstring jk = utf8_to_jstring(env, k);
        jstring jv = utf8_to_jstring(env, v);
        if (jk == nullptr || jv == nullptr) {
            if (jk != nullptr) env->DeleteLocalRef(jk);
            if (jv != nullptr) env->DeleteLocalRef(jv);
            env->DeleteLocalRef(arr);
            return nullptr;
        }
        env->SetObjectArrayElement(arr, idx++, jk);
        const bool k_err = clear_jni_exception(env);
        env->SetObjectArrayElement(arr, idx++, jv);
        const bool v_err = clear_jni_exception(env);
        env->DeleteLocalRef(jk);
        env->DeleteLocalRef(jv);
        if (k_err || v_err) {
            env->DeleteLocalRef(arr);
            return nullptr;
        }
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
    const bool call_failed = clear_jni_exception(env);
    wipe_jbyte_array(env, in, static_cast<jsize>(raw.size()));
    env->DeleteLocalRef(in);
    if (call_failed || out == nullptr) {
        if (out != nullptr) env->DeleteLocalRef(out);
        return false;
    }
    const jsize n = env->GetArrayLength(out);
    if (clear_jni_exception(env) || n <= 0) {
        env->DeleteLocalRef(out);
        return false;
    }
    wrapped_out.resize(static_cast<std::size_t>(n));
    env->GetByteArrayRegion(out, 0, n, reinterpret_cast<jbyte*>(wrapped_out.data()));
    const bool copy_failed = clear_jni_exception(env);
    env->DeleteLocalRef(out);
    if (copy_failed) {
        wrapped_out.clear();
        return false;
    }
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
    const bool call_failed = clear_jni_exception(env);
    env->DeleteLocalRef(in);
    if (call_failed || out == nullptr) {
        if (out != nullptr) env->DeleteLocalRef(out);
        return false;
    }
    const jsize n = env->GetArrayLength(out);
    if (clear_jni_exception(env) || n <= 0) {
        env->DeleteLocalRef(out);
        return false;
    }
    raw_out.resize(static_cast<std::size_t>(n));
    env->GetByteArrayRegion(out, 0, n, reinterpret_cast<jbyte*>(raw_out.data()));
    const bool copy_failed = clear_jni_exception(env);
    wipe_jbyte_array(env, out, n);
    env->DeleteLocalRef(out);
    if (copy_failed) {
        raw_out.clear();
        return false;
    }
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

        jstring jmethod = utf8_to_jstring(env, method);
        jstring jurl = utf8_to_jstring(env, url);
        jobjectArray jheaders = make_header_pairs(env, headers);
        jbyteArray jbody = make_byte_array(env, reinterpret_cast<const std::uint8_t*>(body.data()), body.size());
        jstring jca = utf8_to_jstring(env, tls.ca_cert_pem);
        if (jmethod == nullptr || jurl == nullptr || jheaders == nullptr || jbody == nullptr || jca == nullptr) {
            if (jmethod != nullptr) env->DeleteLocalRef(jmethod);
            if (jurl != nullptr) env->DeleteLocalRef(jurl);
            if (jheaders != nullptr) env->DeleteLocalRef(jheaders);
            if (jbody != nullptr) env->DeleteLocalRef(jbody);
            if (jca != nullptr) env->DeleteLocalRef(jca);
            return LH_ERR_IO;
        }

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
        const bool call_failed = clear_jni_exception(env);

        env->DeleteLocalRef(jmethod);
        env->DeleteLocalRef(jurl);
        env->DeleteLocalRef(jheaders);
        env->DeleteLocalRef(jbody);
        env->DeleteLocalRef(jca);

        if (call_failed || packed == nullptr) {
            if (packed != nullptr) env->DeleteLocalRef(packed);
            return LH_ERR_IO;
        }
        const jsize n = env->GetArrayLength(packed);
        if (clear_jni_exception(env) || n < 4) {
            env->DeleteLocalRef(packed);
            return LH_ERR_IO;
        }
        std::vector<std::uint8_t> buf(static_cast<std::size_t>(n));
        env->GetByteArrayRegion(packed, 0, n, reinterpret_cast<jbyte*>(buf.data()));
        const bool copy_failed = clear_jni_exception(env);
        env->DeleteLocalRef(packed);
        if (copy_failed) return LH_ERR_IO;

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

        jstring jurl = utf8_to_jstring(env, url);
        jobjectArray jheaders = make_header_pairs(env, headers);
        jstring jca = utf8_to_jstring(env, tls.ca_cert_pem);
        if (jurl == nullptr || jheaders == nullptr || jca == nullptr) {
            if (jurl != nullptr) env->DeleteLocalRef(jurl);
            if (jheaders != nullptr) env->DeleteLocalRef(jheaders);
            if (jca != nullptr) env->DeleteLocalRef(jca);
            return LH_ERR_IO;
        }
        const jlong res = env->CallStaticLongMethod(
            g_net_cls,
            g_ws_connect,
            jurl,
            jheaders,
            jca,
            static_cast<jboolean>(tls.allow_insecure_http),
            static_cast<jint>(tls.timeout_ms > 0 ? tls.timeout_ms : 5000));
        const bool call_failed = clear_jni_exception(env);
        env->DeleteLocalRef(jurl);
        env->DeleteLocalRef(jheaders);
        env->DeleteLocalRef(jca);

        if (call_failed) return LH_ERR_IO;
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
        const bool call_failed = clear_jni_exception(env);
        if (call_failed || arr == nullptr) {
            if (arr != nullptr) env->DeleteLocalRef(arr);
            conn_id_.store(0);
            return LH_ERR_IO;
        }
        const jsize n = env->GetArrayLength(arr);
        if (clear_jni_exception(env)) {
            env->DeleteLocalRef(arr);
            conn_id_.store(0);
            return LH_ERR_IO;
        }
        if (n == 0) {
            env->DeleteLocalRef(arr);
            return LH_ERR_TIMEOUT;
        }
        std::vector<std::uint8_t> raw(static_cast<std::size_t>(n));
        env->GetByteArrayRegion(arr, 0, n, reinterpret_cast<jbyte*>(raw.data()));
        const bool copy_failed = clear_jni_exception(env);
        env->DeleteLocalRef(arr);
        if (copy_failed) {
            conn_id_.store(0);
            return LH_ERR_IO;
        }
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
        if (clear_jni_exception(env)) return false;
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
        if (jdata == nullptr) return LH_ERR_IO;
        const jint rc = env->CallStaticIntMethod(
            g_net_cls, g_ws_send, static_cast<jlong>(id), static_cast<jint>(opcode), jdata);
        const bool call_failed = clear_jni_exception(env);
        env->DeleteLocalRef(jdata);
        return call_failed ? LH_ERR_IO : static_cast<lh_error_t>(rc);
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

}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    g_jvm = vm;
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        return JNI_VERSION_1_6;
    }

    jclass str_local = env->FindClass("java/lang/String");
    if (!clear_jni_exception(env) && str_local != nullptr) {
        g_string_cls = static_cast<jclass>(env->NewGlobalRef(str_local));
        env->DeleteLocalRef(str_local);
        if (!clear_jni_exception(env) && g_string_cls != nullptr) {
            g_string_from_bytes = env->GetMethodID(g_string_cls, "<init>", "([BLjava/nio/charset/Charset;)V");
            clear_jni_exception(env);
            g_string_get_bytes = env->GetMethodID(g_string_cls, "getBytes", "(Ljava/nio/charset/Charset;)[B");
            clear_jni_exception(env);
        }
    } else if (str_local != nullptr) {
        env->DeleteLocalRef(str_local);
    }

    jclass cs_local = env->FindClass("java/nio/charset/StandardCharsets");
    if (!clear_jni_exception(env) && cs_local != nullptr) {
        jfieldID utf8_fid = env->GetStaticFieldID(cs_local, "UTF_8", "Ljava/nio/charset/Charset;");
        if (!clear_jni_exception(env) && utf8_fid != nullptr) {
            jobject utf8_local = env->GetStaticObjectField(cs_local, utf8_fid);
            if (!clear_jni_exception(env) && utf8_local != nullptr) {
                g_utf8_charset = env->NewGlobalRef(utf8_local);
                clear_jni_exception(env);
                env->DeleteLocalRef(utf8_local);
            }
        }
        env->DeleteLocalRef(cs_local);
    } else if (cs_local != nullptr) {
        env->DeleteLocalRef(cs_local);
    }

    jclass ks_local = env->FindClass("dev/lighthop/mobile/KeystoreBridge");
    if (!clear_jni_exception(env) && ks_local != nullptr) {
        g_keystore_cls = static_cast<jclass>(env->NewGlobalRef(ks_local));
        env->DeleteLocalRef(ks_local);
        if (!clear_jni_exception(env) && g_keystore_cls != nullptr) {
            g_wrap_key = env->GetStaticMethodID(g_keystore_cls, "wrapMasterKey", "([B)[B");
            clear_jni_exception(env);
            g_unwrap_key = env->GetStaticMethodID(g_keystore_cls, "unwrapMasterKey", "([B)[B");
            clear_jni_exception(env);
            if (g_wrap_key != nullptr && g_unwrap_key != nullptr) {
                lighthop::crypto::set_platform_master_key_wrapper(android_wrap_master_key, android_unwrap_master_key);
            }
        }
    } else if (ks_local != nullptr) {
        env->DeleteLocalRef(ks_local);
    }

    jclass net_local = env->FindClass("dev/lighthop/mobile/AndroidNetBridge");
    if (!clear_jni_exception(env) && net_local != nullptr) {
        g_net_cls = static_cast<jclass>(env->NewGlobalRef(net_local));
        env->DeleteLocalRef(net_local);
        if (!clear_jni_exception(env) && g_net_cls != nullptr) {
            g_http_req = env->GetStaticMethodID(
                g_net_cls, "httpRequest", "(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;[BLjava/lang/String;ZI)[B");
            clear_jni_exception(env);
            g_ws_connect = env->GetStaticMethodID(
                g_net_cls, "wsConnect", "(Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;ZI)J");
            clear_jni_exception(env);
            g_ws_send = env->GetStaticMethodID(g_net_cls, "wsSend", "(JI[B)I");
            clear_jni_exception(env);
            g_ws_recv = env->GetStaticMethodID(g_net_cls, "wsRecv", "(JI)[B");
            clear_jni_exception(env);
            g_ws_close = env->GetStaticMethodID(g_net_cls, "wsClose", "(J)V");
            clear_jni_exception(env);
            g_ws_is_open = env->GetStaticMethodID(g_net_cls, "wsIsOpen", "(J)Z");
            clear_jni_exception(env);
            if (g_http_req != nullptr && g_ws_connect != nullptr && g_ws_send != nullptr &&
                g_ws_recv != nullptr && g_ws_close != nullptr && g_ws_is_open != nullptr) {
                lighthop::net::set_platform_http_ws_factories(
                    []() { return std::make_unique<JniHttpClient>(); },
                    []() { return std::make_unique<JniWsClient>(); });
            }
        }
    } else if (net_local != nullptr) {
        env->DeleteLocalRef(net_local);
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
    auto* host = new AndroidCoreHost();
    host->endpoint_file = state_dir + "/ipc-endpoint.json";

    lh_engine_config_t cfg{};
    cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
    cfg.abi_version = LH_ABI_VERSION;
    cfg.state_dir_utf8 = state_dir.empty() ? nullptr : state_dir.c_str();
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
    if (host == nullptr) return utf8_to_jstring(env, "");
    const std::string json = read_text_file(host->endpoint_file);
    return utf8_to_jstring(env, json);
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
    if (clear_jni_exception(env) || !cls) {
        if (cls) env->DeleteLocalRef(cls);
        return;
    }
    const auto resized = env->GetMethodID(cls, "onVideoSize", "(II)V");
    env->DeleteLocalRef(cls);
    if (clear_jni_exception(env) || !resized) return;
    auto* window = ANativeWindow_fromSurface(env, surface);
    if (!window) return;
    host->video_view = env->NewGlobalRef(component);
    if (clear_jni_exception(env) || !host->video_view) {
        if (host->video_view) {
            env->DeleteGlobalRef(host->video_view);
            host->video_view = nullptr;
        }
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
            if (engine != nullptr) {
                const lh_error_t rc = lh_engine_request_keyframe(engine);
                if (rc != LH_OK && rc != LH_ERR_INVALID_STATE) {
                    __android_log_print(ANDROID_LOG_WARN, "LighthopJni", "request_keyframe failed: %d", rc);
                }
            }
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
    if (host->video_view == nullptr) return;
    const jboolean same = env->IsSameObject(host->video_view, component);
    if (clear_jni_exception(env) || same != JNI_TRUE) return;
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
