#include "lighthop/http_ws.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

namespace lighthop::net {

namespace {

constexpr std::size_t kMaxHttpBodyBytes = 4u << 20;

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    (void)::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

bool verify_custom_ca_for_handle(HINTERNET req, const std::string& ca_pem) {
    if (ca_pem.empty()) return true;
    PCCERT_CONTEXT server_cert = nullptr;
    DWORD sz = sizeof(server_cert);
    if (!::WinHttpQueryOption(req, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &server_cert, &sz) || server_cert == nullptr) {
        return false;
    }

    HCERTSTORE mem_store = ::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    if (mem_store == nullptr) {
        ::CertFreeCertificateContext(server_cert);
        return false;
    }

    const std::string begin_tag = "-----BEGIN CERTIFICATE-----";
    const std::string end_tag = "-----END CERTIFICATE-----";
    std::size_t pos = 0;
    while (true) {
        const std::size_t b = ca_pem.find(begin_tag, pos);
        if (b == std::string::npos) break;
        const std::size_t e = ca_pem.find(end_tag, b + begin_tag.size());
        if (e == std::string::npos) break;
        const std::string block = ca_pem.substr(b, (e + end_tag.size()) - b);
        DWORD der_len = 0;
        if (::CryptStringToBinaryA(block.c_str(), static_cast<DWORD>(block.size()), CRYPT_STRING_BASE64HEADER, nullptr, &der_len, nullptr, nullptr) && der_len > 0) {
            std::vector<BYTE> der(der_len);
            if (::CryptStringToBinaryA(block.c_str(), static_cast<DWORD>(block.size()), CRYPT_STRING_BASE64HEADER, der.data(), &der_len, nullptr, nullptr)) {
                (void)::CertAddEncodedCertificateToStore(mem_store, X509_ASN_ENCODING, der.data(), der_len, CERT_STORE_ADD_REPLACE_EXISTING, nullptr);
            }
        }
        pos = e + end_tag.size();
    }

    CERT_CHAIN_ENGINE_CONFIG engine_cfg{};
    engine_cfg.cbSize = sizeof(engine_cfg);
    engine_cfg.hExclusiveRoot = mem_store;
    HCERTCHAINENGINE engine = nullptr;
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    bool ok = false;
    if (::CertCreateCertificateChainEngine(&engine_cfg, &engine) && engine != nullptr) {
        CERT_CHAIN_PARA para{};
        para.cbSize = sizeof(para);
        if (::CertGetCertificateChain(engine, server_cert, nullptr, nullptr, &para, 0, nullptr, &chain) && chain != nullptr) {
            ok = (chain->TrustStatus.dwErrorStatus == CERT_TRUST_NO_ERROR);
            ::CertFreeCertificateChain(chain);
        }
        ::CertFreeCertificateChainEngine(engine);
    }
    ::CertCloseStore(mem_store, 0);
    ::CertFreeCertificateContext(server_cert);
    return ok;
}

struct CustomCaContext {
    const std::string* ca_pem = nullptr;
    bool failed = false;
    bool closed_in_cb = false;
};

void CALLBACK custom_ca_status_cb(
    HINTERNET hInternet,
    DWORD_PTR dwContext,
    DWORD dwInternetStatus,
    LPVOID,
    DWORD
) {
    if (dwInternetStatus != WINHTTP_CALLBACK_STATUS_SENDING_REQUEST || dwContext == 0) return;
    auto* ctx = reinterpret_cast<CustomCaContext*>(dwContext);
    if (ctx->ca_pem == nullptr || ctx->ca_pem->empty()) return;
    if (!verify_custom_ca_for_handle(hInternet, *ctx->ca_pem)) {
        ctx->failed = true;
        ctx->closed_in_cb = true;
        (void)::WinHttpSetStatusCallback(hInternet, nullptr, 0, 0);
        (void)::WinHttpCloseHandle(hInternet);
    }
}

class WinHttpClient final : public IHttpClient {
public:
    lh_error_t request(
        std::string_view method,
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        std::string_view body,
        const TlsOptions& tls,
        HttpResponse& out
    ) override {
        out = {};
        ParsedUrl parsed{};
        if (!parse_url(url, parsed)) return LH_ERR_INVALID_ARG;
        if (!parsed.is_tls && !tls.allow_insecure_http) return LH_ERR_AUTH_FAILED;
        auto has_ctl = [](std::string_view sv) noexcept {
            for (char ch : sv) {
                const auto c = static_cast<unsigned char>(ch);
                if (c < 0x20u || c == 0x7Fu) return true;
            }
            return false;
        };
        if (method.empty() || has_ctl(method)) return LH_ERR_INVALID_ARG;

        HINTERNET session = ::WinHttpOpen(L"Lighthop/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
        if (!session) return LH_ERR_IO;
        const int tmo = tls.timeout_ms > 0 ? tls.timeout_ms : 5000;
        (void)::WinHttpSetTimeouts(session, tmo, tmo, tmo, tmo);

        const std::wstring whost = utf8_to_wide(parsed.host);
        HINTERNET conn = ::WinHttpConnect(session, whost.c_str(), parsed.port, 0);
        if (!conn) { ::WinHttpCloseHandle(session); return LH_ERR_IO; }

        const std::wstring wmethod = utf8_to_wide(method);
        const std::wstring wtarget = utf8_to_wide(parsed.target);
        const DWORD flags = parsed.is_tls ? WINHTTP_FLAG_SECURE : 0u;
        HINTERNET req = ::WinHttpOpenRequest(conn, wmethod.c_str(), wtarget.c_str(), nullptr, nullptr, nullptr, flags);
        if (!req) { ::WinHttpCloseHandle(conn); ::WinHttpCloseHandle(session); return LH_ERR_IO; }

        DWORD disable_features = WINHTTP_DISABLE_REDIRECTS;
        (void)::WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &disable_features, sizeof(disable_features));

        CustomCaContext ca_ctx{};
        if (parsed.is_tls && !tls.ca_cert_pem.empty()) {
            DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
            (void)::WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
            ca_ctx.ca_pem = &tls.ca_cert_pem;
            (void)::WinHttpSetStatusCallback(req, custom_ca_status_cb, WINHTTP_CALLBACK_FLAG_SEND_REQUEST, 0);
        }

        std::wstring hdrs;
        for (const auto& [k, v] : headers) {
            if (k.empty() || k.find(':') != std::string::npos || has_ctl(k) || has_ctl(v)) {
                if (!ca_ctx.closed_in_cb && parsed.is_tls && !tls.ca_cert_pem.empty()) {
                    (void)::WinHttpSetStatusCallback(req, nullptr, 0, 0);
                }
                ::WinHttpCloseHandle(req); ::WinHttpCloseHandle(conn); ::WinHttpCloseHandle(session);
                return LH_ERR_INVALID_ARG;
            }
            hdrs += utf8_to_wide(k) + L": " + utf8_to_wide(v) + L"\r\n";
        }
        BOOL sent = ::WinHttpSendRequest(
            req,
            hdrs.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdrs.c_str(),
            static_cast<DWORD>(hdrs.size()),
            body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
            static_cast<DWORD>(body.size()),
            static_cast<DWORD>(body.size()),
            parsed.is_tls && !tls.ca_cert_pem.empty() ? reinterpret_cast<DWORD_PTR>(&ca_ctx) : 0);
        BOOL received = (!ca_ctx.failed && sent) ? ::WinHttpReceiveResponse(req, nullptr) : FALSE;
        const DWORD gle = received ? ERROR_SUCCESS : ::GetLastError();
        if (!ca_ctx.closed_in_cb && parsed.is_tls && !tls.ca_cert_pem.empty()) {
            (void)::WinHttpSetStatusCallback(req, nullptr, 0, 0);
        }
        if (ca_ctx.failed) {
            if (!ca_ctx.closed_in_cb) ::WinHttpCloseHandle(req);
            ::WinHttpCloseHandle(conn); ::WinHttpCloseHandle(session);
            return LH_ERR_AUTH_FAILED;
        }
        if (!received) {
            ::WinHttpCloseHandle(req); ::WinHttpCloseHandle(conn); ::WinHttpCloseHandle(session);
            return (gle == ERROR_WINHTTP_TIMEOUT) ? LH_ERR_TIMEOUT : LH_ERR_IO;
        }
        if (parsed.is_tls && !tls.ca_cert_pem.empty() && !verify_custom_ca_for_handle(req, tls.ca_cert_pem)) {
            ::WinHttpCloseHandle(req); ::WinHttpCloseHandle(conn); ::WinHttpCloseHandle(session);
            return LH_ERR_AUTH_FAILED;
        }

        DWORD status = 0;
        DWORD status_sz = sizeof(status);
        (void)::WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX);
        out.status = static_cast<int>(status);

        lh_error_t read_rc = LH_OK;
        while (true) {
            DWORD avail = 0;
            if (!::WinHttpQueryDataAvailable(req, &avail)) {
                read_rc = (::GetLastError() == ERROR_WINHTTP_TIMEOUT) ? LH_ERR_TIMEOUT : LH_ERR_IO;
                break;
            }
            if (avail == 0u) break;
            const DWORD to_read = std::min<DWORD>(avail, 65536u);
            std::vector<char> chunk(to_read);
            DWORD read = 0;
            if (!::WinHttpReadData(req, chunk.data(), to_read, &read)) {
                read_rc = (::GetLastError() == ERROR_WINHTTP_TIMEOUT) ? LH_ERR_TIMEOUT : LH_ERR_IO;
                break;
            }
            if (read == 0u) break;
            if (out.body.size() + read > kMaxHttpBodyBytes) {
                read_rc = LH_ERR_IO;
                break;
            }
            out.body.append(chunk.data(), read);
        }

        ::WinHttpCloseHandle(req);
        ::WinHttpCloseHandle(conn);
        ::WinHttpCloseHandle(session);
        return read_rc;
    }
};

class WinWsClient final : public IWsClient {
public:
    ~WinWsClient() override { close(); }

    lh_error_t connect(
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        const TlsOptions& tls
    ) override {
        close();
        ParsedUrl parsed{};
        if (!parse_url(url, parsed)) return LH_ERR_INVALID_ARG;
        if (!parsed.is_tls && !tls.allow_insecure_http) return LH_ERR_AUTH_FAILED;

        const int connect_tmo = tls.timeout_ms > 0 ? tls.timeout_ms : 5000;
        HINTERNET sess = ::WinHttpOpen(L"Lighthop/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
        if (!sess) return LH_ERR_IO;
        (void)::WinHttpSetTimeouts(sess, connect_tmo, connect_tmo, connect_tmo, -1);

        const std::wstring whost = utf8_to_wide(parsed.host);
        HINTERNET conn = ::WinHttpConnect(sess, whost.c_str(), parsed.port, 0);
        if (!conn) {
            ::WinHttpCloseHandle(sess);
            return LH_ERR_IO;
        }
        const std::wstring wtarget = utf8_to_wide(parsed.target);
        HINTERNET req = ::WinHttpOpenRequest(conn, L"GET", wtarget.c_str(), nullptr, nullptr, nullptr,
            parsed.is_tls ? WINHTTP_FLAG_SECURE : 0u);
        if (!req) {
            ::WinHttpCloseHandle(conn);
            ::WinHttpCloseHandle(sess);
            return LH_ERR_IO;
        }
        (void)::WinHttpSetTimeouts(req, connect_tmo, connect_tmo, connect_tmo, connect_tmo);

        DWORD disable_features = WINHTTP_DISABLE_REDIRECTS;
        (void)::WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &disable_features, sizeof(disable_features));

        CustomCaContext ca_ctx{};
        if (parsed.is_tls && !tls.ca_cert_pem.empty()) {
            DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
            (void)::WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
            ca_ctx.ca_pem = &tls.ca_cert_pem;
            (void)::WinHttpSetStatusCallback(req, custom_ca_status_cb, WINHTTP_CALLBACK_FLAG_SEND_REQUEST, 0);
        }
        (void)::WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0);

        auto has_ctl = [](std::string_view sv) noexcept {
            for (char ch : sv) {
                const auto c = static_cast<unsigned char>(ch);
                if (c < 0x20u || c == 0x7Fu) return true;
            }
            return false;
        };
        std::wstring hdrs;
        for (const auto& [k, v] : headers) {
            if (k.empty() || k.find(':') != std::string::npos || has_ctl(k) || has_ctl(v)) {
                if (!ca_ctx.closed_in_cb && parsed.is_tls && !tls.ca_cert_pem.empty()) {
                    (void)::WinHttpSetStatusCallback(req, nullptr, 0, 0);
                }
                ::WinHttpCloseHandle(req);
                ::WinHttpCloseHandle(conn);
                ::WinHttpCloseHandle(sess);
                return LH_ERR_INVALID_ARG;
            }
            hdrs += utf8_to_wide(k) + L": " + utf8_to_wide(v) + L"\r\n";
        }
        BOOL sent = ::WinHttpSendRequest(
            req,
            hdrs.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdrs.c_str(),
            static_cast<DWORD>(hdrs.size()),
            WINHTTP_NO_REQUEST_DATA, 0, 0,
            parsed.is_tls && !tls.ca_cert_pem.empty() ? reinterpret_cast<DWORD_PTR>(&ca_ctx) : 0);
        BOOL received = (!ca_ctx.failed && sent) ? ::WinHttpReceiveResponse(req, nullptr) : FALSE;
        const DWORD gle = received ? ERROR_SUCCESS : ::GetLastError();
        if (!ca_ctx.closed_in_cb && parsed.is_tls && !tls.ca_cert_pem.empty()) {
            (void)::WinHttpSetStatusCallback(req, nullptr, 0, 0);
        }
        if (ca_ctx.failed) {
            if (!ca_ctx.closed_in_cb) ::WinHttpCloseHandle(req);
            ::WinHttpCloseHandle(conn);
            ::WinHttpCloseHandle(sess);
            return LH_ERR_AUTH_FAILED;
        }
        if (!received) {
            ::WinHttpCloseHandle(req);
            ::WinHttpCloseHandle(conn);
            ::WinHttpCloseHandle(sess);
            return (gle == ERROR_WINHTTP_TIMEOUT) ? LH_ERR_TIMEOUT : LH_ERR_IO;
        }
        if (parsed.is_tls && !tls.ca_cert_pem.empty() && !verify_custom_ca_for_handle(req, tls.ca_cert_pem)) {
            ::WinHttpCloseHandle(req);
            ::WinHttpCloseHandle(conn);
            ::WinHttpCloseHandle(sess);
            return LH_ERR_AUTH_FAILED;
        }
        DWORD inf = INFINITE;
        (void)::WinHttpSetOption(req, WINHTTP_OPTION_RECEIVE_TIMEOUT, &inf, sizeof(inf));
        HINTERNET ws_handle = ::WinHttpWebSocketCompleteUpgrade(req, 0);
        ::WinHttpCloseHandle(req);
        if (!ws_handle) {
            ::WinHttpCloseHandle(conn);
            ::WinHttpCloseHandle(sess);
            return LH_ERR_IO;
        }
        (void)::WinHttpSetOption(ws_handle, WINHTTP_OPTION_RECEIVE_TIMEOUT, &inf, sizeof(inf));

        {
            std::lock_guard<std::mutex> lock(mu_);
            session_ = sess;
            conn_ = conn;
            ws_ = ws_handle;
            open_ = true;
            failed_ = false;
            while (!inbox_.empty()) inbox_.pop();
        }
        rx_thread_ = std::thread([this, ws_handle]() { rx_loop(ws_handle); });
        return LH_OK;
    }

    lh_error_t send_text(std::string_view text) override {
        std::lock_guard<std::mutex> send_lock(send_mu_);
        HINTERNET ws_handle = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!open_ || failed_ || ws_ == nullptr) return LH_ERR_IO;
            ws_handle = ws_;
        }
        return ::WinHttpWebSocketSend(ws_handle, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
            const_cast<char*>(text.data()), static_cast<DWORD>(text.size())) == ERROR_SUCCESS
            ? LH_OK : LH_ERR_IO;
    }

    lh_error_t send_binary(std::span<const std::uint8_t> data) override {
        std::lock_guard<std::mutex> send_lock(send_mu_);
        HINTERNET ws_handle = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!open_ || failed_ || ws_ == nullptr) return LH_ERR_IO;
            ws_handle = ws_;
        }
        return ::WinHttpWebSocketSend(ws_handle, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
            const_cast<std::uint8_t*>(data.data()), static_cast<DWORD>(data.size())) == ERROR_SUCCESS
            ? LH_OK : LH_ERR_IO;
    }

    lh_error_t recv(WsMessage& out, int timeout_ms) override {
        out = {};
        std::unique_lock<std::mutex> lock(mu_);
        if (inbox_.empty() && open_ && !failed_) {
            if (timeout_ms == 0) return LH_ERR_TIMEOUT;
            const auto wait = std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 500);
            if (!cv_.wait_for(lock, wait, [this]() { return !inbox_.empty() || !open_ || failed_; })) {
                return LH_ERR_TIMEOUT;
            }
        }
        if (!inbox_.empty()) {
            out = std::move(inbox_.front());
            inbox_.pop();
            return LH_OK;
        }
        return LH_ERR_IO;
    }

    void close() noexcept override {
        std::lock_guard<std::mutex> send_lock(send_mu_);
        HINTERNET ws = nullptr;
        HINTERNET conn = nullptr;
        HINTERNET sess = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            open_ = false;
            ws = ws_;
            conn = conn_;
            sess = session_;
            ws_ = nullptr;
            conn_ = nullptr;
            session_ = nullptr;
        }
        cv_.notify_all();
        if (ws != nullptr) ::WinHttpCloseHandle(ws);
        if (conn != nullptr) ::WinHttpCloseHandle(conn);
        if (sess != nullptr) ::WinHttpCloseHandle(sess);
        if (rx_thread_.joinable()) rx_thread_.join();
    }

    bool is_open() const noexcept override {
        std::lock_guard<std::mutex> lock(mu_);
        return open_ && !failed_;
    }

private:
    void rx_loop(HINTERNET ws_handle) {
        constexpr std::size_t kMaxAccumBytes = 512u * 1024u;
        constexpr std::size_t kMaxInboxMessages = 256u;
        std::vector<std::uint8_t> buf(4096);
        std::vector<std::uint8_t> accum;
        while (true) {
            DWORD got = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE btype{};
            const DWORD err = ::WinHttpWebSocketReceive(
                ws_handle, buf.data(), static_cast<DWORD>(buf.size()), &got, &btype);
            if (err != ERROR_SUCCESS || btype == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    open_ = false;
                    if (err != ERROR_SUCCESS) failed_ = true;
                }
                cv_.notify_all();
                return;
            }
            if (got > 0u) {
                if (accum.size() + got > kMaxAccumBytes) {
                    {
                        std::lock_guard<std::mutex> lock(mu_);
                        open_ = false;
                        failed_ = true;
                    }
                    cv_.notify_all();
                    return;
                }
                accum.insert(accum.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(got));
            }
            if (btype == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE ||
                btype == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE) {
                WsMessage wm{};
                wm.opcode = (btype == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE)
                    ? WsOpcode::Text : WsOpcode::Binary;
                wm.data = std::move(accum);
                accum.clear();
                bool overflow = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (inbox_.size() >= kMaxInboxMessages) {
                        open_ = false;
                        failed_ = true;
                        overflow = true;
                    } else {
                        inbox_.push(std::move(wm));
                    }
                }
                cv_.notify_all();
                if (overflow) return;
            }
        }
    }

    std::mutex send_mu_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::queue<WsMessage> inbox_;
    std::thread rx_thread_;
    HINTERNET session_ = nullptr;
    HINTERNET conn_ = nullptr;
    HINTERNET ws_ = nullptr;
    bool open_ = false;
    bool failed_ = false;
};

}

std::unique_ptr<IHttpClient> create_default_http_client() {
    if (auto custom = try_create_registered_http_client()) return custom;
    return std::make_unique<WinHttpClient>();
}

std::unique_ptr<IWsClient> create_default_ws_client() {
    if (auto custom = try_create_registered_ws_client()) return custom;
    return std::make_unique<WinWsClient>();
}

}
