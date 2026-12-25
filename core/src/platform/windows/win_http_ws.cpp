#include "lighthop/http_ws.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>

#include <cstring>
#include <mutex>
#include <vector>

namespace lighthop::net {

namespace {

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

        if (parsed.is_tls && !tls.ca_cert_pem.empty()) {
            DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
            (void)::WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
        }

        std::wstring hdrs;
        for (const auto& [k, v] : headers) {
            hdrs += utf8_to_wide(k) + L": " + utf8_to_wide(v) + L"\r\n";
        }
        BOOL sent = ::WinHttpSendRequest(
            req,
            hdrs.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdrs.c_str(),
            static_cast<DWORD>(hdrs.size()),
            body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
            static_cast<DWORD>(body.size()),
            static_cast<DWORD>(body.size()),
            0);
        if (!sent || !::WinHttpReceiveResponse(req, nullptr)) {
            ::WinHttpCloseHandle(req); ::WinHttpCloseHandle(conn); ::WinHttpCloseHandle(session);
            return LH_ERR_IO;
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

        while (true) {
            DWORD avail = 0;
            if (!::WinHttpQueryDataAvailable(req, &avail) || avail == 0u) break;
            std::vector<char> chunk(avail);
            DWORD read = 0;
            if (!::WinHttpReadData(req, chunk.data(), avail, &read) || read == 0u) break;
            out.body.append(chunk.data(), read);
        }

        ::WinHttpCloseHandle(req);
        ::WinHttpCloseHandle(conn);
        ::WinHttpCloseHandle(session);
        return LH_OK;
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

        session_ = ::WinHttpOpen(L"Lighthop/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
        if (!session_) return LH_ERR_IO;
        const std::wstring whost = utf8_to_wide(parsed.host);
        conn_ = ::WinHttpConnect(session_, whost.c_str(), parsed.port, 0);
        if (!conn_) { close(); return LH_ERR_IO; }
        const std::wstring wtarget = utf8_to_wide(parsed.target);
        HINTERNET req = ::WinHttpOpenRequest(conn_, L"GET", wtarget.c_str(), nullptr, nullptr, nullptr,
            parsed.is_tls ? WINHTTP_FLAG_SECURE : 0u);
        if (!req) { close(); return LH_ERR_IO; }

        if (parsed.is_tls && !tls.ca_cert_pem.empty()) {
            DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
            (void)::WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
        }
        (void)::WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0);

        std::wstring hdrs;
        for (const auto& [k, v] : headers) {
            hdrs += utf8_to_wide(k) + L": " + utf8_to_wide(v) + L"\r\n";
        }
        BOOL sent = ::WinHttpSendRequest(
            req,
            hdrs.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdrs.c_str(),
            static_cast<DWORD>(hdrs.size()),
            WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
        if (!sent || !::WinHttpReceiveResponse(req, nullptr)) {
            ::WinHttpCloseHandle(req);
            close();
            return LH_ERR_IO;
        }
        if (parsed.is_tls && !tls.ca_cert_pem.empty() && !verify_custom_ca_for_handle(req, tls.ca_cert_pem)) {
            ::WinHttpCloseHandle(req);
            close();
            return LH_ERR_AUTH_FAILED;
        }
        ws_ = ::WinHttpWebSocketCompleteUpgrade(req, 0);
        ::WinHttpCloseHandle(req);
        if (!ws_) { close(); return LH_ERR_IO; }
        return LH_OK;
    }

    lh_error_t send_text(std::string_view text) override {
        std::lock_guard<std::mutex> lock(send_mu_);
        if (!ws_) return LH_ERR_IO;
        return ::WinHttpWebSocketSend(ws_, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
            const_cast<char*>(text.data()), static_cast<DWORD>(text.size())) == ERROR_SUCCESS
            ? LH_OK : LH_ERR_IO;
    }

    lh_error_t send_binary(std::span<const std::uint8_t> data) override {
        std::lock_guard<std::mutex> lock(send_mu_);
        if (!ws_) return LH_ERR_IO;
        return ::WinHttpWebSocketSend(ws_, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
            const_cast<std::uint8_t*>(data.data()), static_cast<DWORD>(data.size())) == ERROR_SUCCESS
            ? LH_OK : LH_ERR_IO;
    }

    lh_error_t recv(WsMessage& out, int timeout_ms) override {
        out = {};
        if (!ws_) return LH_ERR_IO;
        const DWORD tmo = static_cast<DWORD>(timeout_ms > 0 ? timeout_ms : 250);
        (void)::WinHttpSetTimeouts(ws_, static_cast<int>(tmo), static_cast<int>(tmo), static_cast<int>(tmo), static_cast<int>(tmo));
        std::vector<std::uint8_t> buf(4096);
        while (true) {
            DWORD got = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE btype{};
            const DWORD err = ::WinHttpWebSocketReceive(ws_, buf.data(), static_cast<DWORD>(buf.size()), &got, &btype);
            if (err == ERROR_WINHTTP_TIMEOUT) return LH_ERR_TIMEOUT;
            if (err != ERROR_SUCCESS) return LH_ERR_IO;
            if (btype == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
                close();
                return LH_ERR_IO;
            }
            out.data.insert(out.data.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(got));
            if (btype == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE ||
                btype == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE) {
                out.opcode = (btype == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE) ? WsOpcode::Text : WsOpcode::Binary;
                return LH_OK;
            }
        }
    }

    void close() noexcept override {
        if (ws_) {
            (void)::WinHttpWebSocketClose(ws_, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
            ::WinHttpCloseHandle(ws_);
            ws_ = nullptr;
        }
        if (conn_) { ::WinHttpCloseHandle(conn_); conn_ = nullptr; }
        if (session_) { ::WinHttpCloseHandle(session_); session_ = nullptr; }
    }

    bool is_open() const noexcept override { return ws_ != nullptr; }

private:
    std::mutex send_mu_;
    HINTERNET session_ = nullptr;
    HINTERNET conn_ = nullptr;
    HINTERNET ws_ = nullptr;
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
