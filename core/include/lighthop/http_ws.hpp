#pragma once

#include "lighthop_core.h"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace lighthop::net {

struct TlsOptions {
    std::string ca_cert_pem;
    bool allow_insecure_http = false;
    int timeout_ms = 5000;
};

struct HttpResponse {
    int status = 0;
    std::map<std::string, std::string> headers;
    std::string body;
};

class IHttpClient {
public:
    virtual ~IHttpClient() = default;
    virtual lh_error_t request(
        std::string_view method,
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        std::string_view body,
        const TlsOptions& tls,
        HttpResponse& out
    ) = 0;
};

enum class WsOpcode : std::uint8_t {
    Text = 1,
    Binary = 2,
};

struct WsMessage {
    WsOpcode opcode = WsOpcode::Text;
    std::vector<std::uint8_t> data;
};

class IWsClient {
public:
    virtual ~IWsClient() = default;
    virtual lh_error_t connect(
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        const TlsOptions& tls
    ) = 0;
    virtual lh_error_t send_text(std::string_view text) = 0;
    virtual lh_error_t send_binary(std::span<const std::uint8_t> data) = 0;
    virtual lh_error_t recv(WsMessage& out, int timeout_ms) = 0;
    virtual void close() noexcept = 0;
    virtual bool is_open() const noexcept = 0;
};

struct ParsedUrl {
    std::string scheme;
    std::string host;
    std::uint16_t port = 0;
    std::string target;
    bool is_tls = false;
};

using HttpClientFactory = std::function<std::unique_ptr<IHttpClient>()>;
using WsClientFactory = std::function<std::unique_ptr<IWsClient>()>;

void set_platform_http_ws_factories(HttpClientFactory http_factory, WsClientFactory ws_factory);
std::unique_ptr<IHttpClient> try_create_registered_http_client();
std::unique_ptr<IWsClient> try_create_registered_ws_client();

bool parse_url(std::string_view url, ParsedUrl& out);

std::unique_ptr<IHttpClient> create_default_http_client();
std::unique_ptr<IWsClient> create_default_ws_client();

}
