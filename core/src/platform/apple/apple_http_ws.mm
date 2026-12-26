#include "lighthop/http_ws.hpp"

#import <Foundation/Foundation.h>
#import <Security/Security.h>

#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <condition_variable>
#include <queue>

namespace lighthop::net {

namespace {

std::vector<NSData*> parse_pem_certs(const std::string& pem) {
    std::vector<NSData*> out;
    if (pem.empty()) return out;
    const std::string begin_tag = "-----BEGIN CERTIFICATE-----";
    const std::string end_tag = "-----END CERTIFICATE-----";
    std::size_t pos = 0;
    while (true) {
        const std::size_t b = pem.find(begin_tag, pos);
        if (b == std::string::npos) break;
        const std::size_t e = pem.find(end_tag, b + begin_tag.size());
        if (e == std::string::npos) break;
        const std::size_t start = b + begin_tag.size();
        const std::string b64 = pem.substr(start, e - start);
        NSString* ns = [[NSString alloc] initWithBytes:b64.data()
                                                length:b64.size()
                                              encoding:NSUTF8StringEncoding];
        NSData* der = [[NSData alloc] initWithBase64EncodedString:ns
                                                          options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (der != nil && der.length > 0) {
            out.push_back(der);
        }
        pos = e + end_tag.size();
    }
    return out;
}

}

}

@interface LHTrustDelegate : NSObject <NSURLSessionDelegate>
@property (nonatomic, copy) NSString* customPem;
@end

@implementation LHTrustDelegate

- (void)URLSession:(NSURLSession*)session
didReceiveChallenge:(NSURLAuthenticationChallenge*)challenge
 completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential*))completionHandler {
    (void)session;
    if (![challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
        return;
    }
    SecTrustRef trust = challenge.protectionSpace.serverTrust;
    if (trust == NULL) {
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        return;
    }
    if (self.customPem.length == 0) {
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
        return;
    }
    const std::string pem = [self.customPem UTF8String] ?: "";
    auto ders = lighthop::net::parse_pem_certs(pem);
    NSMutableArray* anchors = [NSMutableArray array];
    for (NSData* der : ders) {
        SecCertificateRef cert = SecCertificateCreateWithData(kCFAllocatorDefault, (__bridge CFDataRef)der);
        if (cert != NULL) {
            [anchors addObject:(__bridge_transfer id)cert];
        }
    }
    if (anchors.count == 0) {
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        return;
    }
    SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef)anchors);
    SecTrustSetAnchorCertificatesOnly(trust, true);
    CFErrorRef err = NULL;
    const BOOL ok = SecTrustEvaluateWithError(trust, &err);
    if (err != NULL) CFRelease(err);
    if (ok) {
        completionHandler(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:trust]);
    } else {
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    }
}

@end

namespace lighthop::net {

namespace {

class AppleHttpClient final : public IHttpClient {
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
        @autoreleasepool {
            ParsedUrl parsed{};
            if (!parse_url(url, parsed)) return LH_ERR_INVALID_ARG;
            if (!parsed.is_tls && !tls.allow_insecure_http) return LH_ERR_AUTH_FAILED;

            NSString* urlStr = [[NSString alloc] initWithBytes:url.data() length:url.size() encoding:NSUTF8StringEncoding];
            NSURL* nsurl = [NSURL URLWithString:urlStr];
            if (nsurl == nil) return LH_ERR_INVALID_ARG;

            NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:nsurl];
            req.HTTPMethod = [[NSString alloc] initWithBytes:method.data() length:method.size() encoding:NSUTF8StringEncoding];
            req.timeoutInterval = static_cast<NSTimeInterval>(tls.timeout_ms > 0 ? tls.timeout_ms : 5000) / 1000.0;
            for (const auto& [k, v] : headers) {
                NSString* nk = [[NSString alloc] initWithBytes:k.data() length:k.size() encoding:NSUTF8StringEncoding];
                NSString* nv = [[NSString alloc] initWithBytes:v.data() length:v.size() encoding:NSUTF8StringEncoding];
                [req setValue:nv forHTTPHeaderField:nk];
            }
            if (!body.empty()) {
                req.HTTPBody = [NSData dataWithBytes:body.data() length:body.size()];
            }

            LHTrustDelegate* delegate = [[LHTrustDelegate alloc] init];
            if (!tls.ca_cert_pem.empty()) {
                delegate.customPem = [[NSString alloc] initWithBytes:tls.ca_cert_pem.data()
                                                              length:tls.ca_cert_pem.size()
                                                            encoding:NSUTF8StringEncoding];
            }
            NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
            NSURLSession* session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];

            struct ReqState {
                std::mutex mu;
                std::condition_variable cv;
                bool done = false;
                lh_error_t result = LH_OK;
                HttpResponse resp;
            };
            auto st = std::make_shared<ReqState>();

            NSURLSessionDataTask* task = [session dataTaskWithRequest:req
                                                    completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
                std::lock_guard<std::mutex> lock(st->mu);
                if (error != nil) {
                    st->result = (error.code == NSURLErrorTimedOut) ? LH_ERR_TIMEOUT : LH_ERR_IO;
                } else if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                    NSHTTPURLResponse* hr = (NSHTTPURLResponse*)response;
                    st->resp.status = static_cast<int>(hr.statusCode);
                    if (data != nil && data.length > 0) {
                        st->resp.body.assign(static_cast<const char*>(data.bytes), static_cast<std::size_t>(data.length));
                    }
                    st->result = LH_OK;
                } else {
                    st->result = LH_ERR_IO;
                }
                st->done = true;
                st->cv.notify_all();
            }];
            [task resume];

            std::unique_lock<std::mutex> lock(st->mu);
            const int wait_ms = (tls.timeout_ms > 0 ? tls.timeout_ms : 5000) + 1000;
            if (!st->cv.wait_for(lock, std::chrono::milliseconds(wait_ms), [&st]() { return st->done; })) {
                [task cancel];
                [session invalidateAndCancel];
                return LH_ERR_TIMEOUT;
            }
            out = std::move(st->resp);
            const lh_error_t result = st->result;
            [session finishTasksAndInvalidate];
            return result;
        }
    }
};

class AppleWsClient final : public IWsClient {
public:
    ~AppleWsClient() override { close(); }

    lh_error_t connect(
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        const TlsOptions& tls
    ) override {
        close();
        @autoreleasepool {
            ParsedUrl parsed{};
            if (!parse_url(url, parsed)) return LH_ERR_INVALID_ARG;
            if (!parsed.is_tls && !tls.allow_insecure_http) return LH_ERR_AUTH_FAILED;

            NSString* urlStr = [[NSString alloc] initWithBytes:url.data() length:url.size() encoding:NSUTF8StringEncoding];
            NSURL* nsurl = [NSURL URLWithString:urlStr];
            if (nsurl == nil) return LH_ERR_INVALID_ARG;

            NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:nsurl];
            for (const auto& [k, v] : headers) {
                NSString* nk = [[NSString alloc] initWithBytes:k.data() length:k.size() encoding:NSUTF8StringEncoding];
                NSString* nv = [[NSString alloc] initWithBytes:v.data() length:v.size() encoding:NSUTF8StringEncoding];
                [req setValue:nv forHTTPHeaderField:nk];
            }

            LHTrustDelegate* delegate = [[LHTrustDelegate alloc] init];
            if (!tls.ca_cert_pem.empty()) {
                delegate.customPem = [[NSString alloc] initWithBytes:tls.ca_cert_pem.data()
                                                              length:tls.ca_cert_pem.size()
                                                            encoding:NSUTF8StringEncoding];
            }
            NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
            auto conn = std::make_shared<Connection>();
            conn->session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
            conn->task = [conn->session webSocketTaskWithRequest:req];
            if (!conn->task) {
                [conn->session invalidateAndCancel];
                return LH_ERR_IO;
            }
            {
                std::lock_guard<std::mutex> lock(mu_);
                connection_ = conn;
            }
            [conn->task resume];
            schedule_recv(conn);
            return LH_OK;
        }
    }

    lh_error_t send_text(std::string_view text) override {
        @autoreleasepool {
            NSString* s = [[NSString alloc] initWithBytes:text.data() length:text.size() encoding:NSUTF8StringEncoding];
            NSURLSessionWebSocketMessage* msg = [[NSURLSessionWebSocketMessage alloc] initWithString:s];
            return send_message(msg);
        }
    }

    lh_error_t send_binary(std::span<const std::uint8_t> data) override {
        @autoreleasepool {
            NSData* d = [NSData dataWithBytes:data.data() length:data.size()];
            NSURLSessionWebSocketMessage* msg = [[NSURLSessionWebSocketMessage alloc] initWithData:d];
            return send_message(msg);
        }
    }

    lh_error_t recv(WsMessage& out, int timeout_ms) override {
        auto conn = connection();
        if (!conn) return LH_ERR_IO;
        std::unique_lock<std::mutex> lock(conn->mu);
        const auto wait = std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 100);
        if (!conn->cv.wait_for(lock, wait, [&conn]() { return !conn->inbox.empty() || !conn->open; })) {
            return LH_ERR_TIMEOUT;
        }
        if (!conn->inbox.empty()) {
            out = std::move(conn->inbox.front());
            conn->inbox.pop();
            return LH_OK;
        }
        return LH_ERR_IO;
    }

    void close() noexcept override {
        std::shared_ptr<Connection> conn;
        {
            std::lock_guard<std::mutex> lock(mu_);
            conn = std::move(connection_);
        }
        if (!conn) return;
        conn->mark_closed();
        [conn->task cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
        [conn->session invalidateAndCancel];
    }

    bool is_open() const noexcept override {
        auto conn = connection();
        return conn && conn->is_open();
    }

private:
    struct Connection {
        NSURLSession* session = nil;
        NSURLSessionWebSocketTask* task = nil;
        std::mutex send_mu;
        std::mutex mu;
        std::condition_variable cv;
        std::queue<WsMessage> inbox;
        bool open = true;

        bool is_open() {
            std::lock_guard<std::mutex> lock(mu);
            return open;
        }

        void mark_closed() {
            {
                std::lock_guard<std::mutex> lock(mu);
                open = false;
            }
            cv.notify_all();
        }
    };

    std::shared_ptr<Connection> connection() const noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        return connection_;
    }

    lh_error_t send_message(NSURLSessionWebSocketMessage* msg) {
        auto conn = connection();
        if (!conn) return LH_ERR_IO;
        std::lock_guard<std::mutex> send_lock(conn->send_mu);
        if (!conn->is_open()) return LH_ERR_IO;
        struct SendState {
            std::mutex mu;
            std::condition_variable cv;
            bool done = false;
            lh_error_t rc = LH_OK;
        };
        auto st = std::make_shared<SendState>();
        [conn->task sendMessage:msg completionHandler:^(NSError* error) {
            std::lock_guard<std::mutex> lock(st->mu);
            st->rc = (error == nil) ? LH_OK : LH_ERR_IO;
            st->done = true;
            st->cv.notify_all();
        }];
        std::unique_lock<std::mutex> lock(st->mu);
        if (!st->cv.wait_for(lock, std::chrono::seconds(5), [&st]() { return st->done; })) {
            return LH_ERR_TIMEOUT;
        }
        return st->rc;
    }

    static void schedule_recv(const std::shared_ptr<Connection>& conn) {
        if (!conn->is_open()) return;
        std::weak_ptr<Connection> pending = conn;
        [conn->task receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage* message, NSError* error) {
            auto current = pending.lock();
            if (!current) return;
            if (error != nil || message == nil) {
                current->mark_closed();
                return;
            }
            WsMessage wm{};
            if (message.type == NSURLSessionWebSocketMessageTypeString) {
                wm.opcode = WsOpcode::Text;
                NSData* utf8 = [message.string dataUsingEncoding:NSUTF8StringEncoding];
                if (utf8 != nil && utf8.length > 0) {
                    const auto* p = static_cast<const std::uint8_t*>(utf8.bytes);
                    wm.data.assign(p, p + static_cast<std::size_t>(utf8.length));
                }
            } else {
                wm.opcode = WsOpcode::Binary;
                if (message.data != nil && message.data.length > 0) {
                    const auto* p = static_cast<const std::uint8_t*>(message.data.bytes);
                    wm.data.assign(p, p + static_cast<std::size_t>(message.data.length));
                }
            }
            {
                std::lock_guard<std::mutex> lock(current->mu);
                if (!current->open) return;
                current->inbox.push(std::move(wm));
            }
            current->cv.notify_all();
            schedule_recv(current);
        }];
    }

    mutable std::mutex mu_;
    std::shared_ptr<Connection> connection_;
};

}

std::unique_ptr<IHttpClient> create_default_http_client() {
    if (auto custom = try_create_registered_http_client()) return custom;
    return std::make_unique<AppleHttpClient>();
}

std::unique_ptr<IWsClient> create_default_ws_client() {
    if (auto custom = try_create_registered_ws_client()) return custom;
    return std::make_unique<AppleWsClient>();
}

}
