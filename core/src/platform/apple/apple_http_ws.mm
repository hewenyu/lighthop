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

@interface LHTrustDelegate : NSObject <NSURLSessionDelegate, NSURLSessionDataDelegate, NSURLSessionWebSocketDelegate, NSURLSessionTaskDelegate>
@property (nonatomic, copy) NSString* customPem;
@property (nonatomic, assign) std::size_t maxHttpBodyBytes;
@property (nonatomic, copy) void (^onHttpResponse)(NSHTTPURLResponse* response, std::size_t maxBytes, BOOL* allow);
@property (nonatomic, copy) void (^onHttpData)(NSData* data, BOOL* cancel);
@property (nonatomic, copy) void (^onHttpComplete)(NSError* error);
@property (nonatomic, copy) void (^onWsOpen)(void);
@property (nonatomic, copy) void (^onWsClose)(NSURLSessionWebSocketCloseCode code);
@property (nonatomic, copy) void (^onWsError)(NSError* error);
@end

@implementation LHTrustDelegate

- (void)URLSession:(NSURLSession*)session
              task:(NSURLSessionTask*)task
willPerformHTTPRedirection:(NSHTTPURLResponse*)response
        newRequest:(NSURLRequest*)request
 completionHandler:(void (^)(NSURLRequest*))completionHandler {
    (void)session;
    (void)task;
    (void)response;
    (void)request;
    // Block all HTTP redirects including https->http downgrades.
    completionHandler(nil);
}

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

- (void)URLSession:(NSURLSession*)session
          dataTask:(NSURLSessionDataTask*)dataTask
didReceiveResponse:(NSURLResponse*)response
 completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    (void)session;
    (void)dataTask;
    if (![response isKindOfClass:[NSHTTPURLResponse class]]) {
        completionHandler(NSURLSessionResponseCancel);
        return;
    }
    BOOL allow = YES;
    if (self.onHttpResponse) {
        self.onHttpResponse((NSHTTPURLResponse*)response, self.maxHttpBodyBytes, &allow);
    }
    completionHandler(allow ? NSURLSessionResponseAllow : NSURLSessionResponseCancel);
}

- (void)URLSession:(NSURLSession*)session
          dataTask:(NSURLSessionDataTask*)dataTask
    didReceiveData:(NSData*)data {
    (void)session;
    BOOL cancel = NO;
    if (self.onHttpData && data != nil && data.length > 0) {
        self.onHttpData(data, &cancel);
    }
    if (cancel) {
        [dataTask cancel];
    }
}

- (void)URLSession:(NSURLSession*)session
     webSocketTask:(NSURLSessionWebSocketTask*)webSocketTask
didOpenWithProtocol:(NSString*)protocol {
    (void)session;
    (void)webSocketTask;
    (void)protocol;
    if (self.onWsOpen) self.onWsOpen();
}

- (void)URLSession:(NSURLSession*)session
     webSocketTask:(NSURLSessionWebSocketTask*)webSocketTask
  didCloseWithCode:(NSURLSessionWebSocketCloseCode)closeCode
            reason:(NSData*)reason {
    (void)session;
    (void)webSocketTask;
    (void)reason;
    if (self.onWsClose) self.onWsClose(closeCode);
}

- (void)URLSession:(NSURLSession*)session
              task:(NSURLSessionTask*)task
didCompleteWithError:(NSError*)error {
    (void)session;
    (void)task;
    if (self.onHttpComplete) {
        self.onHttpComplete(error);
    }
    if (error != nil && self.onWsError) self.onWsError(error);
}

@end

namespace lighthop::net {

namespace {

constexpr std::size_t kMaxHttpBodyBytes = 4u << 20;
constexpr std::size_t kMaxWsMessageBytes = 512u << 10;
constexpr std::size_t kMaxWsInbox = 256u;

bool has_ctl(std::string_view sv) noexcept {
    for (char ch : sv) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20u || c == 0x7Fu) return true;
    }
    return false;
}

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
            if (method.empty() || has_ctl(method)) return LH_ERR_INVALID_ARG;

            NSString* urlStr = [[NSString alloc] initWithBytes:url.data() length:url.size() encoding:NSUTF8StringEncoding];
            if (urlStr == nil) return LH_ERR_INVALID_ARG;
            NSURL* nsurl = [NSURL URLWithString:urlStr];
            if (nsurl == nil) return LH_ERR_INVALID_ARG;

            NSString* methodStr = [[NSString alloc] initWithBytes:method.data() length:method.size() encoding:NSUTF8StringEncoding];
            if (methodStr == nil) return LH_ERR_INVALID_ARG;
            NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:nsurl];
            req.HTTPMethod = methodStr;
            req.timeoutInterval = static_cast<NSTimeInterval>(tls.timeout_ms > 0 ? tls.timeout_ms : 5000) / 1000.0;
            for (const auto& [k, v] : headers) {
                if (k.empty() || k.find(':') != std::string::npos || has_ctl(k) || has_ctl(v)) return LH_ERR_INVALID_ARG;
                NSString* nk = [[NSString alloc] initWithBytes:k.data() length:k.size() encoding:NSUTF8StringEncoding];
                NSString* nv = [[NSString alloc] initWithBytes:v.data() length:v.size() encoding:NSUTF8StringEncoding];
                if (nk == nil || nv == nil) return LH_ERR_INVALID_ARG;
                [req setValue:nv forHTTPHeaderField:nk];
            }
            if (!body.empty()) {
                req.HTTPBody = [NSData dataWithBytes:body.data() length:body.size()];
            }

            struct ReqState {
                std::mutex mu;
                std::condition_variable cv;
                bool done = false;
                bool body_overflow = false;
                bool got_response = false;
                lh_error_t result = LH_OK;
                HttpResponse resp;
            };
            auto st = std::make_shared<ReqState>();

            LHTrustDelegate* delegate = [[LHTrustDelegate alloc] init];
            delegate.maxHttpBodyBytes = kMaxHttpBodyBytes;
            if (!tls.ca_cert_pem.empty()) {
                delegate.customPem = [[NSString alloc] initWithBytes:tls.ca_cert_pem.data()
                                                              length:tls.ca_cert_pem.size()
                                                            encoding:NSUTF8StringEncoding];
            }
            delegate.onHttpResponse = ^(NSHTTPURLResponse* hr, std::size_t maxBytes, BOOL* allow) {
                std::lock_guard<std::mutex> lock(st->mu);
                if (hr.expectedContentLength > 0 && static_cast<std::size_t>(hr.expectedContentLength) > maxBytes) {
                    st->body_overflow = true;
                    *allow = NO;
                    return;
                }
                st->got_response = true;
                st->resp.status = static_cast<int>(hr.statusCode);
                *allow = YES;
            };
            delegate.onHttpData = ^(NSData* data, BOOL* cancel) {
                std::lock_guard<std::mutex> lock(st->mu);
                if (st->resp.body.size() + static_cast<std::size_t>(data.length) > kMaxHttpBodyBytes) {
                    st->body_overflow = true;
                    *cancel = YES;
                    return;
                }
                st->resp.body.append(static_cast<const char*>(data.bytes), static_cast<std::size_t>(data.length));
            };
            delegate.onHttpComplete = ^(NSError* error) {
                std::lock_guard<std::mutex> lock(st->mu);
                if (st->body_overflow) {
                    st->resp.body.clear();
                    st->result = LH_ERR_IO;
                } else if (error != nil) {
                    st->result = (error.code == NSURLErrorTimedOut) ? LH_ERR_TIMEOUT : LH_ERR_IO;
                } else if (!st->got_response) {
                    st->result = LH_ERR_IO;
                } else {
                    st->result = LH_OK;
                }
                st->done = true;
                st->cv.notify_all();
            };

            NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
            NSURLSession* session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
            NSURLSessionDataTask* task = [session dataTaskWithRequest:req];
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
            if (urlStr == nil) return LH_ERR_INVALID_ARG;
            NSURL* nsurl = [NSURL URLWithString:urlStr];
            if (nsurl == nil) return LH_ERR_INVALID_ARG;

            NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:nsurl];
            for (const auto& [k, v] : headers) {
                if (k.empty() || k.find(':') != std::string::npos || has_ctl(k) || has_ctl(v)) return LH_ERR_INVALID_ARG;
                NSString* nk = [[NSString alloc] initWithBytes:k.data() length:k.size() encoding:NSUTF8StringEncoding];
                NSString* nv = [[NSString alloc] initWithBytes:v.data() length:v.size() encoding:NSUTF8StringEncoding];
                if (nk == nil || nv == nil) return LH_ERR_INVALID_ARG;
                [req setValue:nv forHTTPHeaderField:nk];
            }

            struct OpenState {
                std::mutex mu;
                std::condition_variable cv;
                bool done = false;
                lh_error_t rc = LH_OK;
            };
            auto open_st = std::make_shared<OpenState>();
            auto conn = std::make_shared<Connection>();
            std::weak_ptr<Connection> weak_conn = conn;

            LHTrustDelegate* delegate = [[LHTrustDelegate alloc] init];
            if (!tls.ca_cert_pem.empty()) {
                delegate.customPem = [[NSString alloc] initWithBytes:tls.ca_cert_pem.data()
                                                              length:tls.ca_cert_pem.size()
                                                            encoding:NSUTF8StringEncoding];
            }
            delegate.onWsOpen = ^{
                std::lock_guard<std::mutex> lock(open_st->mu);
                if (!open_st->done) {
                    open_st->rc = LH_OK;
                    open_st->done = true;
                    open_st->cv.notify_all();
                }
            };
            delegate.onWsClose = ^(NSURLSessionWebSocketCloseCode) {
                if (auto cur = weak_conn.lock()) cur->mark_closed();
                std::lock_guard<std::mutex> lock(open_st->mu);
                if (!open_st->done) {
                    open_st->rc = LH_ERR_IO;
                    open_st->done = true;
                    open_st->cv.notify_all();
                }
            };
            delegate.onWsError = ^(NSError* err) {
                if (auto cur = weak_conn.lock()) cur->mark_closed();
                lh_error_t mapped = LH_ERR_IO;
                if (err.code == NSURLErrorTimedOut) mapped = LH_ERR_TIMEOUT;
                else if (err.code == NSURLErrorServerCertificateUntrusted ||
                         err.code == NSURLErrorClientCertificateRejected ||
                         err.code == NSURLErrorUserAuthenticationRequired ||
                         err.code == NSURLErrorSecureConnectionFailed) mapped = LH_ERR_AUTH_FAILED;
                std::lock_guard<std::mutex> lock(open_st->mu);
                if (!open_st->done) {
                    open_st->rc = mapped;
                    open_st->done = true;
                    open_st->cv.notify_all();
                }
            };

            NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
            conn->session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
            conn->task = [conn->session webSocketTaskWithRequest:req];
            if (!conn->task) {
                [conn->session invalidateAndCancel];
                return LH_ERR_IO;
            }
            conn->task.maximumMessageSize = static_cast<NSInteger>(kMaxWsMessageBytes);
            [conn->task resume];

            const int wait_ms = tls.timeout_ms > 0 ? tls.timeout_ms : 5000;
            {
                std::unique_lock<std::mutex> lock(open_st->mu);
                if (!open_st->cv.wait_for(lock, std::chrono::milliseconds(wait_ms), [&open_st]() { return open_st->done; })) {
                    [conn->task cancelWithCloseCode:NSURLSessionWebSocketCloseCodeGoingAway reason:nil];
                    [conn->session invalidateAndCancel];
                    return LH_ERR_TIMEOUT;
                }
                if (open_st->rc != LH_OK) {
                    [conn->task cancel];
                    [conn->session invalidateAndCancel];
                    return open_st->rc;
                }
            }
            {
                std::lock_guard<std::mutex> lock(mu_);
                connection_ = conn;
            }
            schedule_recv(conn);
            return LH_OK;
        }
    }

    lh_error_t send_text(std::string_view text) override {
        @autoreleasepool {
            NSString* s = [[NSString alloc] initWithBytes:text.data() length:text.size() encoding:NSUTF8StringEncoding];
            if (s == nil) return LH_ERR_INVALID_ARG;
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
        if (conn->inbox.empty() && conn->open) {
            if (timeout_ms == 0) return LH_ERR_TIMEOUT;
            const auto wait = std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 500);
            if (!conn->cv.wait_for(lock, wait, [&conn]() { return !conn->inbox.empty() || !conn->open; })) {
                return LH_ERR_TIMEOUT;
            }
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
        [conn->session finishTasksAndInvalidate];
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
            bool too_big = false;
            if (message.type == NSURLSessionWebSocketMessageTypeString) {
                wm.opcode = WsOpcode::Text;
                NSData* utf8 = [message.string dataUsingEncoding:NSUTF8StringEncoding];
                if (utf8 != nil && utf8.length > 0) {
                    if (static_cast<std::size_t>(utf8.length) > kMaxWsMessageBytes) {
                        too_big = true;
                    } else {
                        const auto* p = static_cast<const std::uint8_t*>(utf8.bytes);
                        wm.data.assign(p, p + static_cast<std::size_t>(utf8.length));
                    }
                }
            } else {
                wm.opcode = WsOpcode::Binary;
                if (message.data != nil && message.data.length > 0) {
                    if (static_cast<std::size_t>(message.data.length) > kMaxWsMessageBytes) {
                        too_big = true;
                    } else {
                        const auto* p = static_cast<const std::uint8_t*>(message.data.bytes);
                        wm.data.assign(p, p + static_cast<std::size_t>(message.data.length));
                    }
                }
            }
            if (too_big) {
                current->mark_closed();
                [current->task cancelWithCloseCode:NSURLSessionWebSocketCloseCodeMessageTooBig reason:nil];
                [current->session finishTasksAndInvalidate];
                return;
            }
            bool overflow = false;
            {
                std::lock_guard<std::mutex> lock(current->mu);
                if (!current->open) return;
                if (current->inbox.size() >= kMaxWsInbox) {
                    current->open = false;
                    overflow = true;
                } else {
                    current->inbox.push(std::move(wm));
                }
            }
            current->cv.notify_all();
            if (overflow) {
                [current->task cancelWithCloseCode:NSURLSessionWebSocketCloseCodePolicyViolation reason:nil];
                [current->session finishTasksAndInvalidate];
                return;
            }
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
