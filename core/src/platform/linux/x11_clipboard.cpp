#include "lighthop/platform.hpp"
#include "x11.hpp"

#include <X11/Xatom.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

namespace lighthop::platform {
namespace {

constexpr std::size_t kMaxClipboardReadBytes = 256u * 1024u;
constexpr auto kSelectionTimeout = std::chrono::milliseconds(1000);

using Clock = std::chrono::steady_clock;

class X11ClipboardProvider final : public IClipboardProvider {
public:
    X11ClipboardProvider() {
        auto dpy = x11::connect();
        if (!dpy) {
            return;
        }
        if (::pipe(wake_fd_) != 0) {
            wake_fd_[0] = -1;
            wake_fd_[1] = -1;
            return;
        }
        has_x11_ = true;
        worker_ = std::thread([this, conn = std::move(dpy)]() mutable {
            run(std::move(conn));
        });
    }

    ~X11ClipboardProvider() override {
        if (has_x11_) {
            {
                std::lock_guard<std::mutex> lock(mu_);
                stop_ = true;
            }
            wake();
            if (worker_.joinable()) worker_.join();
        }
        if (wake_fd_[0] >= 0) ::close(wake_fd_[0]);
        if (wake_fd_[1] >= 0) ::close(wake_fd_[1]);
    }

    lh_error_t read_text(std::string& out_utf8, std::uint64_t& out_seq, bool& out_sensitive) override {
        out_utf8.clear();
        out_sensitive = false;
        out_seq = 0u;
        if (!has_x11_) {
            std::lock_guard<std::mutex> lock(mu_);
            out_utf8 = fallback_text_;
            out_seq = fallback_seq_;
            return LH_OK;
        }
        auto req = std::make_shared<Request>();
        req->kind = Request::Kind::Read;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stop_) return LH_ERR_IO;
            queue_.push(req);
        }
        wake();
        std::unique_lock<std::mutex> lock(req->mu);
        if (!req->cv.wait_for(lock, std::chrono::seconds(3), [&req]() { return req->done; })) {
            return LH_ERR_TIMEOUT;
        }
        out_utf8 = std::move(req->text);
        out_seq = req->seq;
        out_sensitive = req->sensitive;
        return req->rc;
    }

    lh_error_t write_text(std::string_view utf8, std::uint64_t& out_seq) override {
        out_seq = 0u;
        if (!has_x11_) {
            std::lock_guard<std::mutex> lock(mu_);
            fallback_text_.assign(utf8);
            out_seq = ++fallback_seq_;
            return LH_OK;
        }
        auto req = std::make_shared<Request>();
        req->kind = Request::Kind::Write;
        req->text.assign(utf8);
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stop_) return LH_ERR_IO;
            queue_.push(req);
        }
        wake();
        std::unique_lock<std::mutex> lock(req->mu);
        if (!req->cv.wait_for(lock, std::chrono::seconds(3), [&req]() { return req->done; })) {
            return LH_ERR_TIMEOUT;
        }
        out_seq = req->seq;
        return req->rc;
    }

private:
    struct Request {
        enum class Kind { Read, Write };
        Kind kind = Kind::Read;
        std::string text;
        std::uint64_t seq = 0u;
        bool sensitive = false;
        lh_error_t rc = LH_OK;
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
    };

    void wake() noexcept {
        if (wake_fd_[1] >= 0) {
            const char b = 1;
            const ssize_t n = ::write(wake_fd_[1], &b, 1u);
            (void)n;
        }
    }

    void drain_wake() noexcept {
        if (wake_fd_[0] < 0) return;
        char buf[64];
        pollfd pfd{wake_fd_[0], POLLIN, 0};
        while (::poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN) != 0) {
            if (::read(wake_fd_[0], buf, sizeof(buf)) <= 0) break;
        }
    }

    void run(x11::Connection conn) {
        Display* d = conn.get();
        Window win = XCreateSimpleWindow(d, DefaultRootWindow(d), 0, 0, 1, 1, 0, 0, 0);
        if (!win) {
            fail_all(LH_ERR_IO);
            return;
        }
        const Atom clipboard = XInternAtom(d, "CLIPBOARD", False);
        const Atom targets = XInternAtom(d, "TARGETS", False);
        const Atom utf8_string = XInternAtom(d, "UTF8_STRING", False);
        const Atom text_atom = XInternAtom(d, "TEXT", False);
        const Atom prop_atom = XInternAtom(d, "LH_CLIP_DATA", False);
        const Atom incr_atom = XInternAtom(d, "INCR", False);
        const Atom kde_hint = XInternAtom(d, "x-kde-passwordManagerHint", False);
        const int xfd = ConnectionNumber(d);

        bool owning = false;
        std::string owned_text;
        std::string last_read_text;
        Window last_owner = None;
        bool last_sensitive = false;
        std::uint64_t seq = 0u;

        auto serve_event = [&](const XEvent& ev) {
            if (ev.type == SelectionClear && ev.xselectionclear.selection == clipboard) {
                owning = false;
                owned_text.clear();
            } else if (ev.type == SelectionRequest) {
                const auto& sr = ev.xselectionrequest;
                XSelectionEvent reply{};
                reply.type = SelectionNotify;
                reply.display = d;
                reply.requestor = sr.requestor;
                reply.selection = sr.selection;
                reply.target = sr.target;
                reply.property = None;
                reply.time = sr.time;

                if (owning && sr.selection == clipboard && sr.property != None) {
                    if (sr.target == targets) {
                        std::array<Atom, 4> supported{targets, utf8_string, XA_STRING, text_atom};
                        XChangeProperty(d, sr.requestor, sr.property, XA_ATOM, 32, PropModeReplace,
                            reinterpret_cast<const unsigned char*>(supported.data()), static_cast<int>(supported.size()));
                        reply.property = sr.property;
                    } else if (sr.target == utf8_string || sr.target == XA_STRING || sr.target == text_atom) {
                        const Atom type = (sr.target == XA_STRING) ? XA_STRING : utf8_string;
                        XChangeProperty(d, sr.requestor, sr.property, type, 8, PropModeReplace,
                            reinterpret_cast<const unsigned char*>(owned_text.data()), static_cast<int>(owned_text.size()));
                        reply.property = sr.property;
                    }
                }
                (void)XSendEvent(d, sr.requestor, False, 0, reinterpret_cast<XEvent*>(&reply));
                XFlush(d);
            }
        };

        auto wait_selection_notify = [&](Atom target, XSelectionEvent& out_sel) -> bool {
            const auto deadline = Clock::now() + kSelectionTimeout;
            while (Clock::now() < deadline) {
                while (XPending(d) > 0) {
                    XEvent ev{};
                    XNextEvent(d, &ev);
                    if (ev.type == SelectionNotify && ev.xselection.selection == clipboard &&
                        ev.xselection.target == target) {
                        out_sel = ev.xselection;
                        return true;
                    }
                    serve_event(ev);
                }
                pollfd pfd{xfd, POLLIN, 0};
                (void)::poll(&pfd, 1, 20);
            }
            return false;
        };

        auto read_property_bytes = [&](Atom prop, Atom& out_type, std::vector<unsigned char>& out_bytes) -> bool {
            out_bytes.clear();
            out_type = None;
            unsigned long bytes_after = 0;
            unsigned long offset = 0;
            while (true) {
                Atom actual_type = None;
                int actual_format = 0;
                unsigned long nitems = 0;
                unsigned char* data = nullptr;
                const int st = XGetWindowProperty(d, win, prop, static_cast<long>(offset / 4u),
                    static_cast<long>((kMaxClipboardReadBytes + 3u) / 4u), False, AnyPropertyType,
                    &actual_type, &actual_format, &nitems, &bytes_after, &data);
                if (st != Success || actual_type == None) {
                    if (data) XFree(data);
                    return false;
                }
                out_type = actual_type;
                const std::size_t item_bytes = (actual_format == 32) ? sizeof(long)
                    : (actual_format == 16) ? sizeof(short) : 1u;
                const std::size_t chunk_bytes = nitems * item_bytes;
                if (data != nullptr && chunk_bytes > 0u) {
                    const std::size_t copy_len = std::min(chunk_bytes, kMaxClipboardReadBytes - std::min(out_bytes.size(), kMaxClipboardReadBytes));
                    out_bytes.insert(out_bytes.end(), data, data + copy_len);
                }
                if (data) XFree(data);
                if (bytes_after == 0u || out_bytes.size() >= kMaxClipboardReadBytes) break;
                const std::size_t wire_bytes = (actual_format == 32) ? nitems * 4u : chunk_bytes;
                if (wire_bytes == 0u) break;
                offset += wire_bytes;
            }
            return true;
        };

        auto read_incr = [&](std::string& out_text) -> bool {
            out_text.clear();
            XSelectInput(d, win, PropertyChangeMask);
            XDeleteProperty(d, win, prop_atom);
            XFlush(d);
            const auto deadline = Clock::now() + kSelectionTimeout;
            bool ok = false;
            while (Clock::now() < deadline) {
                while (XPending(d) > 0) {
                    XEvent ev{};
                    XNextEvent(d, &ev);
                    if (ev.type == PropertyNotify && ev.xproperty.window == win &&
                        ev.xproperty.atom == prop_atom && ev.xproperty.state == PropertyNewValue) {
                        Atom type = None;
                        std::vector<unsigned char> chunk;
                        if (!read_property_bytes(prop_atom, type, chunk)) {
                            XSelectInput(d, win, 0);
                            return false;
                        }
                        XDeleteProperty(d, win, prop_atom);
                        XFlush(d);
                        if (chunk.empty()) {
                            ok = true;
                            break;
                        }
                        const std::size_t room = kMaxClipboardReadBytes - std::min(out_text.size(), kMaxClipboardReadBytes);
                        out_text.append(reinterpret_cast<const char*>(chunk.data()), std::min(chunk.size(), room));
                    } else {
                        serve_event(ev);
                    }
                }
                if (ok) break;
                pollfd pfd{xfd, POLLIN, 0};
                (void)::poll(&pfd, 1, 20);
            }
            XSelectInput(d, win, 0);
            return ok;
        };

        auto check_targets_sensitive = [&]() -> bool {
            XDeleteProperty(d, win, prop_atom);
            XConvertSelection(d, clipboard, targets, prop_atom, win, CurrentTime);
            XFlush(d);
            XSelectionEvent sel{};
            if (!wait_selection_notify(targets, sel) || sel.property == None) return false;
            Atom type = None;
            std::vector<unsigned char> data;
            const bool ok = read_property_bytes(prop_atom, type, data);
            XDeleteProperty(d, win, prop_atom);
            if (!ok || type != XA_ATOM) return false;
            const std::size_t count = data.size() / sizeof(Atom);
            for (std::size_t i = 0; i < count; ++i) {
                Atom a = None;
                std::memcpy(&a, data.data() + i * sizeof(Atom), sizeof(Atom));
                if (a == kde_hint) return true;
                char* name = XGetAtomName(d, a);
                if (name != nullptr) {
                    const bool concealed = is_concealed_clipboard_type(name);
                    XFree(name);
                    if (concealed) return true;
                }
            }
            return false;
        };

        auto convert_text = [&](Atom target, std::string& out_text) -> bool {
            XDeleteProperty(d, win, prop_atom);
            XConvertSelection(d, clipboard, target, prop_atom, win, CurrentTime);
            XFlush(d);
            XSelectionEvent sel{};
            if (!wait_selection_notify(target, sel) || sel.property == None) return false;
            Atom type = None;
            std::vector<unsigned char> data;
            const bool ok = read_property_bytes(prop_atom, type, data);
            if (!ok) {
                XDeleteProperty(d, win, prop_atom);
                return false;
            }
            if (type == incr_atom) {
                return read_incr(out_text);
            }
            XDeleteProperty(d, win, prop_atom);
            out_text.assign(reinterpret_cast<const char*>(data.data()), data.size());
            return true;
        };

        while (true) {
            pollfd fds[2]{{xfd, POLLIN, 0}, {wake_fd_[0], POLLIN, 0}};
            (void)::poll(fds, 2, -1);
            drain_wake();

            while (XPending(d) > 0) {
                XEvent ev{};
                XNextEvent(d, &ev);
                serve_event(ev);
            }

            std::queue<std::shared_ptr<Request>> pending;
            bool should_stop = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                pending.swap(queue_);
                should_stop = stop_;
            }

            while (!pending.empty()) {
                auto req = std::move(pending.front());
                pending.pop();
                if (req->kind == Request::Kind::Write) {
                    if (req->text.size() > kMaxClipboardReadBytes) {
                        req->text.resize(kMaxClipboardReadBytes);
                    }
                    owned_text = req->text;
                    owning = true;
                    XSetSelectionOwner(d, clipboard, win, CurrentTime);
                    XSync(d, False);
                    const bool got_owner = (XGetSelectionOwner(d, clipboard) == win);
                    if (!got_owner) {
                        owning = false;
                        owned_text.clear();
                        req->rc = LH_ERR_IO;
                    } else {
                        last_owner = win;
                        last_read_text = owned_text;
                        last_sensitive = false;
                        req->seq = ++seq;
                        req->rc = LH_OK;
                    }
                } else {
                    if (owning) {
                        req->text = owned_text;
                        req->seq = seq;
                        req->sensitive = false;
                        req->rc = LH_OK;
                    } else {
                        const Window owner = XGetSelectionOwner(d, clipboard);
                        if (owner == None) {
                            if (last_owner != None || !last_read_text.empty() || last_sensitive) {
                                ++seq;
                            }
                            last_owner = None;
                            last_read_text.clear();
                            last_sensitive = false;
                            req->text.clear();
                            req->sensitive = false;
                            req->seq = seq;
                            req->rc = LH_OK;
                        } else {
                            const bool sensitive = check_targets_sensitive();
                            std::string fetched;
                            bool ok = true;
                            if (!sensitive) {
                                ok = convert_text(utf8_string, fetched);
                                if (!ok) ok = convert_text(XA_STRING, fetched);
                            }
                            if (!ok) {
                                req->rc = LH_ERR_IO;
                            } else {
                                if (owner != last_owner || sensitive != last_sensitive || fetched != last_read_text) {
                                    ++seq;
                                    last_owner = owner;
                                    last_sensitive = sensitive;
                                    last_read_text = fetched;
                                }
                                req->text = sensitive ? std::string{} : std::move(fetched);
                                req->sensitive = sensitive;
                                req->seq = seq;
                                req->rc = LH_OK;
                            }
                        }
                    }
                }
                {
                    std::lock_guard<std::mutex> lock(req->mu);
                    req->done = true;
                }
                req->cv.notify_all();
            }

            if (should_stop) break;
        }

        XDestroyWindow(d, win);
        XFlush(d);
        fail_all(LH_ERR_IO);
    }

    void fail_all(lh_error_t rc) {
        std::queue<std::shared_ptr<Request>> pending;
        {
            std::lock_guard<std::mutex> lock(mu_);
            pending.swap(queue_);
        }
        while (!pending.empty()) {
            auto req = std::move(pending.front());
            pending.pop();
            req->rc = rc;
            {
                std::lock_guard<std::mutex> lock(req->mu);
                req->done = true;
            }
            req->cv.notify_all();
        }
    }

    bool has_x11_ = false;
    int wake_fd_[2]{-1, -1};
    std::mutex mu_;
    bool stop_ = false;
    std::queue<std::shared_ptr<Request>> queue_;
    std::string fallback_text_;
    std::uint64_t fallback_seq_ = 0u;
    std::thread worker_;
};

}

std::unique_ptr<IClipboardProvider> create_platform_clipboard_provider() {
    return std::make_unique<X11ClipboardProvider>();
}

}
