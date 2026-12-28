#include "lighthop/platform.hpp"

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <QuartzCore/CATransaction.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <functional>
#include <mutex>
#include <vector>

@interface LHViewerContentView : NSView
@property (nonatomic, strong) CAMetalLayer* videoLayer;
@property (nonatomic, assign) std::uint32_t videoWidth;
@property (nonatomic, assign) std::uint32_t videoHeight;
@property (nonatomic, copy) void (^onPointerMove)(NSPoint loc, double dx, double dy);
@property (nonatomic, copy) void (^onMouseButton)(NSPoint loc, std::uint8_t bit, bool down);
@property (nonatomic, copy) void (^onScroll)(double dx, double dy);
@property (nonatomic, copy) void (^onKey)(std::uint16_t keyCode, bool down);
@property (nonatomic, copy) void (^onFlagsChanged)(std::uint16_t keyCode, NSEventModifierFlags flags);
- (void)updateVideoLayout;
@end

@implementation LHViewerContentView

- (BOOL)isFlipped {
    return YES;
}

- (BOOL)acceptsFirstResponder {
    return YES;
}

- (void)updateVideoLayout {
    if (self.videoLayer == nil) return;
    const NSSize sz = self.bounds.size;
    if (sz.width <= 0.0 || sz.height <= 0.0) return;
    const double vw = self.videoWidth > 0u ? static_cast<double>(self.videoWidth) : sz.width;
    const double vh = self.videoHeight > 0u ? static_cast<double>(self.videoHeight) : sz.height;
    const auto fit = lighthop::platform::compute_aspect_fit_rect(sz.width, sz.height, vw, vh);
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    self.videoLayer.frame = CGRectMake(fit.x, fit.y, fit.width, fit.height);
    [CATransaction commit];
}

- (void)layout {
    [super layout];
    [self updateVideoLayout];
}

- (void)mouseMoved:(NSEvent*)event {
    if (self.onPointerMove) {
        const NSPoint loc = [self convertPoint:event.locationInWindow fromView:nil];
        self.onPointerMove(loc, event.deltaX, event.deltaY);
    }
}

- (void)mouseDragged:(NSEvent*)event {
    [self mouseMoved:event];
}

- (void)rightMouseDragged:(NSEvent*)event {
    [self mouseMoved:event];
}

- (void)otherMouseDragged:(NSEvent*)event {
    [self mouseMoved:event];
}

- (void)mouseDown:(NSEvent*)event {
    if (self.onMouseButton) {
        const NSPoint loc = [self convertPoint:event.locationInWindow fromView:nil];
        self.onMouseButton(loc, lighthop::input::kMouseLeft, true);
    }
}

- (void)mouseUp:(NSEvent*)event {
    if (self.onMouseButton) {
        const NSPoint loc = [self convertPoint:event.locationInWindow fromView:nil];
        self.onMouseButton(loc, lighthop::input::kMouseLeft, false);
    }
}

- (void)rightMouseDown:(NSEvent*)event {
    if (self.onMouseButton) {
        const NSPoint loc = [self convertPoint:event.locationInWindow fromView:nil];
        self.onMouseButton(loc, lighthop::input::kMouseRight, true);
    }
}

- (void)rightMouseUp:(NSEvent*)event {
    if (self.onMouseButton) {
        const NSPoint loc = [self convertPoint:event.locationInWindow fromView:nil];
        self.onMouseButton(loc, lighthop::input::kMouseRight, false);
    }
}

- (void)otherMouseDown:(NSEvent*)event {
    if (!self.onMouseButton) return;
    std::uint8_t bit = 0;
    if (event.buttonNumber == 2) bit = lighthop::input::kMouseMiddle;
    else if (event.buttonNumber == 3) bit = lighthop::input::kMouseBack;
    else if (event.buttonNumber == 4) bit = lighthop::input::kMouseFwd;
    else return;
    const NSPoint loc = [self convertPoint:event.locationInWindow fromView:nil];
    self.onMouseButton(loc, bit, true);
}

- (void)otherMouseUp:(NSEvent*)event {
    if (!self.onMouseButton) return;
    std::uint8_t bit = 0;
    if (event.buttonNumber == 2) bit = lighthop::input::kMouseMiddle;
    else if (event.buttonNumber == 3) bit = lighthop::input::kMouseBack;
    else if (event.buttonNumber == 4) bit = lighthop::input::kMouseFwd;
    else return;
    const NSPoint loc = [self convertPoint:event.locationInWindow fromView:nil];
    self.onMouseButton(loc, bit, false);
}

- (void)scrollWheel:(NSEvent*)event {
    if (!self.onScroll) return;
    const double scale = event.hasPreciseScrollingDeltas ? 0.1 : 1.0;
    self.onScroll(event.scrollingDeltaX * scale, event.scrollingDeltaY * scale);
}

- (void)keyDown:(NSEvent*)event {
    if (event.ARepeat) return;
    if (self.onKey) self.onKey(event.keyCode, true);
}

- (void)keyUp:(NSEvent*)event {
    if (self.onKey) self.onKey(event.keyCode, false);
}

- (void)flagsChanged:(NSEvent*)event {
    if (self.onFlagsChanged) self.onFlagsChanged(event.keyCode, event.modifierFlags);
}

@end

@interface LHSessionWindowDelegate : NSObject <NSWindowDelegate>
@property (nonatomic, copy) void (^onBecomeKey)(void);
@property (nonatomic, copy) void (^onResignKey)(void);
@property (nonatomic, copy) void (^onCloseRequest)(void);
@end

@implementation LHSessionWindowDelegate

- (void)windowDidBecomeKey:(NSNotification*)notification {
    (void)notification;
    if (self.onBecomeKey) self.onBecomeKey();
}

- (void)windowDidResignKey:(NSNotification*)notification {
    (void)notification;
    if (self.onResignKey) self.onResignKey();
}

- (BOOL)windowShouldClose:(NSWindow*)sender {
    (void)sender;
    if (self.onCloseRequest) self.onCloseRequest();
    return NO;
}

@end

namespace lighthop::platform {

void macos_init_daemon_app_loop() noexcept {
    if (![NSThread isMainThread]) return;
    static dispatch_once_t once_token;
    dispatch_once(&once_token, ^{
        @autoreleasepool {
            [NSApplication sharedApplication];
            [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
            [NSApp finishLaunching];
        }
    });
}

void macos_pump_daemon_app_loop(int timeout_ms) noexcept {
    if (![NSThread isMainThread]) return;
    macos_init_daemon_app_loop();
    @autoreleasepool {
        const double secs = timeout_ms > 0 ? static_cast<double>(timeout_ms) / 1000.0 : 0.0;
        NSDate* until = secs > 0.0 ? [NSDate dateWithTimeIntervalSinceNow:secs] : [NSDate distantPast];
        NSEvent* ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                         untilDate:until
                                            inMode:NSDefaultRunLoopMode
                                           dequeue:YES];
        int drained = 0;
        while (ev != nil && drained < 64) {
            [NSApp sendEvent:ev];
            ++drained;
            ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                    untilDate:[NSDate distantPast]
                                       inMode:NSDefaultRunLoopMode
                                      dequeue:YES];
        }
        (void)CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.0, false);
    }
}

namespace {

bool modifier_flag_for_keycode(std::uint16_t keycode, NSEventModifierFlags& out_flag) noexcept {
    switch (keycode) {
        case 0x38u:
        case 0x3Cu:
            out_flag = NSEventModifierFlagShift;
            return true;
        case 0x3Bu:
        case 0x3Eu:
            out_flag = NSEventModifierFlagControl;
            return true;
        case 0x3Au:
        case 0x3Du:
            out_flag = NSEventModifierFlagOption;
            return true;
        case 0x37u:
        case 0x36u:
            out_flag = NSEventModifierFlagCommand;
            return true;
        default:
            return false;
    }
}

struct QueuedEvent {
    enum class Kind { Pointer, Key, Reset, Unlock };
    Kind kind = Kind::Reset;
    input::PointerEvent pointer{};
    input::KeyEvent key{};
};

class MacSessionWindow final : public ViewerWindow {
public:
    ~MacSessionWindow() override { close(); }

    lh_error_t open(const std::string& title, std::uint32_t width, std::uint32_t height) override {
        close();
        if (width == 0u || height == 0u) return LH_ERR_INVALID_ARG;
        @autoreleasepool {
            device_ = MTLCreateSystemDefaultDevice();
            if (device_ == nil) return LH_ERR_IO;
            queue_ = [device_ newCommandQueue];
            if (queue_ == nil) return LH_ERR_IO;

            closed_.store(false, std::memory_order_release);
            locked_.store(false, std::memory_order_release);
            has_window_.store(false, std::memory_order_release);
            is_key_window_.store(false, std::memory_order_release);
            modifiers_ = 0u;
            {
                std::lock_guard<std::mutex> lock(event_mu_);
                events_.clear();
            }
            {
                std::lock_guard<std::mutex> lock(frame_mu_);
                frame_w_ = width;
                frame_h_ = height;
            }

            dispatch_block_t createBlock = ^{
                macos_init_daemon_app_loop();
                input_tracker_.on_focus_loss();
                double max_w = 1280.0;
                double max_h = 720.0;
                NSScreen* screen = [NSScreen mainScreen];
                if (screen != nil) {
                    const NSRect vis = screen.visibleFrame;
                    if (vis.size.width > 0.0 && vis.size.height > 0.0) {
                        max_w = vis.size.width * 0.85;
                        max_h = vis.size.height * 0.85;
                    }
                }
                const auto fitted = compute_aspect_fit_rect(max_w, max_h, width, height);
                const CGFloat win_w = static_cast<CGFloat>(std::max(64.0, std::min(fitted.width, static_cast<double>(width))));
                const CGFloat win_h = static_cast<CGFloat>(std::max(64.0, std::min(fitted.height, static_cast<double>(height))));
                const NSRect frame = NSMakeRect(0.0, 0.0, win_w, win_h);

                window_ = [[NSWindow alloc] initWithContentRect:frame
                                                      styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                                                        backing:NSBackingStoreBuffered
                                                          defer:NO];
                window_.releasedWhenClosed = NO;
                window_.acceptsMouseMovedEvents = YES;
                NSString* nsTitle = [NSString stringWithUTF8String:title.c_str()];
                window_.title = nsTitle != nil ? nsTitle : @"Lighthop Session";

                view_ = [[LHViewerContentView alloc] initWithFrame:NSMakeRect(0.0, 0.0, win_w, win_h)];
                view_.wantsLayer = YES;
                view_.videoWidth = width;
                view_.videoHeight = height;

                CALayer* rootLayer = [CALayer layer];
                CGColorRef bg = CGColorCreateGenericRGB(8.0 / 255.0, 15.0 / 255.0, 29.0 / 255.0, 1.0);
                rootLayer.backgroundColor = bg;
                if (bg != NULL) CGColorRelease(bg);
                view_.layer = rootLayer;

                layer_ = [CAMetalLayer layer];
                layer_.device = device_;
                layer_.pixelFormat = MTLPixelFormatBGRA8Unorm;
                layer_.framebufferOnly = NO;
                [rootLayer addSublayer:layer_];
                view_.videoLayer = layer_;
                [view_ updateVideoLayout];

                auto* self = this;
                view_.onPointerMove = ^(NSPoint loc, double dx, double dy) {
                    self->handle_pointer_move(loc, dx, dy);
                };
                view_.onMouseButton = ^(NSPoint loc, std::uint8_t bit, bool down) {
                    self->handle_mouse_button(loc, bit, down);
                };
                view_.onScroll = ^(double dx, double dy) {
                    self->handle_scroll(dx, dy);
                };
                view_.onKey = ^(std::uint16_t keyCode, bool down) {
                    self->handle_key(keyCode, down);
                };
                view_.onFlagsChanged = ^(std::uint16_t keyCode, NSEventModifierFlags flags) {
                    self->handle_flags_changed(keyCode, flags);
                };

                window_.contentView = view_;

                delegate_ = [[LHSessionWindowDelegate alloc] init];
                delegate_.onBecomeKey = ^{
                    self->is_key_window_.store(true, std::memory_order_release);
                };
                delegate_.onResignKey = ^{
                    self->handle_resign_key();
                };
                delegate_.onCloseRequest = ^{
                    self->closed_.store(true, std::memory_order_release);
                };
                window_.delegate = delegate_;
                [window_ center];
                [window_ makeFirstResponder:view_];
                [NSApp activate];
                [window_ makeKeyAndOrderFront:nil];
                is_key_window_.store(window_.isKeyWindow == YES, std::memory_order_release);
                has_window_.store(window_ != nil, std::memory_order_release);
            };
            if ([NSThread isMainThread]) createBlock();
            else dispatch_sync(dispatch_get_main_queue(), createBlock);
            return has_window_.load(std::memory_order_acquire) ? LH_OK : LH_ERR_IO;
        }
    }

    lh_error_t present(const VideoFrameRaw& frame) override {
        if (layer_ == nil || device_ == nil || queue_ == nil || closed_.load(std::memory_order_acquire)) {
            return LH_ERR_INVALID_STATE;
        }
        const std::size_t expected = static_cast<std::size_t>(frame.width) * static_cast<std::size_t>(frame.height) * 4u;
        if (frame.width == 0u || frame.height == 0u || frame.bgra.size() != expected) {
            return LH_ERR_INVALID_ARG;
        }
        bool size_changed = false;
        {
            std::lock_guard<std::mutex> lock(frame_mu_);
            if (frame_w_ != frame.width || frame_h_ != frame.height) {
                frame_w_ = frame.width;
                frame_h_ = frame.height;
                size_changed = true;
            }
        }
        if (size_changed && view_ != nil) {
            LHViewerContentView* v = view_;
            const std::uint32_t w = frame.width;
            const std::uint32_t h = frame.height;
            dispatch_block_t layoutBlock = ^{
                v.videoWidth = w;
                v.videoHeight = h;
                [v updateVideoLayout];
            };
            if ([NSThread isMainThread]) layoutBlock();
            else dispatch_async(dispatch_get_main_queue(), layoutBlock);
        }
        @autoreleasepool {
            layer_.drawableSize = CGSizeMake(frame.width, frame.height);
            id<CAMetalDrawable> drawable = [layer_ nextDrawable];
            if (drawable == nil) return LH_OK;
            id<MTLTexture> tex = drawable.texture;
            const MTLRegion region = MTLRegionMake2D(0, 0, frame.width, frame.height);
            [tex replaceRegion:region
                   mipmapLevel:0
                     withBytes:frame.bgra.data()
                   bytesPerRow:static_cast<NSUInteger>(frame.width) * 4u];
            id<MTLCommandBuffer> cmd = [queue_ commandBuffer];
            [cmd presentDrawable:drawable];
            [cmd commit];
            return LH_OK;
        }
    }

    bool process_events(const ViewerInput& input) override {
        if (!has_window_.load(std::memory_order_acquire) || closed_.load(std::memory_order_acquire)) return false;
        if ([NSThread isMainThread]) {
            macos_pump_daemon_app_loop(0);
        }
        std::vector<QueuedEvent> batch;
        {
            std::lock_guard<std::mutex> lock(event_mu_);
            batch.swap(events_);
        }
        bool unlocked_in_batch = false;
        for (const auto& ev : batch) {
            switch (ev.kind) {
                case QueuedEvent::Kind::Pointer:
                    if (input.pointer) input.pointer(ev.pointer);
                    break;
                case QueuedEvent::Kind::Key:
                    if (input.key) input.key(ev.key);
                    break;
                case QueuedEvent::Kind::Unlock:
                    unlocked_in_batch = true;
                    if (input.unlock) input.unlock();
                    break;
                case QueuedEvent::Kind::Reset:
                    if (input.reset) input.reset();
                    break;
            }
        }
        if (unlocked_in_batch) {
            apply_mouse_lock(false);
        }
        return !closed_.load(std::memory_order_acquire) && has_window_.load(std::memory_order_acquire);
    }

    lh_error_t set_relative_mouse_lock(bool locked) override {
        if (locked) {
            if (!has_window_.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;
            if (!is_key_window_.load(std::memory_order_acquire)) {
                locked = false;
            } else {
                // Do not re-lock the pointer while an Escape/focus-loss Unlock is still queued.
                std::lock_guard<std::mutex> lock(event_mu_);
                for (const auto& ev : events_) {
                    if (ev.kind == QueuedEvent::Kind::Unlock) {
                        locked = false;
                        break;
                    }
                }
            }
        }
        return apply_mouse_lock(locked);
    }

    void set_on_input_reset(std::function<void()> cb) override {
        std::lock_guard<std::mutex> lock(mu_);
        on_reset_ = std::move(cb);
    }

    void close() noexcept override {
        if (locked_.exchange(false, std::memory_order_acq_rel)) {
            CGAssociateMouseAndMouseCursorPosition(true);
            CGDisplayShowCursor(CGMainDisplayID());
        }
        closed_.store(true, std::memory_order_release);
        has_window_.store(false, std::memory_order_release);
        is_key_window_.store(false, std::memory_order_release);
        trigger_input_reset();
        if (window_ != nil) {
            // Capture ARC handles strongly by value so async teardown never dereferences `this`.
            NSWindow* w = window_;
            LHViewerContentView* v = view_;
            LHSessionWindowDelegate* d = delegate_;
            window_ = nil;
            view_ = nil;
            delegate_ = nil;
            layer_ = nil;
            dispatch_block_t closeBlock = ^{
                v.onPointerMove = nil;
                v.onMouseButton = nil;
                v.onScroll = nil;
                v.onKey = nil;
                v.onFlagsChanged = nil;
                d.onBecomeKey = nil;
                d.onResignKey = nil;
                d.onCloseRequest = nil;
                w.delegate = nil;
                [w close];
            };
            if ([NSThread isMainThread]) {
                input_tracker_.on_focus_loss();
                closeBlock();
            } else {
                dispatch_async(dispatch_get_main_queue(), closeBlock);
            }
        }
        queue_ = nil;
        device_ = nil;
        std::lock_guard<std::mutex> lock(event_mu_);
        events_.clear();
    }

private:
    lh_error_t apply_mouse_lock(bool locked) noexcept {
        if (locked_.exchange(locked, std::memory_order_acq_rel) == locked) return LH_OK;
        const CGError err = CGAssociateMouseAndMouseCursorPosition(!locked);
        if (locked) CGDisplayHideCursor(CGMainDisplayID());
        else CGDisplayShowCursor(CGMainDisplayID());
        return err == kCGErrorSuccess ? LH_OK : LH_ERR_IO;
    }

    void push_event(QueuedEvent ev) {
        std::lock_guard<std::mutex> lock(event_mu_);
        events_.push_back(std::move(ev));
    }

    bool queue_absolute_point(NSPoint loc) {
        if (view_ == nil) return false;
        const NSSize sz = view_.bounds.size;
        std::uint32_t fw = 0u;
        std::uint32_t fh = 0u;
        {
            std::lock_guard<std::mutex> lock(frame_mu_);
            fw = frame_w_;
            fh = frame_h_;
        }
        const auto p = map_view_point_to_remote(loc.x, loc.y, sz.width, sz.height, fw, fh);
        if (p.inside_video) {
            QueuedEvent ev{};
            ev.kind = QueuedEvent::Kind::Pointer;
            ev.pointer = {LH_POINTER_ABSOLUTE, p.abs_x, p.abs_y};
            push_event(ev);
        }
        return p.inside_video;
    }

    void handle_pointer_move(NSPoint loc, double dx, double dy) {
        if (locked_.load(std::memory_order_acquire)) {
            const auto rx = static_cast<std::int32_t>(std::lround(dx));
            const auto ry = static_cast<std::int32_t>(std::lround(dy));
            if (rx != 0 || ry != 0) {
                QueuedEvent ev{};
                ev.kind = QueuedEvent::Kind::Pointer;
                ev.pointer = {LH_POINTER_RELATIVE, rx, ry};
                push_event(ev);
            }
            return;
        }
        (void)queue_absolute_point(loc);
    }

    void handle_mouse_button(NSPoint loc, std::uint8_t bit, bool down) {
        if (!locked_.load(std::memory_order_acquire) && down && !queue_absolute_point(loc)) return;
        QueuedEvent ev{};
        ev.kind = QueuedEvent::Kind::Pointer;
        ev.pointer = {down ? LH_POINTER_BUTTON_DOWN : LH_POINTER_BUTTON_UP, bit, 0};
        push_event(ev);
    }

    void handle_scroll(double dx, double dy) {
        std::int32_t sx = 0;
        std::int32_t sy = 0;
        input_tracker_.accumulate_scroll(dx, dy, 1.0, sx, sy);
        if (sx == 0 && sy == 0) return;
        QueuedEvent ev{};
        ev.kind = QueuedEvent::Kind::Pointer;
        ev.pointer = {LH_POINTER_SCROLL, sx, sy};
        push_event(ev);
    }

    void handle_key(std::uint16_t keycode, bool down) {
        const std::uint16_t hid = macos_keycode_to_hid(keycode);
        if (hid == 0u) return;
        if (hid == 41u && ((down && locked_.load(std::memory_order_acquire)) || (!down && input_tracker_.unlocking()))) {
            input_tracker_.set_unlocking(down);
            if (down) {
                (void)apply_mouse_lock(false);
                push_event(QueuedEvent{QueuedEvent::Kind::Unlock, {}, {}});
                push_event(QueuedEvent{QueuedEvent::Kind::Reset, {}, {}});
            }
            return;
        }
        if (hid >= input::kHidLCtrl && hid <= input::kHidRGui) {
            const auto mask = static_cast<std::uint8_t>(1u << (hid - input::kHidLCtrl));
            if (down) modifiers_ |= mask;
            else modifiers_ &= static_cast<std::uint8_t>(~mask);
        }
        QueuedEvent ev{};
        ev.kind = QueuedEvent::Kind::Key;
        ev.key = {hid, down, modifiers_, 1u};
        push_event(ev);
    }

    void handle_flags_changed(std::uint16_t keycode, NSEventModifierFlags flags) {
        NSEventModifierFlags flag = 0;
        if (!modifier_flag_for_keycode(keycode, flag)) return;
        const bool down = (flags & flag) != 0;
        handle_key(keycode, down);
    }

    void handle_resign_key() {
        is_key_window_.store(false, std::memory_order_release);
        modifiers_ = 0u;
        input_tracker_.on_focus_loss();
        if (locked_.load(std::memory_order_acquire)) {
            (void)apply_mouse_lock(false);
            push_event(QueuedEvent{QueuedEvent::Kind::Unlock, {}, {}});
        }
        // Keep reset queued so AppKit main thread never locks session_mu_.
        push_event(QueuedEvent{QueuedEvent::Kind::Reset, {}, {}});
    }

    void trigger_input_reset() noexcept {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(mu_);
            cb = on_reset_;
        }
        if (cb) cb();
    }

    id<MTLDevice> device_ = nil;
    id<MTLCommandQueue> queue_ = nil;
    NSWindow* window_ = nil;
    LHViewerContentView* view_ = nil;
    CAMetalLayer* layer_ = nil;
    LHSessionWindowDelegate* delegate_ = nil;
    std::atomic<bool> has_window_{false};
    std::atomic<bool> is_key_window_{false};
    std::atomic<bool> locked_{false};
    std::atomic<bool> closed_{false};
    // Accessed exclusively on the AppKit main thread.
    ViewerInputTracker input_tracker_;
    std::uint8_t modifiers_ = 0u;
    std::mutex mu_;
    std::function<void()> on_reset_;
    std::mutex frame_mu_;
    std::uint32_t frame_w_ = 0u;
    std::uint32_t frame_h_ = 0u;
    std::mutex event_mu_;
    std::vector<QueuedEvent> events_;
};

}

std::unique_ptr<ViewerWindow> create_viewer_window() {
    return std::make_unique<MacSessionWindow>();
}

}
