#include "lighthop/platform.hpp"

#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Foundation/Foundation.h>

#include <atomic>

namespace lighthop::platform {

namespace {

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
class MacInputInjector final : public IInputInjector {
public:
    MacInputInjector() : event_source_(CGEventSourceCreate(kCGEventSourceStatePrivate)) {}
    ~MacInputInjector() override {
        if (event_source_ != NULL) {
            CFRelease(event_source_);
            event_source_ = NULL;
        }
    }

    PermissionDiagnostic check_permissions() const override {
        PermissionDiagnostic d{};
        d.screen_capture_ok = CGPreflightScreenCaptureAccess();
        d.accessibility_ok = AXIsProcessTrusted();
        if (!d.accessibility_ok) {
            d.message = "Accessibility permission required in System Settings > Privacy & Security";
        }
        return d;
    }

    lh_error_t inject_key(std::uint16_t hid_usage, bool pressed) override {
        if (!AXIsProcessTrusted()) return LH_ERR_PERMISSION_DENIED;
        const auto kc = hid_to_macos_keycode(hid_usage);
        if (!kc.has_value()) return LH_ERR_INVALID_ARG;
        CGEventRef ev = CGEventCreateKeyboardEvent(event_source_, static_cast<CGKeyCode>(*kc), pressed);
        if (ev == NULL) return LH_ERR_IO;
        CGEventPost(kCGHIDEventTap, ev);
        CFRelease(ev);
        return LH_OK;
    }

    lh_error_t inject_mouse_button(std::uint8_t button_bit, bool pressed) override {
        if (!AXIsProcessTrusted()) return LH_ERR_PERMISSION_DENIED;
        CGEventRef current = CGEventCreate(event_source_);
        const CGPoint loc = current != NULL ? CGEventGetLocation(current) : CGPointZero;
        if (current != NULL) CFRelease(current);

        CGEventType type = kCGEventLeftMouseDown;
        CGMouseButton btn = kCGMouseButtonLeft;
        std::uint8_t tracked = button_bit;
        if (button_bit == input::kMouseRight) {
            type = pressed ? kCGEventRightMouseDown : kCGEventRightMouseUp;
            btn = kCGMouseButtonRight;
        } else if (button_bit == input::kMouseMiddle) {
            type = pressed ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
            btn = kCGMouseButtonCenter;
        } else if (button_bit == input::kMouseBack) {
            type = pressed ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
            btn = static_cast<CGMouseButton>(3);
        } else if (button_bit == input::kMouseFwd) {
            type = pressed ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
            btn = static_cast<CGMouseButton>(4);
        } else {
            tracked = input::kMouseLeft;
            type = pressed ? kCGEventLeftMouseDown : kCGEventLeftMouseUp;
            btn = kCGMouseButtonLeft;
        }
        if (pressed) pressed_buttons_.fetch_or(tracked, std::memory_order_relaxed);
        else pressed_buttons_.fetch_and(static_cast<std::uint8_t>(~tracked), std::memory_order_relaxed);
        CGEventRef ev = CGEventCreateMouseEvent(event_source_, type, loc, btn);
        if (ev == NULL) return LH_ERR_IO;
        if (button_bit == input::kMouseBack || button_bit == input::kMouseFwd) {
            CGEventSetIntegerValueField(ev, kCGMouseEventButtonNumber, static_cast<int64_t>(btn));
        }
        CGEventPost(kCGHIDEventTap, ev);
        CFRelease(ev);
        return LH_OK;
    }

    lh_error_t inject_mouse_motion(std::int32_t dx, std::int32_t dy, bool is_absolute, std::uint16_t abs_x, std::uint16_t abs_y) override {
        if (!AXIsProcessTrusted()) return LH_ERR_PERMISSION_DENIED;
        CGPoint loc = CGPointZero;
        if (is_absolute) {
            const CGRect bounds = CGDisplayBounds(CGMainDisplayID());
            if (bounds.size.width <= 0.0 || bounds.size.height <= 0.0) return LH_ERR_IO;
            const double max_dx = bounds.size.width > 1.0 ? bounds.size.width - 1.0 : 0.0;
            const double max_dy = bounds.size.height > 1.0 ? bounds.size.height - 1.0 : 0.0;
            loc.x = bounds.origin.x + (static_cast<double>(abs_x) / 65535.0) * max_dx;
            loc.y = bounds.origin.y + (static_cast<double>(abs_y) / 65535.0) * max_dy;
        } else {
            CGEventRef cur = CGEventCreate(event_source_);
            loc = cur != NULL ? CGEventGetLocation(cur) : CGPointZero;
            if (cur != NULL) CFRelease(cur);
            loc.x += static_cast<double>(dx);
            loc.y += static_cast<double>(dy);
        }
        const std::uint8_t held = pressed_buttons_.load(std::memory_order_relaxed);
        CGEventType type = kCGEventMouseMoved;
        CGMouseButton btn = kCGMouseButtonLeft;
        if ((held & input::kMouseLeft) != 0u) {
            type = kCGEventLeftMouseDragged;
            btn = kCGMouseButtonLeft;
        } else if ((held & input::kMouseRight) != 0u) {
            type = kCGEventRightMouseDragged;
            btn = kCGMouseButtonRight;
        } else if ((held & input::kMouseMiddle) != 0u) {
            type = kCGEventOtherMouseDragged;
            btn = kCGMouseButtonCenter;
        } else if ((held & input::kMouseBack) != 0u) {
            type = kCGEventOtherMouseDragged;
            btn = static_cast<CGMouseButton>(3);
        } else if ((held & input::kMouseFwd) != 0u) {
            type = kCGEventOtherMouseDragged;
            btn = static_cast<CGMouseButton>(4);
        }
        CGEventRef ev = CGEventCreateMouseEvent(event_source_, type, loc, btn);
        if (ev == NULL) return LH_ERR_IO;
        if (type == kCGEventOtherMouseDragged) {
            CGEventSetIntegerValueField(ev, kCGMouseEventButtonNumber, static_cast<int64_t>(btn));
        }
        if (!is_absolute) {
            CGEventSetIntegerValueField(ev, kCGMouseEventDeltaX, dx);
            CGEventSetIntegerValueField(ev, kCGMouseEventDeltaY, dy);
        }
        CGEventPost(kCGHIDEventTap, ev);
        CFRelease(ev);
        return LH_OK;
    }

    lh_error_t inject_scroll(std::int32_t wheel_x, std::int32_t wheel_y) override {
        if (!AXIsProcessTrusted()) return LH_ERR_PERMISSION_DENIED;
        CGEventRef ev = CGEventCreateScrollWheelEvent2(event_source_, kCGScrollEventUnitLine, 2, wheel_y, wheel_x, 0);
        if (ev == NULL) return LH_ERR_IO;
        CGEventPost(kCGHIDEventTap, ev);
        CFRelease(ev);
        return LH_OK;
    }

private:
    CGEventSourceRef event_source_ = NULL;
    std::atomic<std::uint8_t> pressed_buttons_{0};
};
#endif

class MacClipboardProvider final : public IClipboardProvider {
public:
    lh_error_t read_text(std::string& out_utf8, std::uint64_t& out_seq, bool& out_sensitive) override {
        out_utf8.clear();
        out_sensitive = false;
        @autoreleasepool {
            NSPasteboard* pb = [NSPasteboard generalPasteboard];
            out_seq = static_cast<std::uint64_t>(pb.changeCount);
            NSArray<NSPasteboardType>* types = pb.types;
            for (NSPasteboardType t in types) {
                const char* utf8 = [t UTF8String];
                if (utf8 != nullptr && is_concealed_clipboard_type(utf8)) {
                    out_sensitive = true;
                    return LH_OK;
                }
            }
            NSString* str = [pb stringForType:NSPasteboardTypeString];
            if (str != nil) {
                const char* utf8 = [str UTF8String];
                if (utf8 != nullptr) out_utf8 = utf8;
            }
            return LH_OK;
        }
    }

    lh_error_t write_text(std::string_view utf8, std::uint64_t& out_seq) override {
        @autoreleasepool {
            NSPasteboard* pb = [NSPasteboard generalPasteboard];
            [pb clearContents];
            NSString* s = [[NSString alloc] initWithBytes:utf8.data() length:utf8.size() encoding:NSUTF8StringEncoding];
            if (s != nil) {
                [pb setString:s forType:NSPasteboardTypeString];
            }
            out_seq = static_cast<std::uint64_t>(pb.changeCount);
            return LH_OK;
        }
    }
};

}

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
std::unique_ptr<IInputInjector> create_platform_input_injector() {
    return std::make_unique<MacInputInjector>();
}
#endif

std::unique_ptr<IClipboardProvider> create_platform_clipboard_provider() {
    return std::make_unique<MacClipboardProvider>();
}

}
