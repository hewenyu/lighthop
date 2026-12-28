#include "lighthop/platform.hpp"

#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstring>
#include <mutex>

namespace {

std::uint64_t steady_now_us() noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

}

API_AVAILABLE(macos(12.3))
@interface LHStreamOutput : NSObject <SCStreamOutput>
@property (atomic, copy) void (^onVideo)(const lighthop::platform::VideoFrameRaw&);
@end

API_AVAILABLE(macos(12.3))
@implementation LHStreamOutput

- (void)stream:(SCStream*)stream didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer ofType:(SCStreamOutputType)type {
    (void)stream;
    if (!CMSampleBufferDataIsReady(sampleBuffer)) return;

    void (^cb)(const lighthop::platform::VideoFrameRaw&) = self.onVideo;
    if (type == SCStreamOutputTypeScreen && cb) {
        CVImageBufferRef img = CMSampleBufferGetImageBuffer(sampleBuffer);
        if (img == NULL) return;
        if (CVPixelBufferLockBaseAddress(img, kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) return;
        const std::size_t width = CVPixelBufferGetWidth(img);
        const std::size_t height = CVPixelBufferGetHeight(img);
        const std::size_t bpr = CVPixelBufferGetBytesPerRow(img);
        const auto* base = static_cast<const std::uint8_t*>(CVPixelBufferGetBaseAddress(img));
        if (base != nullptr && width > 0 && height > 0 && bpr >= width * 4u) {
            lighthop::platform::VideoFrameRaw frame{};
            frame.width = static_cast<std::uint32_t>(width);
            frame.height = static_cast<std::uint32_t>(height);
            frame.pts_us = steady_now_us();
            frame.bgra.resize(width * height * 4u);
            for (std::size_t y = 0; y < height; ++y) {
                std::memcpy(frame.bgra.data() + y * width * 4u, base + y * bpr, width * 4u);
            }
            CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
            cb(frame);
            return;
        }
        CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
    }
}

@end

namespace lighthop::platform {

namespace {

double display_pixel_scale(CGDirectDisplayID display_id) noexcept {
    const std::size_t point_w = CGDisplayPixelsWide(display_id);
    if (point_w == 0u) return 1.0;
    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(display_id);
    if (mode == NULL) return 1.0;
    const std::size_t pixel_w = CGDisplayModeGetPixelWidth(mode);
    CGDisplayModeRelease(mode);
    if (pixel_w == 0u) return 1.0;
    return static_cast<double>(pixel_w) / static_cast<double>(point_w);
}

class MacScreenCapturer final : public IScreenCapturer {
public:
    ~MacScreenCapturer() override { stop(); }

    PermissionDiagnostic check_permissions() const override {
        PermissionDiagnostic d{};
        d.screen_capture_ok = CGPreflightScreenCaptureAccess();
        d.accessibility_ok = AXIsProcessTrusted();
        if (!d.screen_capture_ok) {
            d.message = "Screen Recording permission required in System Settings > Privacy & Security";
        }
        return d;
    }

    std::vector<DisplayInfo> list_displays() const override {
        std::vector<DisplayInfo> out;
        uint32_t count = 0;
        if (CGGetActiveDisplayList(0, nullptr, &count) != kCGErrorSuccess || count == 0) {
            return out;
        }
        std::vector<CGDirectDisplayID> ids(count);
        if (CGGetActiveDisplayList(count, ids.data(), &count) != kCGErrorSuccess) {
            return out;
        }
        const CGDirectDisplayID main_id = CGMainDisplayID();
        for (uint32_t i = 0; i < count; ++i) {
            DisplayInfo info{};
            info.id = std::to_string(ids[i]);
            info.name = (ids[i] == main_id) ? "Primary Display" : ("Display " + std::to_string(ids[i]));
            const double scale = display_pixel_scale(ids[i]);
            info.scale_factor = scale;
            CGDisplayModeRef mode = CGDisplayCopyDisplayMode(ids[i]);
            if (mode != NULL) {
                info.width = static_cast<std::uint32_t>(CGDisplayModeGetPixelWidth(mode));
                info.height = static_cast<std::uint32_t>(CGDisplayModeGetPixelHeight(mode));
                CGDisplayModeRelease(mode);
            } else {
                info.width = static_cast<std::uint32_t>(std::lround(static_cast<double>(CGDisplayPixelsWide(ids[i])) * scale));
                info.height = static_cast<std::uint32_t>(std::lround(static_cast<double>(CGDisplayPixelsHigh(ids[i])) * scale));
            }
            info.primary = (ids[i] == main_id);
            out.push_back(std::move(info));
        }
        return out;
    }

    lh_error_t start(const std::string& display_id, std::uint32_t fps, std::function<void(const VideoFrameRaw&)> on_frame) override {
        stop();
        if (!CGPreflightScreenCaptureAccess()) {
            return LH_ERR_PERMISSION_DENIED;
        }
        if (@available(macOS 12.3, *)) {
            @autoreleasepool {
                __block SCDisplay* chosen = nil;
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                [SCShareableContent getShareableContentWithCompletionHandler:^(SCShareableContent* content, NSError* error) {
                    if (error == nil && content != nil) {
                        for (SCDisplay* d in content.displays) {
                            if (display_id.empty() || std::to_string(d.displayID) == display_id) {
                                chosen = d;
                                break;
                            }
                        }
                        if (chosen == nil && content.displays.count > 0) {
                            chosen = content.displays.firstObject;
                        }
                    }
                    dispatch_semaphore_signal(sem);
                }];
                if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)) != 0 || chosen == nil) {
                    return LH_ERR_IO;
                }
                SCContentFilter* filter = [[SCContentFilter alloc] initWithDisplay:chosen excludingWindows:@[]];
                SCStreamConfiguration* cfg = [[SCStreamConfiguration alloc] init];
                double pixel_scale = display_pixel_scale(chosen.displayID);
                if (@available(macOS 14.0, *)) {
                    const double filter_scale = static_cast<double>(filter.pointPixelScale);
                    if (filter_scale > 0.0) pixel_scale = filter_scale;
                }
                const double src_w = (chosen.width > 0 ? static_cast<double>(chosen.width) : 1280.0) * pixel_scale;
                const double src_h = (chosen.height > 0 ? static_cast<double>(chosen.height) : 720.0) * pixel_scale;
                const double scale = std::min({1.0, 1920.0 / src_w, 1080.0 / src_h});
                std::size_t dst_w = static_cast<std::size_t>(std::lround(src_w * scale));
                std::size_t dst_h = static_cast<std::size_t>(std::lround(src_h * scale));
                dst_w = std::max<std::size_t>(2u, dst_w & ~static_cast<std::size_t>(1u));
                dst_h = std::max<std::size_t>(2u, dst_h & ~static_cast<std::size_t>(1u));
                cfg.width = dst_w;
                cfg.height = dst_h;
                cfg.pixelFormat = kCVPixelFormatType_32BGRA;
                cfg.minimumFrameInterval = CMTimeMake(1, static_cast<int32_t>(fps > 0 ? fps : 60u));
                cfg.showsCursor = YES;

                dispatch_queue_t q = dispatch_queue_create("io.lighthop.scstream", DISPATCH_QUEUE_SERIAL);
                LHStreamOutput* out_delegate = [[LHStreamOutput alloc] init];
                auto cb = std::move(on_frame);
                out_delegate.onVideo = ^(const VideoFrameRaw& f) {
                    if (cb) cb(f);
                };
                SCStream* s = [[SCStream alloc] initWithFilter:filter configuration:cfg delegate:nil];
                NSError* addErr = nil;
                if (![s addStreamOutput:out_delegate type:SCStreamOutputTypeScreen sampleHandlerQueue:q error:&addErr]) {
                    out_delegate.onVideo = nil;
                    return LH_ERR_IO;
                }
                __block BOOL started = NO;
                dispatch_semaphore_t startSem = dispatch_semaphore_create(0);
                [s startCaptureWithCompletionHandler:^(NSError* error) {
                    started = (error == nil);
                    dispatch_semaphore_signal(startSem);
                }];
                const long wait_rc = dispatch_semaphore_wait(startSem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
                if (wait_rc != 0 || !started) {
                    out_delegate.onVideo = nil;
                    dispatch_semaphore_t stopSem = dispatch_semaphore_create(0);
                    [s stopCaptureWithCompletionHandler:^(NSError*) {
                        dispatch_semaphore_signal(stopSem);
                    }];
                    (void)dispatch_semaphore_wait(stopSem, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
                    dispatch_sync(q, ^{});
                    return LH_ERR_IO;
                }
                stream_ = s;
                output_ = out_delegate;
                capture_queue_ = q;
                return LH_OK;
            }
        }
        return LH_ERR_UNSUPPORTED_ROLE;
    }

    void stop() noexcept override {
        if (@available(macOS 12.3, *)) {
            if (stream_ != nil) {
                SCStream* s = stream_;
                LHStreamOutput* out_delegate = output_;
                dispatch_queue_t q = capture_queue_;
                stream_ = nil;
                output_ = nil;
                capture_queue_ = nil;
                if (out_delegate != nil) {
                    out_delegate.onVideo = nil;
                }
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                [s stopCaptureWithCompletionHandler:^(NSError*) {
                    dispatch_semaphore_signal(sem);
                }];
                (void)dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
                if (q != nil) {
                    dispatch_sync(q, ^{});
                }
            }
        }
    }

private:
    id stream_ = nil;
    id output_ = nil;
    dispatch_queue_t capture_queue_ = nil;
};

}

std::unique_ptr<IScreenCapturer> create_platform_screen_capturer() {
    return std::make_unique<MacScreenCapturer>();
}

lh_error_t open_host_permission_settings(std::string_view target) {
    if (target == "screen_capture") {
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                if (!CGPreflightScreenCaptureAccess()) {
                    (void)CGRequestScreenCaptureAccess();
                }
                NSURL* url = [NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"];
                if (url != nil) {
                    [[NSWorkspace sharedWorkspace] openURL:url];
                }
            }
        });
        return LH_OK;
    }
    if (target == "accessibility") {
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                if (!AXIsProcessTrusted()) {
                    NSDictionary* opts = @{(__bridge NSString*)kAXTrustedCheckOptionPrompt: @YES};
                    (void)AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)opts);
                }
                NSURL* url = [NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"];
                if (url != nil) {
                    [[NSWorkspace sharedWorkspace] openURL:url];
                }
            }
        });
        return LH_OK;
    }
    return LH_ERR_INVALID_ARG;
}

}
