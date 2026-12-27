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
@property (nonatomic, copy) void (^onVideo)(const lighthop::platform::VideoFrameRaw&);
@property (nonatomic, copy) void (^onAudio)(const lighthop::platform::AudioChunkPcm&);
@end

API_AVAILABLE(macos(12.3))
@implementation LHStreamOutput

- (void)stream:(SCStream*)stream didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer ofType:(SCStreamOutputType)type {
    (void)stream;
    if (!CMSampleBufferDataIsReady(sampleBuffer)) return;

    if (type == SCStreamOutputTypeScreen && self.onVideo) {
        CVImageBufferRef img = CMSampleBufferGetImageBuffer(sampleBuffer);
        if (img == NULL) return;
        CVPixelBufferLockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
        const std::size_t width = CVPixelBufferGetWidth(img);
        const std::size_t height = CVPixelBufferGetHeight(img);
        const std::size_t bpr = CVPixelBufferGetBytesPerRow(img);
        const auto* base = static_cast<const std::uint8_t*>(CVPixelBufferGetBaseAddress(img));
        if (base != nullptr && width > 0 && height > 0) {
            lighthop::platform::VideoFrameRaw frame{};
            frame.width = static_cast<std::uint32_t>(width);
            frame.height = static_cast<std::uint32_t>(height);
            frame.pts_us = steady_now_us();
            frame.bgra.resize(width * height * 4u);
            for (std::size_t y = 0; y < height; ++y) {
                std::memcpy(frame.bgra.data() + y * width * 4u, base + y * bpr, width * 4u);
            }
            self.onVideo(frame);
        }
        CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
    } else if (type == SCStreamOutputTypeAudio && self.onAudio) {
        AudioBufferList abl{};
        CMBlockBufferRef block = NULL;
        const OSStatus st = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sampleBuffer, NULL, &abl, sizeof(abl), NULL, NULL, 0, &block);
        if (st == noErr && abl.mNumberBuffers > 0 && abl.mBuffers[0].mData != NULL) {
            const auto* fptr = static_cast<const float*>(abl.mBuffers[0].mData);
            const std::size_t n_floats = abl.mBuffers[0].mDataByteSize / sizeof(float);
            lighthop::platform::AudioChunkPcm chunk{};
            chunk.sample_rate = 48000;
            chunk.channels = 2;
            chunk.pts_us = steady_now_us();
            chunk.samples.resize(n_floats);
            for (std::size_t i = 0; i < n_floats; ++i) {
                float s = fptr[i];
                if (s > 1.0f) s = 1.0f;
                if (s < -1.0f) s = -1.0f;
                chunk.samples[i] = static_cast<std::int16_t>(s * 32767.0f);
            }
            self.onAudio(chunk);
        }
        if (block != NULL) CFRelease(block);
    }
}

@end

namespace lighthop::platform {

namespace {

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
            info.width = static_cast<std::uint32_t>(CGDisplayPixelsWide(ids[i]));
            info.height = static_cast<std::uint32_t>(CGDisplayPixelsHigh(ids[i]));
            info.scale_factor = 1.0;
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
                const double src_w = chosen.width > 0 ? static_cast<double>(chosen.width) : 1280.0;
                const double src_h = chosen.height > 0 ? static_cast<double>(chosen.height) : 720.0;
                const double scale = std::min({1.0, 1600.0 / src_w, 900.0 / src_h});
                std::size_t dst_w = static_cast<std::size_t>(std::lround(src_w * scale));
                std::size_t dst_h = static_cast<std::size_t>(std::lround(src_h * scale));
                dst_w = std::max<std::size_t>(2u, dst_w & ~static_cast<std::size_t>(1u));
                dst_h = std::max<std::size_t>(2u, dst_h & ~static_cast<std::size_t>(1u));
                cfg.width = dst_w;
                cfg.height = dst_h;
                cfg.pixelFormat = kCVPixelFormatType_32BGRA;
                cfg.minimumFrameInterval = CMTimeMake(1, static_cast<int32_t>(fps > 0 ? fps : 60u));
                cfg.showsCursor = YES;

                LHStreamOutput* out_delegate = [[LHStreamOutput alloc] init];
                auto cb = std::move(on_frame);
                out_delegate.onVideo = ^(const VideoFrameRaw& f) {
                    if (cb) cb(f);
                };
                SCStream* s = [[SCStream alloc] initWithFilter:filter configuration:cfg delegate:nil];
                NSError* addErr = nil;
                if (![s addStreamOutput:out_delegate type:SCStreamOutputTypeScreen sampleHandlerQueue:dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0) error:&addErr]) {
                    return LH_ERR_IO;
                }
                __block BOOL started = NO;
                dispatch_semaphore_t startSem = dispatch_semaphore_create(0);
                [s startCaptureWithCompletionHandler:^(NSError* error) {
                    started = (error == nil);
                    dispatch_semaphore_signal(startSem);
                }];
                (void)dispatch_semaphore_wait(startSem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
                if (!started) return LH_ERR_IO;
                stream_ = s;
                output_ = out_delegate;
                return LH_OK;
            }
        }
        return LH_ERR_UNSUPPORTED_ROLE;
    }

    void stop() noexcept override {
        if (@available(macOS 12.3, *)) {
            if (stream_ != nil) {
                SCStream* s = stream_;
                stream_ = nil;
                output_ = nil;
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                [s stopCaptureWithCompletionHandler:^(NSError*) {
                    dispatch_semaphore_signal(sem);
                }];
                (void)dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
            }
        }
    }

private:
    id stream_ = nil;
    id output_ = nil;
};

class MacAudioCapturer final : public IAudioCapturer {
public:
    ~MacAudioCapturer() override { stop(); }

    lh_error_t start(std::function<void(const AudioChunkPcm&)> on_audio) override {
        stop();
        if (!CGPreflightScreenCaptureAccess()) return LH_ERR_PERMISSION_DENIED;
        if (@available(macOS 13.0, *)) {
            @autoreleasepool {
                __block SCDisplay* chosen = nil;
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                [SCShareableContent getShareableContentWithCompletionHandler:^(SCShareableContent* content, NSError* error) {
                    if (error == nil && content != nil && content.displays.count > 0) {
                        chosen = content.displays.firstObject;
                    }
                    dispatch_semaphore_signal(sem);
                }];
                if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)) != 0 || chosen == nil) {
                    return LH_ERR_IO;
                }
                SCContentFilter* filter = [[SCContentFilter alloc] initWithDisplay:chosen excludingWindows:@[]];
                SCStreamConfiguration* cfg = [[SCStreamConfiguration alloc] init];
                cfg.capturesAudio = YES;
                cfg.sampleRate = 48000;
                cfg.channelCount = 2;
                cfg.excludesCurrentProcessAudio = YES;

                LHStreamOutput* out_delegate = [[LHStreamOutput alloc] init];
                auto cb = std::move(on_audio);
                out_delegate.onAudio = ^(const AudioChunkPcm& chunk) {
                    if (cb) cb(chunk);
                };
                SCStream* s = [[SCStream alloc] initWithFilter:filter configuration:cfg delegate:nil];
                NSError* addErr = nil;
                if (![s addStreamOutput:out_delegate type:SCStreamOutputTypeAudio sampleHandlerQueue:dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0) error:&addErr]) {
                    return LH_ERR_IO;
                }
                __block BOOL started = NO;
                dispatch_semaphore_t startSem = dispatch_semaphore_create(0);
                [s startCaptureWithCompletionHandler:^(NSError* error) {
                    started = (error == nil);
                    dispatch_semaphore_signal(startSem);
                }];
                (void)dispatch_semaphore_wait(startSem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
                if (!started) return LH_ERR_IO;
                stream_ = s;
                output_ = out_delegate;
                return LH_OK;
            }
        }
        return LH_ERR_UNSUPPORTED_ROLE;
    }

    void stop() noexcept override {
        if (@available(macOS 12.3, *)) {
            if (stream_ != nil) {
                SCStream* s = stream_;
                stream_ = nil;
                output_ = nil;
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                [s stopCaptureWithCompletionHandler:^(NSError*) {
                    dispatch_semaphore_signal(sem);
                }];
                (void)dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
            }
        }
    }

private:
    id stream_ = nil;
    id output_ = nil;
};

}

std::unique_ptr<IScreenCapturer> create_platform_screen_capturer() {
    return std::make_unique<MacScreenCapturer>();
}

std::unique_ptr<IAudioCapturer> create_platform_audio_capturer() {
    return std::make_unique<MacAudioCapturer>();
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
