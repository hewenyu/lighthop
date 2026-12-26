#include "lighthop/platform.hpp"

#import <AppKit/AppKit.h>
#import <AudioToolbox/AudioToolbox.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>

#include <cstring>
#include <functional>
#include <mutex>

@interface LHSessionWindowDelegate : NSObject <NSWindowDelegate>
@property (nonatomic, copy) void (^onResignKey)(void);
@end

@implementation LHSessionWindowDelegate
- (void)windowDidResignKey:(NSNotification*)notification {
    (void)notification;
    if (self.onResignKey) self.onResignKey();
}
@end

namespace lighthop::platform {

namespace {

class MacSessionWindow final : public ISessionWindow {
public:
    ~MacSessionWindow() override { close(); }

    lh_error_t open(const std::string& title, std::uint32_t width, std::uint32_t height) override {
        close();
        @autoreleasepool {
            device_ = MTLCreateSystemDefaultDevice();
            if (device_ == nil) return LH_ERR_IO;
            queue_ = [device_ newCommandQueue];
            CVMetalTextureCacheRef cache = NULL;
            (void)CVMetalTextureCacheCreate(kCFAllocatorDefault, NULL, device_, NULL, &cache);
            tex_cache_ = cache;

            const NSRect frame = NSMakeRect(0, 0, width > 0 ? width : 1280, height > 0 ? height : 720);
            dispatch_block_t createBlock = ^{
                window_ = [[NSWindow alloc] initWithContentRect:frame
                                                      styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                                                        backing:NSBackingStoreBuffered
                                                          defer:NO];
                window_.title = [NSString stringWithUTF8String:title.c_str()] ?: @"Lighthop Session";
                layer_ = [CAMetalLayer layer];
                layer_.device = device_;
                layer_.pixelFormat = MTLPixelFormatBGRA8Unorm;
                layer_.framebufferOnly = NO;
                NSView* cv = window_.contentView;
                cv.wantsLayer = YES;
                cv.layer = layer_;

                delegate_ = [[LHSessionWindowDelegate alloc] init];
                auto* self = this;
                delegate_.onResignKey = ^{
                    self->trigger_input_reset();
                };
                window_.delegate = delegate_;
                [window_ center];
                [window_ makeKeyAndOrderFront:nil];
            };
            if ([NSThread isMainThread]) createBlock();
            else dispatch_sync(dispatch_get_main_queue(), createBlock);
            return LH_OK;
        }
    }

    lh_error_t present(const VideoFrameRaw& frame) override {
        if (layer_ == nil || device_ == nil || queue_ == nil ||
            frame.width == 0u || frame.height == 0u ||
            frame.bgra.size() < static_cast<std::size_t>(frame.width) * frame.height * 4u) {
            return LH_ERR_INVALID_ARG;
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

    lh_error_t set_relative_mouse_lock(bool locked) override {
        if (locked_ == locked) return LH_OK;
        locked_ = locked;
        const CGError err = CGAssociateMouseAndMouseCursorPosition(!locked);
        if (locked) CGDisplayHideCursor(CGMainDisplayID());
        else CGDisplayShowCursor(CGMainDisplayID());
        return err == kCGErrorSuccess ? LH_OK : LH_ERR_IO;
    }

    void set_on_input_reset(std::function<void()> cb) override {
        std::lock_guard<std::mutex> lock(mu_);
        on_reset_ = std::move(cb);
    }

    void close() noexcept override {
        if (locked_) {
            CGAssociateMouseAndMouseCursorPosition(true);
            CGDisplayShowCursor(CGMainDisplayID());
            locked_ = false;
        }
        trigger_input_reset();
        if (window_ != nil) {
            NSWindow* w = window_;
            window_ = nil;
            delegate_ = nil;
            layer_ = nil;
            dispatch_block_t closeBlock = ^{ [w close]; };
            if ([NSThread isMainThread]) closeBlock();
            else dispatch_sync(dispatch_get_main_queue(), closeBlock);
        }
        if (tex_cache_ != NULL) {
            CFRelease(tex_cache_);
            tex_cache_ = NULL;
        }
        queue_ = nil;
        device_ = nil;
    }

private:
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
    CVMetalTextureCacheRef tex_cache_ = NULL;
    NSWindow* window_ = nil;
    CAMetalLayer* layer_ = nil;
    LHSessionWindowDelegate* delegate_ = nil;
    bool locked_ = false;
    std::mutex mu_;
    std::function<void()> on_reset_;
};

}

std::unique_ptr<ISessionWindow> create_platform_session_window() {
    return std::make_unique<MacSessionWindow>();
}

}
