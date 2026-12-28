#import "LighthopCoreBridge.h"
#import <AVFoundation/AVFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <VideoToolbox/VideoToolbox.h>
#import <dispatch/dispatch.h>

#include "lighthop/platform.hpp"
#include "lighthop_core.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstdint>
#include <fstream>
#include <memory>
#include <mutex>
#include <span>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr uint64_t kPliThrottleNs = 500ULL * 1000ULL * 1000ULL;

uint64_t monotonic_now_ns() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

struct BridgeState {
    // Lock order: _lifecycleMu -> _stateMu -> engine_mu -> media_mu.
    // Video sink callbacks acquire only media_mu and never invoke lh_engine_* directly.
    std::mutex engine_mu;
    lh_engine_t* engine = nullptr;
    bool stopping = false;
    dispatch_queue_t pli_queue = nil;

    std::mutex media_mu;
    CMVideoFormatDescriptionRef format_desc = nullptr;
    std::vector<std::vector<std::uint8_t>> sps;
    std::vector<std::vector<std::uint8_t>> pps;
    uint64_t generation = 0;
    bool waiting_for_keyframe = true;
    int last_emitted_width = 0;
    int last_emitted_height = 0;
    __weak AVSampleBufferDisplayLayer *display_layer = nil;
    LighthopVideoSizeHandler video_size_handler = nil;

    std::atomic<uint64_t> last_pli_ns{0};

    BridgeState() = default;
    BridgeState(const BridgeState&) = delete;
    BridgeState& operator=(const BridgeState&) = delete;

    ~BridgeState() {
        if (format_desc != nullptr) {
            CFRelease(format_desc);
            format_desc = nullptr;
        }
    }
};

void reset_media_state_locked(BridgeState& state) {
    ++state.generation;
    state.waiting_for_keyframe = true;
    state.last_emitted_width = 0;
    state.last_emitted_height = 0;
    state.sps.clear();
    state.pps.clear();
    if (state.format_desc != nullptr) {
        CFRelease(state.format_desc);
        state.format_desc = nullptr;
    }
}

void schedule_keyframe(const std::shared_ptr<BridgeState>& state, bool force) {
    if (!state || state->pli_queue == nil) {
        return;
    }
    const uint64_t now = monotonic_now_ns();
    uint64_t last = state->last_pli_ns.load(std::memory_order_acquire);
    if (!force && last != 0u && now >= last && (now - last) < kPliThrottleNs) {
        return;
    }
    if (!state->last_pli_ns.compare_exchange_strong(last, now, std::memory_order_acq_rel)) {
        return;
    }
    dispatch_async(state->pli_queue, ^{
        std::lock_guard<std::mutex> lock(state->engine_mu);
        if (state->engine != nullptr && !state->stopping) {
            (void)lh_engine_request_keyframe(state->engine);
        }
    });
}

bool rebuild_format_desc_locked(BridgeState& state) {
    std::vector<const uint8_t*> ptrs;
    std::vector<size_t> sizes;
    ptrs.reserve(state.sps.size() + state.pps.size());
    sizes.reserve(state.sps.size() + state.pps.size());
    size_t sps_count = 0;
    size_t pps_count = 0;
    for (const auto& nal : state.sps) {
        if (!nal.empty()) {
            ptrs.push_back(nal.data());
            sizes.push_back(nal.size());
            ++sps_count;
        }
    }
    for (const auto& nal : state.pps) {
        if (!nal.empty()) {
            ptrs.push_back(nal.data());
            sizes.push_back(nal.size());
            ++pps_count;
        }
    }
    if (sps_count == 0 || pps_count == 0) {
        return false;
    }
    CMVideoFormatDescriptionRef new_fmt = nullptr;
    const OSStatus status = CMVideoFormatDescriptionCreateFromH264ParameterSets(
        kCFAllocatorDefault,
        ptrs.size(),
        ptrs.data(),
        sizes.data(),
        4,
        &new_fmt);
    if (status != noErr || new_fmt == nullptr) {
        if (new_fmt != nullptr) {
            CFRelease(new_fmt);
        }
        return false;
    }
    if (state.format_desc != nullptr) {
        CFRelease(state.format_desc);
    }
    state.format_desc = new_fmt;
    return true;
}

void on_video_frame(
    void* user_data,
    const uint8_t* data,
    uint32_t size,
    uint32_t width,
    uint32_t height,
    uint64_t pts_us,
    uint32_t keyframe
) {
    if (user_data == nullptr || data == nullptr || size == 0u || width == 0u || height == 0u) {
        return;
    }
    if (width > static_cast<uint32_t>(INT_MAX) || height > static_cast<uint32_t>(INT_MAX)) {
        return;
    }

    auto* raw_state = static_cast<std::shared_ptr<BridgeState>*>(user_data);
    if (!(*raw_state)) {
        return;
    }
    std::shared_ptr<BridgeState> state = *raw_state;

    try {
        const auto extracted = lighthop::platform::h264::extract_annexb_avcc(
            std::span<const std::uint8_t>(data, static_cast<std::size_t>(size)));
        const bool is_key = (keyframe != 0u) || extracted.has_idr;

        CMVideoFormatDescriptionRef fmt = nullptr;
        uint64_t gen = 0;
        AVSampleBufferDisplayLayer *layer = nil;
        bool need_pli = false;
        bool should_drop = false;

        {
            std::lock_guard<std::mutex> lock(state->media_mu);
            bool params_changed = false;
            if (!extracted.sps.empty() && extracted.sps != state->sps) {
                state->sps = extracted.sps;
                params_changed = true;
            }
            if (!extracted.pps.empty() && extracted.pps != state->pps) {
                state->pps = extracted.pps;
                params_changed = true;
            }
            if (params_changed || state->format_desc == nullptr) {
                if (!state->sps.empty() && !state->pps.empty()) {
                    if (!rebuild_format_desc_locked(*state) && params_changed && state->format_desc != nullptr) {
                        CFRelease(state->format_desc);
                        state->format_desc = nullptr;
                    }
                }
            }
            layer = state->display_layer;
            gen = state->generation;
            if (extracted.avcc.empty()) {
                return;
            }
            if (layer == nil) {
                return;
            }
            if (state->format_desc == nullptr) {
                need_pli = true;
                should_drop = true;
            } else if (state->waiting_for_keyframe && !is_key) {
                need_pli = true;
                should_drop = true;
            } else {
                fmt = static_cast<CMVideoFormatDescriptionRef>(CFRetain(state->format_desc));
            }
        }

        if (should_drop) {
            if (need_pli) {
                schedule_keyframe(state, false);
            }
            return;
        }

        const size_t avcc_size = extracted.avcc.size();
        CMBlockBufferRef block_buf = nullptr;
        OSStatus status = CMBlockBufferCreateWithMemoryBlock(
            kCFAllocatorDefault,
            nullptr,
            avcc_size,
            kCFAllocatorDefault,
            nullptr,
            0,
            avcc_size,
            kCMBlockBufferAssureMemoryNowFlag,
            &block_buf);
        if (status != kCMBlockBufferNoErr || block_buf == nullptr) {
            if (block_buf != nullptr) {
                CFRelease(block_buf);
            }
            CFRelease(fmt);
            schedule_keyframe(state, false);
            return;
        }

        status = CMBlockBufferReplaceDataBytes(
            extracted.avcc.data(),
            block_buf,
            0,
            avcc_size);
        if (status != kCMBlockBufferNoErr) {
            CFRelease(block_buf);
            CFRelease(fmt);
            schedule_keyframe(state, false);
            return;
        }

        CMSampleTimingInfo timing{};
        timing.duration = kCMTimeInvalid;
        timing.decodeTimeStamp = kCMTimeInvalid;
        const int64_t clamped_pts = static_cast<int64_t>(
            std::min<uint64_t>(pts_us, static_cast<uint64_t>(INT64_MAX)));
        timing.presentationTimeStamp = CMTimeMake(clamped_pts, 1000000);

        const size_t sample_size = avcc_size;
        CMSampleBufferRef sample_buf = nullptr;
        status = CMSampleBufferCreateReady(
            kCFAllocatorDefault,
            block_buf,
            fmt,
            1,
            1,
            &timing,
            1,
            &sample_size,
            &sample_buf);
        CFRelease(block_buf);
        CFRelease(fmt);
        if (status != noErr || sample_buf == nullptr) {
            if (sample_buf != nullptr) {
                CFRelease(sample_buf);
            }
            schedule_keyframe(state, false);
            return;
        }

        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sample_buf, true);
        if (attachments != nullptr && CFArrayGetCount(attachments) > 0) {
            CFMutableDictionaryRef dict = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
            if (dict != nullptr) {
                CFDictionarySetValue(dict, kCMSampleAttachmentKey_DisplayImmediately, kCFBooleanTrue);
                if (!is_key) {
                    CFDictionarySetValue(dict, kCMSampleAttachmentKey_NotSync, kCFBooleanTrue);
                }
            }
        }

        if (is_key) {
            std::lock_guard<std::mutex> lock(state->media_mu);
            if (state->generation == gen) {
                state->waiting_for_keyframe = false;
            }
        }

        const int frame_w = static_cast<int>(width);
        const int frame_h = static_cast<int>(height);
        dispatch_async(dispatch_get_main_queue(), ^{
            AVSampleBufferDisplayLayer *active_layer = nil;
            bool skip = false;
            {
                std::lock_guard<std::mutex> lock(state->media_mu);
                if (state->generation != gen) {
                    skip = true;
                } else {
                    active_layer = state->display_layer;
                    if (active_layer == nil) {
                        skip = true;
                    } else if (state->waiting_for_keyframe && !is_key) {
                        skip = true;
                    }
                }
            }

            if (!skip && active_layer != nil) {
                bool flushed_non_key = false;
                if (active_layer.status == AVQueuedSampleBufferRenderingStatusFailed) {
                    [active_layer flush];
                    if (!is_key) {
                        {
                            std::lock_guard<std::mutex> lock(state->media_mu);
                            if (state->generation == gen) {
                                state->waiting_for_keyframe = true;
                                state->last_emitted_width = 0;
                                state->last_emitted_height = 0;
                            }
                        }
                        schedule_keyframe(state, true);
                        flushed_non_key = true;
                    }
                }

                if (!flushed_non_key) {
                    [active_layer enqueueSampleBuffer:sample_buf];
                    if (active_layer.status == AVQueuedSampleBufferRenderingStatusFailed) {
                        [active_layer flush];
                        {
                            std::lock_guard<std::mutex> lock(state->media_mu);
                            if (state->generation == gen) {
                                state->waiting_for_keyframe = true;
                                state->last_emitted_width = 0;
                                state->last_emitted_height = 0;
                            }
                        }
                        schedule_keyframe(state, true);
                    } else {
                        LighthopVideoSizeHandler handler = nil;
                        {
                            std::lock_guard<std::mutex> lock(state->media_mu);
                            if (state->generation == gen) {
                                state->waiting_for_keyframe = false;
                                if (state->video_size_handler != nil &&
                                    (state->last_emitted_width != frame_w || state->last_emitted_height != frame_h)) {
                                    state->last_emitted_width = frame_w;
                                    state->last_emitted_height = frame_h;
                                    handler = state->video_size_handler;
                                }
                            }
                        }
                        if (handler != nil) {
                            handler(frame_w, frame_h);
                        }
                    }
                }
            }
            CFRelease(sample_buf);
        });
    } catch (...) {
        // Never allow C++ exceptions to unwind across the C video callback boundary.
    }
}

}  // namespace

@interface LighthopDisplayLayerView : UIView
@property (nonatomic, readonly) AVSampleBufferDisplayLayer *displayLayer;
@end

@implementation LighthopDisplayLayerView

+ (Class)layerClass {
    return [AVSampleBufferDisplayLayer class];
}

- (AVSampleBufferDisplayLayer *)displayLayer {
    return (AVSampleBufferDisplayLayer *)self.layer;
}

@end

@implementation LighthopCoreBridge {
    std::mutex _lifecycleMu;
    std::mutex _stateMu;
    std::shared_ptr<BridgeState> _state;
    std::unique_ptr<std::shared_ptr<BridgeState>> _sinkUserData;
    __weak AVSampleBufferDisplayLayer *_pendingDisplayLayer;
    LighthopVideoSizeHandler _pendingSizeHandler;
}

- (std::shared_ptr<BridgeState>)currentState {
    std::lock_guard<std::mutex> lock(_stateMu);
    return _state;
}

- (nullable AVSampleBufferDisplayLayer *)displayLayer {
    std::shared_ptr<BridgeState> state = [self currentState];
    if (state) {
        std::lock_guard<std::mutex> lock(state->media_mu);
        return state->display_layer;
    }
    std::lock_guard<std::mutex> lock(_stateMu);
    return _pendingDisplayLayer;
}

- (void)setDisplayLayer:(nullable AVSampleBufferDisplayLayer *)displayLayer {
    std::shared_ptr<BridgeState> state;
    {
        std::lock_guard<std::mutex> lock(_stateMu);
        _pendingDisplayLayer = displayLayer;
        state = _state;
    }
    if (!state) {
        return;
    }
    uint64_t new_gen = 0;
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(state->media_mu);
        if (state->display_layer != displayLayer) {
            state->display_layer = displayLayer;
            reset_media_state_locked(*state);
            new_gen = state->generation;
            changed = true;
        }
    }
    if (changed && displayLayer != nil) {
        if ([NSThread isMainThread]) {
            [displayLayer flushAndRemoveImage];
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                bool matches = false;
                {
                    std::lock_guard<std::mutex> lock(state->media_mu);
                    matches = (state->generation == new_gen && state->display_layer == displayLayer);
                }
                if (matches) {
                    [displayLayer flushAndRemoveImage];
                }
            });
        }
    }
}

- (nullable LighthopVideoSizeHandler)videoSizeHandler {
    std::shared_ptr<BridgeState> state = [self currentState];
    if (state) {
        std::lock_guard<std::mutex> lock(state->media_mu);
        return state->video_size_handler;
    }
    std::lock_guard<std::mutex> lock(_stateMu);
    return _pendingSizeHandler;
}

- (void)setVideoSizeHandler:(nullable LighthopVideoSizeHandler)videoSizeHandler {
    LighthopVideoSizeHandler copied = [videoSizeHandler copy];
    std::shared_ptr<BridgeState> state;
    {
        std::lock_guard<std::mutex> lock(_stateMu);
        _pendingSizeHandler = copied;
        state = _state;
    }
    if (state) {
        std::lock_guard<std::mutex> lock(state->media_mu);
        state->video_size_handler = copied;
    }
}

- (void)detachVideoOutput:(AVSampleBufferDisplayLayer *)displayLayer {
    std::shared_ptr<BridgeState> state;
    {
        std::lock_guard<std::mutex> lock(_stateMu);
        if (_pendingDisplayLayer == displayLayer) {
            _pendingDisplayLayer = nil;
            _pendingSizeHandler = nil;
        }
        state = _state;
    }
    if (!state) {
        return;
    }
    bool cleared = false;
    {
        std::lock_guard<std::mutex> lock(state->media_mu);
        if (state->display_layer == displayLayer) {
            state->display_layer = nil;
            state->video_size_handler = nil;
            reset_media_state_locked(*state);
            cleared = true;
        }
    }
    if (cleared && [NSThread isMainThread]) {
        [displayLayer flushAndRemoveImage];
    }
}

- (nullable NSString *)startWithStateDirectory:(NSString *)stateDir {
    std::lock_guard<std::mutex> lifecycle_lock(_lifecycleMu);
    if ([self currentState] != nullptr) {
        return nil;
    }
    if (stateDir.length == 0) {
        return nil;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm createDirectoryAtPath:stateDir withIntermediateDirectories:YES attributes:nil error:nil]) {
        return nil;
    }

    const char *stateDirCStr = stateDir.UTF8String;
    NSString *epPath = [stateDir stringByAppendingPathComponent:@"ipc-endpoint.json"];
    const char *epCStr = epPath.UTF8String;
    if (stateDirCStr == nullptr || epCStr == nullptr) {
        return nil;
    }

    lh_engine_config_t cfg{};
    cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
    cfg.abi_version = LH_ABI_VERSION;
    cfg.state_dir_utf8 = stateDirCStr;

    lh_engine_t* engine = nullptr;
    if (lh_engine_create(&cfg, &engine) != LH_OK || engine == nullptr) {
        return nil;
    }

    std::uint16_t port = 0;
    if (lh_ipc_start(engine, epCStr, &port) != LH_OK) {
        (void)lh_engine_destroy(engine);
        return nil;
    }

    std::ifstream ifs(epCStr);
    if (!ifs.is_open()) {
        (void)lh_ipc_stop(engine);
        (void)lh_engine_destroy(engine);
        return nil;
    }
    std::stringstream ss;
    ss << ifs.rdbuf();
    const std::string json = ss.str();
    NSString *jsonStr = json.empty() ? nil : [NSString stringWithUTF8String:json.c_str()];
    if (jsonStr == nil) {
        (void)lh_ipc_stop(engine);
        (void)lh_engine_destroy(engine);
        return nil;
    }

    auto state = std::make_shared<BridgeState>();
    state->engine = engine;
    dispatch_queue_attr_t attr = dispatch_queue_attr_make_with_qos_class(
        DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INITIATED, 0);
    state->pli_queue = dispatch_queue_create("dev.lighthop.mobile.pli", attr);
    if (state->pli_queue == nil) {
        (void)lh_ipc_stop(engine);
        (void)lh_engine_destroy(engine);
        return nil;
    }

    auto sink_ctx = std::make_unique<std::shared_ptr<BridgeState>>(state);
    bool has_pending_layer = false;
    {
        std::lock_guard<std::mutex> lock(_stateMu);
        state->display_layer = _pendingDisplayLayer;
        state->video_size_handler = _pendingSizeHandler;
        has_pending_layer = (state->display_layer != nil);
        _state = state;
        _sinkUserData = std::move(sink_ctx);
    }

    const lh_error_t sink_rc = lh_engine_set_video_sink(engine, &on_video_frame, _sinkUserData.get());
    if (sink_rc != LH_OK) {
        std::unique_ptr<std::shared_ptr<BridgeState>> stale_ctx;
        {
            std::lock_guard<std::mutex> lock(_stateMu);
            _state.reset();
            stale_ctx = std::move(_sinkUserData);
        }
        {
            std::lock_guard<std::mutex> lock(state->engine_mu);
            state->engine = nullptr;
            state->stopping = true;
        }
        dispatch_sync(state->pli_queue, ^{});
        stale_ctx.reset();
        (void)lh_ipc_stop(engine);
        (void)lh_engine_destroy(engine);
        return nil;
    }

    if (has_pending_layer) {
        schedule_keyframe(state, true);
    }
    return jsonStr;
}

- (void)requestKeyframe {
    schedule_keyframe([self currentState], true);
}

- (void)sendPointerAction:(NSInteger)action x:(NSInteger)x y:(NSInteger)y {
    std::shared_ptr<BridgeState> state = [self currentState];
    if (!state) {
        return;
    }
    if (action < 0 || static_cast<uint64_t>(action) > UINT32_MAX ||
        x < INT32_MIN || x > INT32_MAX || y < INT32_MIN || y > INT32_MAX) {
        return;
    }
    std::lock_guard<std::mutex> lock(state->engine_mu);
    if (state->engine == nullptr || state->stopping) {
        return;
    }
    (void)lh_engine_send_pointer(
        state->engine,
        static_cast<uint32_t>(action),
        static_cast<int32_t>(x),
        static_cast<int32_t>(y));
}

- (void)resetInput {
    std::shared_ptr<BridgeState> state = [self currentState];
    if (!state) {
        return;
    }
    std::lock_guard<std::mutex> lock(state->engine_mu);
    if (state->engine == nullptr || state->stopping) {
        return;
    }
    (void)lh_engine_reset_input(state->engine);
}

- (void)onAppBackgrounded {
    [self resetInput];
}

- (void)onAppForegrounded {
    std::shared_ptr<BridgeState> state = [self currentState];
    if (!state) {
        return;
    }
    AVSampleBufferDisplayLayer *layer = nil;
    uint64_t gen = 0;
    {
        std::lock_guard<std::mutex> lock(state->media_mu);
        layer = state->display_layer;
        gen = state->generation;
    }
    if (layer != nil) {
        dispatch_async(dispatch_get_main_queue(), ^{
            bool active = false;
            {
                std::lock_guard<std::mutex> lock(state->media_mu);
                active = (state->generation == gen && state->display_layer == layer);
            }
            if (active && layer.status == AVQueuedSampleBufferRenderingStatusFailed) {
                [layer flush];
                std::lock_guard<std::mutex> lock(state->media_mu);
                if (state->generation == gen && state->display_layer == layer) {
                    state->waiting_for_keyframe = true;
                    state->last_emitted_width = 0;
                    state->last_emitted_height = 0;
                }
            }
        });
    }
    schedule_keyframe(state, true);
}

- (UIView *)createHardwareVideoView {
    LighthopDisplayLayerView *v = [[LighthopDisplayLayerView alloc] initWithFrame:CGRectZero];
    v.displayLayer.videoGravity = AVLayerVideoGravityResizeAspect;
    v.opaque = NO;
    v.backgroundColor = [UIColor clearColor];
    v.displayLayer.backgroundColor = [UIColor clearColor].CGColor;
    v.alpha = 0.0;
    return v;
}

- (void)stop {
    std::lock_guard<std::mutex> lifecycle_lock(_lifecycleMu);
    std::shared_ptr<BridgeState> state;
    std::unique_ptr<std::shared_ptr<BridgeState>> sink_ctx;
    {
        std::lock_guard<std::mutex> lock(_stateMu);
        state = std::move(_state);
        sink_ctx = std::move(_sinkUserData);
    }
    if (!state) {
        return;
    }

    lh_engine_t* engine = nullptr;
    {
        std::lock_guard<std::mutex> lock(state->engine_mu);
        engine = state->engine;
        state->engine = nullptr;
        state->stopping = true;
    }

    // Drain active video callbacks before draining pli_queue or freeing sink context and engine.
    if (engine != nullptr) {
        (void)lh_engine_set_video_sink(engine, nullptr, nullptr);
    }
    if (state->pli_queue != nil) {
        dispatch_sync(state->pli_queue, ^{});
    }
    sink_ctx.reset();

    {
        std::lock_guard<std::mutex> lock(state->media_mu);
        state->display_layer = nil;
        state->video_size_handler = nil;
        reset_media_state_locked(*state);
    }

    if (engine != nullptr) {
        (void)lh_ipc_stop(engine);
        (void)lh_engine_destroy(engine);
    }
}

- (void)dealloc {
    [self stop];
}

@end
