#import "LighthopCoreBridge.h"
#import <AVFoundation/AVFoundation.h>
#import <VideoToolbox/VideoToolbox.h>

#include "lighthop_core.h"

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>

@interface LighthopDisplayLayerView : UIView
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
    std::mutex _mu;
    lh_engine_t* _engine;
    std::string _endpointFile;
    VTDecompressionSessionRef _vtSession;
}

- (nullable NSString *)startWithStateDirectory:(NSString *)stateDir {
    std::lock_guard<std::mutex> lock(_mu);
    if (_engine != nullptr) {
        return nil;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:stateDir withIntermediateDirectories:YES attributes:nil error:nil];

    ::setenv("LIGHTHOP_STATE_DIR", [stateDir UTF8String], 1);

    NSString *epPath = [stateDir stringByAppendingPathComponent:@"ipc-endpoint.json"];
    _endpointFile = std::string([epPath UTF8String]);

    lh_engine_config_t cfg{};
    cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
    cfg.abi_version = LH_ABI_VERSION;
    if (lh_engine_create(&cfg, &_engine) != LH_OK || _engine == nullptr) {
        _engine = nullptr;
        return nil;
    }

    std::uint16_t port = 0;
    if (lh_ipc_start(_engine, _endpointFile.c_str(), &port) != LH_OK) {
        (void)lh_engine_destroy(_engine);
        _engine = nullptr;
        return nil;
    }

    std::ifstream ifs(_endpointFile);
    if (!ifs.is_open()) {
        (void)lh_ipc_stop(_engine);
        (void)lh_engine_destroy(_engine);
        _engine = nullptr;
        return nil;
    }
    std::stringstream ss;
    ss << ifs.rdbuf();
    const std::string json = ss.str();
    return [NSString stringWithUTF8String:json.c_str()];
}

- (void)onAppBackgrounded {
    std::lock_guard<std::mutex> lock(_mu);
    if (_engine != nullptr) {
        (void)lh_engine_reset_input(_engine);
    }
}

- (UIView *)createHardwareVideoView {
    LighthopDisplayLayerView *v = [[LighthopDisplayLayerView alloc] initWithFrame:CGRectZero];
    v.displayLayer.videoGravity = AVLayerVideoGravityResizeAspect;
    v.backgroundColor = [UIColor blackColor];
    return v;
}

- (void)stop {
    lh_engine_t* engine = nullptr;
    {
        std::lock_guard<std::mutex> lock(_mu);
        if (_vtSession != nullptr) {
            VTDecompressionSessionInvalidate(_vtSession);
            CFRelease(_vtSession);
            _vtSession = nullptr;
        }
        engine = _engine;
        _engine = nullptr;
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
