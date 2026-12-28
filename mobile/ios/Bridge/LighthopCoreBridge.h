#import <AVFoundation/AVFoundation.h>
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^LighthopVideoSizeHandler)(int width, int height);

@interface LighthopCoreBridge : NSObject

@property (nonatomic, weak, nullable) AVSampleBufferDisplayLayer *displayLayer;
@property (nonatomic, copy, nullable) LighthopVideoSizeHandler videoSizeHandler;

- (nullable NSString *)startWithStateDirectory:(NSString *)stateDir;
- (void)onAppBackgrounded;
- (void)onAppForegrounded;
- (void)stop;
- (UIView *)createHardwareVideoView;
- (void)detachVideoOutput:(AVSampleBufferDisplayLayer *)displayLayer;
- (void)requestKeyframe;
- (void)sendPointerAction:(NSInteger)action x:(NSInteger)x y:(NSInteger)y;
- (void)resetInput;

@end

NS_ASSUME_NONNULL_END
