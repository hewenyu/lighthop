#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface LighthopCoreBridge : NSObject

- (nullable NSString *)startWithStateDirectory:(NSString *)stateDir;
- (void)onAppBackgrounded;
- (void)stop;
- (UIView *)createHardwareVideoView;

@end

NS_ASSUME_NONNULL_END
