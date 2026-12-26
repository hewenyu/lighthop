import NativeShell
import UIKit

@MainActor
final class LighthopVideoComponent: NshComponent {
    let view: UIView
    private let context: NshComponentContext

    init(context: NshComponentContext, bridge: LighthopCoreBridge?) {
        self.context = context
        self.view = bridge?.createHardwareVideoView() ?? UIView()
    }

    func setProp(_ name: String, _ value: Any?) {}

    func command(_ name: String, _ args: Any?) {}
}
