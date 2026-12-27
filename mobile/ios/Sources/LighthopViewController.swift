import NativeShell
import UIKit

@MainActor
final class LighthopViewController: UIViewController {
    private let bridge = LighthopCoreBridge()
    private let appView = NshAppView()
    private var bgObserver: NSObjectProtocol?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        let stateDir = appSupport.appendingPathComponent("Lighthop", isDirectory: true)
        let endpointJson = bridge.start(withStateDirectory: stateDir.path) ?? ""

        appView.translatesAutoresizingMaskIntoConstraints = false
        appView.register(component: "lighthop.video") { [weak self] context in
            LighthopVideoComponent(context: context, bridge: self?.bridge)
        }
        appView.params = [
            "LH_ENDPOINT": endpointJson,
            "platform": "ios",
            "controllerOnly": true,
            "deviceName": UIDevice.current.name,
        ]
        appView.handle("input.reset") { [weak self] _, reply in
            self?.bridge.onAppBackgrounded()
            reply.resolve(["reset": true])
        }
        view.addSubview(appView)
        NSLayoutConstraint.activate([
            appView.topAnchor.constraint(equalTo: view.topAnchor),
            appView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            appView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            appView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])

        bgObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.bridge.onAppBackgrounded()
                self?.appView.send("app.backgrounded", nil)
            }
        }

        if let bundleURL = Bundle.main.url(forResource: "bundle", withExtension: "nshc", subdirectory: "nsh") {
            do {
                try appView.loadBundle(at: bundleURL)
            } catch {
                NSLog("Lighthop: failed to load NSH bundle at %@: %@", bundleURL.path, String(describing: error))
            }
        } else {
            NSLog("Lighthop: missing nsh/bundle.nshc in app bundle")
        }
    }

    deinit {
        if let observer = bgObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }
}
