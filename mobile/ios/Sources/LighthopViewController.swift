import NativeShell
import UIKit

@MainActor
final class LighthopViewController: UIViewController {
    private let bridge = LighthopCoreBridge()
    private let appView = NshAppView()
    private var bgTaskID: UIBackgroundTaskIdentifier = .invalid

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
            self?.bridge.resetInput()
            reply.resolve(["reset": true])
        }
        view.addSubview(appView)
        NSLayoutConstraint.activate([
            appView.topAnchor.constraint(equalTo: view.topAnchor),
            appView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            appView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            appView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleDidEnterBackground),
            name: UIApplication.didEnterBackgroundNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleDidBecomeActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )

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

    @objc private func handleDidEnterBackground() {
        endBackgroundTask()
        bgTaskID = UIApplication.shared.beginBackgroundTask(withName: "LighthopInputReset") { [weak self] in
            self?.endBackgroundTask()
        }
        defer { endBackgroundTask() }
        bridge.onAppBackgrounded()
        appView.send("app.backgrounded", nil)
    }

    @objc private func handleDidBecomeActive() {
        bridge.onAppForegrounded()
    }

    private func endBackgroundTask() {
        guard bgTaskID != .invalid else { return }
        let id = bgTaskID
        bgTaskID = .invalid
        UIApplication.shared.endBackgroundTask(id)
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
        bridge.stop()
    }
}
