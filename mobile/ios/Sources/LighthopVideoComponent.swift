import AVFoundation
import NativeShell
import UIKit

private enum PointerAction {
    static let absolute = 1
    static let relative = 2
    static let scroll = 3
    static let down = 4
    static let up = 5
    static let held = 8
}

@MainActor
private final class LighthopVideoContainerView: UIView {
    var onLayout: (() -> Void)?
    var onWindowChange: ((Bool) -> Void)?

    override func layoutSubviews() {
        super.layoutSubviews()
        onLayout?()
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        onWindowChange?(window != nil)
    }
}

@MainActor
final class LighthopVideoComponent: NSObject, NshComponent, UIGestureRecognizerDelegate {
    private static let minZoom: CGFloat = 1.0
    private static let maxZoom: CGFloat = 5.0
    private static let scrollStepPoints: CGFloat = 16.0
    private static let dragConfirmInterval: TimeInterval = 0.032

    let view: UIView
    private let context: NshComponentContext
    private weak var bridge: LighthopCoreBridge?
    private let containerView = LighthopVideoContainerView()
    private let videoView: UIView
    private let displayLayer: AVSampleBufferDisplayLayer?

    private let oneFingerTap = UITapGestureRecognizer()
    private let twoFingerTap = UITapGestureRecognizer()
    private let singlePanGesture = UIPanGestureRecognizer()
    private let twoFingerPanGesture = UIPanGestureRecognizer()
    private let pinchGesture = UIPinchGestureRecognizer()
    private let longPressGesture = UILongPressGestureRecognizer()

    private var bgObserver: NSObjectProtocol?
    private var attachedToBridge = false
    private var directMode = false
    private var sessionId: String?
    private var lastZoomResetToken: Int?

    private var videoWidth = 0
    private var videoHeight = 0
    private var zoom: CGFloat = 1.0
    private var panX: CGFloat = 0.0
    private var panY: CGFloat = 0.0
    private var imageRect: CGRect = .zero

    private var lastSinglePanPoint: CGPoint = .zero
    private var lastTwoFingerPanPoint: CGPoint = .zero
    private var lastDragPoint: CGPoint = .zero
    private var relRemainderX: Double = 0.0
    private var relRemainderY: Double = 0.0
    private var scrollRemainderX: Double = 0.0
    private var scrollRemainderY: Double = 0.0
    private var isDragging = false
    private var dragTimer: Timer?

    init(context: NshComponentContext, bridge: LighthopCoreBridge?) {
        self.context = context
        self.bridge = bridge
        let createdView = bridge?.createHardwareVideoView() ?? UIView()
        self.videoView = createdView
        self.displayLayer = createdView.layer as? AVSampleBufferDisplayLayer
        self.view = containerView
        super.init()

        containerView.isOpaque = false
        containerView.backgroundColor = .clear
        containerView.clipsToBounds = true
        containerView.isMultipleTouchEnabled = true

        videoView.isUserInteractionEnabled = false
        videoView.alpha = 0.0
        containerView.addSubview(videoView)

        containerView.onLayout = { [weak self] in
            self?.applyVideoLayout()
        }
        containerView.onWindowChange = { [weak self] attached in
            if attached {
                self?.attachToBridge()
            } else {
                self?.detachFromBridge()
            }
        }

        configureGestures()

        bgObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.cancelDrag()
            }
        }
    }

    deinit {
        if let bgObserver {
            NotificationCenter.default.removeObserver(bgObserver)
        }
        dragTimer?.invalidate()
    }

    func setProp(_ name: String, _ value: Any?) {
        switch name {
        case "mode":
            let nextDirect = (value as? String) == "direct"
            if nextDirect != directMode {
                cancelDrag()
                resetRemainders()
                directMode = nextDirect
            }
        case "zoomReset":
            let nextToken = (value as? NSNumber)?.intValue ?? (value as? Int)
            if nextToken != lastZoomResetToken {
                lastZoomResetToken = nextToken
                zoom = Self.minZoom
                panX = 0.0
                panY = 0.0
                applyVideoLayout()
            }
        case "sessionId":
            let nextSession = value as? String
            if nextSession != sessionId {
                cancelDrag()
                resetRemainders()
                sessionId = nextSession
                videoWidth = 0
                videoHeight = 0
                imageRect = .zero
                videoView.alpha = 0.0
                if attachedToBridge {
                    bridge?.requestKeyframe()
                }
            }
        default:
            break
        }
    }

    func command(_ name: String, _ args: Any?) {}

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
    ) -> Bool {
        return (gestureRecognizer === pinchGesture && otherGestureRecognizer === twoFingerPanGesture)
            || (gestureRecognizer === twoFingerPanGesture && otherGestureRecognizer === pinchGesture)
    }

    private func configureGestures() {
        twoFingerTap.numberOfTapsRequired = 1
        twoFingerTap.numberOfTouchesRequired = 2
        twoFingerTap.addTarget(self, action: #selector(handleTwoFingerTap(_:)))

        oneFingerTap.numberOfTapsRequired = 1
        oneFingerTap.numberOfTouchesRequired = 1
        oneFingerTap.require(toFail: twoFingerTap)
        oneFingerTap.addTarget(self, action: #selector(handleOneFingerTap(_:)))

        singlePanGesture.minimumNumberOfTouches = 1
        singlePanGesture.maximumNumberOfTouches = 1
        singlePanGesture.addTarget(self, action: #selector(handleOneFingerPan(_:)))

        twoFingerPanGesture.minimumNumberOfTouches = 2
        twoFingerPanGesture.maximumNumberOfTouches = 2
        twoFingerPanGesture.delegate = self
        twoFingerPanGesture.addTarget(self, action: #selector(handleTwoFingerPan(_:)))

        pinchGesture.delegate = self
        pinchGesture.addTarget(self, action: #selector(handlePinch(_:)))

        longPressGesture.minimumPressDuration = 0.45
        longPressGesture.allowableMovement = 12.0
        longPressGesture.addTarget(self, action: #selector(handleLongPress(_:)))

        containerView.addGestureRecognizer(twoFingerTap)
        containerView.addGestureRecognizer(oneFingerTap)
        containerView.addGestureRecognizer(singlePanGesture)
        containerView.addGestureRecognizer(twoFingerPanGesture)
        containerView.addGestureRecognizer(pinchGesture)
        containerView.addGestureRecognizer(longPressGesture)
    }

    private func attachToBridge() {
        guard !attachedToBridge, let bridge, let displayLayer else { return }
        attachedToBridge = true
        bridge.videoSizeHandler = { [weak self] width, height in
            self?.handleVideoSize(width: Int(width), height: Int(height))
        }
        bridge.displayLayer = displayLayer
        bridge.requestKeyframe()
    }

    private func detachFromBridge() {
        cancelDrag()
        resetRemainders()
        guard attachedToBridge else { return }
        attachedToBridge = false
        videoWidth = 0
        videoHeight = 0
        imageRect = .zero
        videoView.alpha = 0.0
        if let bridge, let displayLayer {
            bridge.detachVideoOutput(displayLayer)
        }
    }

    private func handleVideoSize(width: Int, height: Int) {
        videoWidth = width
        videoHeight = height
        if width <= 0 || height <= 0 {
            cancelDrag()
            resetRemainders()
            imageRect = .zero
            videoView.alpha = 0.0
        } else {
            applyVideoLayout()
        }
        context.emit("videoSize", ["width": width, "height": height])
    }

    private func applyVideoLayout() {
        let vw = containerView.bounds.width
        let vh = containerView.bounds.height
        guard videoWidth > 0, videoHeight > 0, vw > 0, vh > 0 else {
            imageRect = .zero
            videoView.alpha = 0.0
            return
        }
        let baseFit = min(vw / CGFloat(videoWidth), vh / CGFloat(videoHeight))
        let imgW = CGFloat(videoWidth) * baseFit * zoom
        let imgH = CGFloat(videoHeight) * baseFit * zoom
        let maxPanX = max(0.0, (imgW - vw) / 2.0)
        let maxPanY = max(0.0, (imgH - vh) / 2.0)
        panX = min(maxPanX, max(-maxPanX, panX))
        panY = min(maxPanY, max(-maxPanY, panY))
        imageRect = CGRect(
            x: (vw - imgW) / 2.0 + panX,
            y: (vh - imgH) / 2.0 + panY,
            width: imgW,
            height: imgH
        )
        // Use bounds/center instead of frame because UIView.frame is undefined with a non-identity transform.
        videoView.bounds = containerView.bounds
        videoView.center = CGPoint(x: vw / 2.0, y: vh / 2.0)
        videoView.transform = CGAffineTransform(translationX: panX, y: panY).scaledBy(x: zoom, y: zoom)
        videoView.alpha = 1.0
    }

    private func mapDirectPoint(_ point: CGPoint) -> (x: Int, y: Int)? {
        guard videoWidth > 0, videoHeight > 0, imageRect.width > 0, imageRect.height > 0 else {
            return nil
        }
        guard imageRect.contains(point) else {
            return nil
        }
        let nx = min(1.0, max(0.0, (point.x - imageRect.minX) / imageRect.width))
        let ny = min(1.0, max(0.0, (point.y - imageRect.minY) / imageRect.height))
        return (
            x: Int((nx * 65535.0).rounded()),
            y: Int((ny * 65535.0).rounded())
        )
    }

    private func sendRelativeDelta(dx: CGFloat, dy: CGFloat) {
        guard videoWidth > 0, videoHeight > 0, imageRect.width > 0, imageRect.height > 0 else {
            return
        }
        guard dx.isFinite, dy.isFinite else { return }
        relRemainderX += Double(dx) * (Double(videoWidth) / Double(imageRect.width))
        relRemainderY += Double(dy) * (Double(videoHeight) / Double(imageRect.height))
        let sendX = Int(relRemainderX.rounded(.towardZero))
        let sendY = Int(relRemainderY.rounded(.towardZero))
        if sendX != 0 || sendY != 0 {
            relRemainderX -= Double(sendX)
            relRemainderY -= Double(sendY)
            bridge?.sendPointerAction(PointerAction.relative, x: sendX, y: sendY)
        }
    }

    private func resetRemainders() {
        relRemainderX = 0.0
        relRemainderY = 0.0
        scrollRemainderX = 0.0
        scrollRemainderY = 0.0
    }

    private func cancelDrag() {
        dragTimer?.invalidate()
        dragTimer = nil
        if isDragging {
            isDragging = false
            bridge?.sendPointerAction(PointerAction.up, x: 1, y: 0)
        }
        relRemainderX = 0.0
        relRemainderY = 0.0
    }

    private func confirmDragTick() {
        guard isDragging, videoWidth > 0, videoHeight > 0 else {
            cancelDrag()
            return
        }
        bridge?.sendPointerAction(PointerAction.held, x: 1, y: 0)
    }

    @objc private func handleOneFingerTap(_ gesture: UITapGestureRecognizer) {
        guard gesture.state == .ended, videoWidth > 0, videoHeight > 0 else { return }
        if directMode {
            guard let pt = mapDirectPoint(gesture.location(in: containerView)) else { return }
            bridge?.sendPointerAction(PointerAction.absolute, x: pt.x, y: pt.y)
        }
        bridge?.sendPointerAction(PointerAction.down, x: 1, y: 0)
        bridge?.sendPointerAction(PointerAction.up, x: 1, y: 0)
    }

    @objc private func handleTwoFingerTap(_ gesture: UITapGestureRecognizer) {
        guard gesture.state == .ended, videoWidth > 0, videoHeight > 0 else { return }
        if directMode {
            guard let pt = mapDirectPoint(gesture.location(in: containerView)) else { return }
            bridge?.sendPointerAction(PointerAction.absolute, x: pt.x, y: pt.y)
        }
        bridge?.sendPointerAction(PointerAction.down, x: 2, y: 0)
        bridge?.sendPointerAction(PointerAction.up, x: 2, y: 0)
    }

    @objc private func handleOneFingerPan(_ gesture: UIPanGestureRecognizer) {
        guard !isDragging else { return }
        switch gesture.state {
        case .began:
            lastSinglePanPoint = gesture.location(in: containerView)
            relRemainderX = 0.0
            relRemainderY = 0.0
        case .changed:
            guard videoWidth > 0, videoHeight > 0 else { return }
            let loc = gesture.location(in: containerView)
            let dx = loc.x - lastSinglePanPoint.x
            let dy = loc.y - lastSinglePanPoint.y
            lastSinglePanPoint = loc
            if directMode {
                if zoom > Self.minZoom {
                    panX += dx
                    panY += dy
                    applyVideoLayout()
                } else if let pt = mapDirectPoint(loc) {
                    bridge?.sendPointerAction(PointerAction.absolute, x: pt.x, y: pt.y)
                }
            } else {
                sendRelativeDelta(dx: dx, dy: dy)
            }
        case .ended, .cancelled, .failed:
            relRemainderX = 0.0
            relRemainderY = 0.0
        default:
            break
        }
    }

    @objc private func handleTwoFingerPan(_ gesture: UIPanGestureRecognizer) {
        switch gesture.state {
        case .began:
            lastTwoFingerPanPoint = gesture.location(in: containerView)
            scrollRemainderX = 0.0
            scrollRemainderY = 0.0
        case .changed:
            guard videoWidth > 0, videoHeight > 0 else { return }
            let loc = gesture.location(in: containerView)
            let dx = loc.x - lastTwoFingerPanPoint.x
            let dy = loc.y - lastTwoFingerPanPoint.y
            lastTwoFingerPanPoint = loc
            guard gesture.numberOfTouches >= 2 else { return }
            if zoom > Self.minZoom {
                panX += dx
                panY += dy
                applyVideoLayout()
            } else if pinchGesture.state != .began && pinchGesture.state != .changed {
                guard dx.isFinite, dy.isFinite else { return }
                scrollRemainderX += Double(dx / Self.scrollStepPoints)
                scrollRemainderY += Double(dy / Self.scrollStepPoints)
                let sx = Int(scrollRemainderX.rounded(.towardZero))
                let sy = Int(scrollRemainderY.rounded(.towardZero))
                if sx != 0 || sy != 0 {
                    scrollRemainderX -= Double(sx)
                    scrollRemainderY -= Double(sy)
                    bridge?.sendPointerAction(PointerAction.scroll, x: sx, y: sy)
                }
            }
        case .ended, .cancelled, .failed:
            scrollRemainderX = 0.0
            scrollRemainderY = 0.0
        default:
            break
        }
    }

    @objc private func handlePinch(_ gesture: UIPinchGestureRecognizer) {
        guard gesture.state == .changed else { return }
        let vw = containerView.bounds.width
        let vh = containerView.bounds.height
        guard videoWidth > 0, videoHeight > 0, vw > 0, vh > 0 else { return }
        let factor = gesture.scale
        gesture.scale = 1.0
        guard factor.isFinite, factor > 0 else { return }
        let prevZoom = zoom
        let nextZoom = min(Self.maxZoom, max(Self.minZoom, prevZoom * factor))
        guard abs(nextZoom - prevZoom) > 0.0001 else { return }
        let ratio = nextZoom / prevZoom
        let focus = gesture.location(in: containerView)
        let fx = focus.x - vw / 2.0
        let fy = focus.y - vh / 2.0
        panX = panX * ratio + (1.0 - ratio) * fx
        panY = panY * ratio + (1.0 - ratio) * fy
        zoom = nextZoom
        applyVideoLayout()
    }

    @objc private func handleLongPress(_ gesture: UILongPressGestureRecognizer) {
        switch gesture.state {
        case .began:
            guard videoWidth > 0, videoHeight > 0 else { return }
            let loc = gesture.location(in: containerView)
            if directMode {
                guard let pt = mapDirectPoint(loc) else { return }
                bridge?.sendPointerAction(PointerAction.absolute, x: pt.x, y: pt.y)
            }
            cancelDrag()
            isDragging = true
            lastDragPoint = loc
            bridge?.sendPointerAction(PointerAction.down, x: 1, y: 0)
            dragTimer = Timer.scheduledTimer(withTimeInterval: Self.dragConfirmInterval, repeats: true) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.confirmDragTick()
                }
            }
        case .changed:
            guard isDragging else { return }
            guard videoWidth > 0, videoHeight > 0 else {
                cancelDrag()
                return
            }
            let loc = gesture.location(in: containerView)
            if directMode {
                if let pt = mapDirectPoint(loc) {
                    bridge?.sendPointerAction(PointerAction.absolute, x: pt.x, y: pt.y)
                }
            } else {
                sendRelativeDelta(dx: loc.x - lastDragPoint.x, dy: loc.y - lastDragPoint.y)
            }
            lastDragPoint = loc
        case .ended, .cancelled, .failed:
            cancelDrag()
        default:
            break
        }
    }
}
