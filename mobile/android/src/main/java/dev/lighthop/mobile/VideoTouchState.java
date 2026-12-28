package dev.lighthop.mobile;

final class VideoTouchState {
    static final int ABSOLUTE = 1;
    static final int RELATIVE = 2;
    static final int SCROLL = 3;
    static final int DOWN = 4;
    static final int UP = 5;
    static final int CLICK = 6;
    static final int TAP = 7;
    static final int HELD = 8;

    static final int ACTION_DOWN = 0;
    static final int ACTION_UP = 1;
    static final int ACTION_MOVE = 2;
    static final int ACTION_CANCEL = 3;
    static final int ACTION_POINTER_DOWN = 5;
    static final int ACTION_POINTER_UP = 6;

    static final long DRAG_CONFIRM_INTERVAL_MS = 32L;

    interface Sink {
        void sendPointer(int action, int x, int y);
        void scheduleHold(long delayMs);
        void cancelHold();
        void scheduleDragConfirm(long delayMs);
        void cancelDragConfirm();
        void onTransformChanged(float scaleX, float scaleY, float translationX, float translationY, float alpha);
    }

    private final Sink sink;
    private final int slop;
    private final long longPressTimeoutMs;

    private int viewWidth;
    private int viewHeight;
    private int videoWidth;
    private int videoHeight;
    private float zoom = 1f;
    private float panX;
    private float panY;
    private float imageLeft;
    private float imageTop;
    private float imageWidth;
    private float imageHeight;
    private float originX;
    private float originY;
    private float twoFingerOriginX;
    private float twoFingerOriginY;
    private float lastX;
    private float lastY;
    private float scroll;
    private double relRemainderX;
    private double relRemainderY;
    private boolean attached;
    private boolean direct;
    private boolean moved;
    private boolean dragging;
    private boolean twoFingers;
    private boolean activelyScaling;

    VideoTouchState(Sink sink, int slop, long longPressTimeoutMs) {
        this.sink = sink;
        this.slop = slop;
        this.longPressTimeoutMs = longPressTimeoutMs;
    }

    void setAttached(boolean next) {
        attached = next;
        if (!next) {
            cancelDrag();
            resetGestureFlags();
            videoWidth = 0;
            videoHeight = 0;
            imageWidth = 0f;
            imageHeight = 0f;
        }
    }

    void setViewportSize(int w, int h) {
        viewWidth = w;
        viewHeight = h;
        layoutVideo();
    }

    void setDirect(boolean next) {
        if (next != direct) cancelDrag();
        direct = next;
    }

    void resetZoom() {
        zoom = 1f;
        panX = 0f;
        panY = 0f;
        layoutVideo();
    }

    void onVideoSize(int w, int h) {
        if (w <= 0 || h <= 0) {
            cancelDrag();
        }
        videoWidth = Math.max(0, w);
        videoHeight = Math.max(0, h);
        layoutVideo();
    }

    void onScaleBegin() {
        activelyScaling = true;
    }

    void onScaleEnd() {
        activelyScaling = false;
    }

    boolean isDragging() {
        return dragging;
    }

    boolean isActivelyScaling() {
        return activelyScaling;
    }

    boolean hasImage() {
        return attached && videoWidth > 0 && videoHeight > 0 && imageWidth > 0f && imageHeight > 0f;
    }

    float imageLeft() { return imageLeft; }
    float imageTop() { return imageTop; }
    float imageWidth() { return imageWidth; }
    float imageHeight() { return imageHeight; }

    boolean onScale(float factor, float focusX, float focusY) {
        if (!hasImage() || Math.abs(factor - 1f) < 0.04f) return false;
        float before = zoom;
        zoom = Math.max(1f, Math.min(5f, zoom * factor));
        float ratio = zoom / before;
        panX = panX * ratio + (1f - ratio) * (focusX - viewWidth / 2f);
        panY = panY * ratio + (1f - ratio) * (focusY - viewHeight / 2f);
        moved = true;
        layoutVideo();
        return true;
    }

    void layoutVideo() {
        if (!attached) return;
        int w = viewWidth;
        int h = viewHeight;
        if (videoWidth <= 0 || videoHeight <= 0 || w <= 0 || h <= 0) {
            imageWidth = 0f;
            imageHeight = 0f;
            sink.onTransformChanged(1f, 1f, 0f, 0f, 0f);
            return;
        }
        float fit = Math.min((float) w / videoWidth, (float) h / videoHeight) * zoom;
        float dx = Math.max(0f, (videoWidth * fit - w) / 2f);
        float dy = Math.max(0f, (videoHeight * fit - h) / 2f);
        panX = Math.max(-dx, Math.min(dx, panX));
        panY = Math.max(-dy, Math.min(dy, panY));
        imageWidth = videoWidth * fit;
        imageHeight = videoHeight * fit;
        imageLeft = (w - imageWidth) / 2f + panX;
        imageTop = (h - imageHeight) / 2f + panY;
        sink.onTransformChanged(imageWidth / w, imageHeight / h, panX, panY, 1f);
    }

    private boolean imageContains(float x, float y) {
        return imageWidth > 0f && imageHeight > 0f
            && x >= imageLeft && x < imageLeft + imageWidth
            && y >= imageTop && y < imageTop + imageHeight;
    }

    private boolean absolute(int action, float x, float y) {
        if (!imageContains(x, y)) return false;
        int px = Math.max(0, Math.min(65535, Math.round((x - imageLeft) / imageWidth * 65535f)));
        int py = Math.max(0, Math.min(65535, Math.round((y - imageTop) / imageHeight * 65535f)));
        sink.sendPointer(action, px, py);
        return true;
    }

    private void resetGestureFlags() {
        moved = false;
        twoFingers = false;
        activelyScaling = false;
        scroll = 0f;
        relRemainderX = 0.0;
        relRemainderY = 0.0;
    }

    void startDrag() {
        if (!attached || !hasImage() || twoFingers || moved || (direct && !absolute(ABSOLUTE, lastX, lastY))) return;
        dragging = true;
        sink.scheduleDragConfirm(DRAG_CONFIRM_INTERVAL_MS);
        sink.sendPointer(DOWN, 1, 0);
    }

    void confirmDrag() {
        if (!dragging || !attached) return;
        sink.scheduleDragConfirm(DRAG_CONFIRM_INTERVAL_MS);
        sink.sendPointer(HELD, 1, 0);
    }

    void cancelDrag() {
        sink.cancelHold();
        sink.cancelDragConfirm();
        if (dragging) sink.sendPointer(UP, 1, 0);
        dragging = false;
        relRemainderX = 0.0;
        relRemainderY = 0.0;
    }

    boolean touch(int actionMasked, int actionIndex, int pointerCount, float[] xs, float[] ys, boolean visible) {
        // Always release active drags on UP/CANCEL even if video dimensions dropped or view turned invisible.
        if (actionMasked == ACTION_UP) {
            boolean ready = attached && hasImage() && visible && pointerCount > 0;
            boolean hadGesture = dragging || twoFingers || moved || activelyScaling;
            if (ready && !moved && !dragging) {
                if (twoFingers) {
                    if (!direct || absolute(ABSOLUTE, twoFingerOriginX, twoFingerOriginY)) {
                        sink.sendPointer(CLICK, 2, 0);
                    }
                } else if (direct) {
                    absolute(TAP, xs[0], ys[0]);
                } else {
                    sink.sendPointer(CLICK, 1, 0);
                }
            }
            cancelDrag();
            resetGestureFlags();
            return hadGesture || ready;
        }
        if (actionMasked == ACTION_CANCEL) {
            boolean hadGesture = dragging || twoFingers || moved || activelyScaling;
            cancelDrag();
            resetGestureFlags();
            return hadGesture || (attached && hasImage() && visible);
        }
        if (!attached || !hasImage() || !visible || pointerCount <= 0) return false;
        float x = xs[0];
        float y = ys[0];
        if (pointerCount >= 2) {
            x = (x + xs[1]) / 2f;
            y = (y + ys[1]) / 2f;
        }
        switch (actionMasked) {
            case ACTION_DOWN:
                cancelDrag();
                resetGestureFlags();
                originX = lastX = x;
                originY = lastY = y;
                sink.scheduleHold(longPressTimeoutMs);
                return true;
            case ACTION_POINTER_DOWN:
                cancelDrag();
                if (!twoFingers) {
                    twoFingerOriginX = x;
                    twoFingerOriginY = y;
                }
                twoFingers = true;
                scroll = 0f;
                relRemainderX = 0.0;
                relRemainderY = 0.0;
                originX = lastX = x;
                originY = lastY = y;
                return true;
            case ACTION_POINTER_UP: {
                int kept = 0;
                float sumX = 0f;
                float sumY = 0f;
                for (int i = 0; i < pointerCount && kept < 2; i++) {
                    if (i == actionIndex) continue;
                    sumX += xs[i];
                    sumY += ys[i];
                    kept++;
                }
                if (kept > 0) {
                    originX = lastX = sumX / kept;
                    originY = lastY = sumY / kept;
                }
                scroll = 0f;
                relRemainderX = 0.0;
                relRemainderY = 0.0;
                if (pointerCount <= 2) {
                    activelyScaling = false;
                }
                return true;
            }
            case ACTION_MOVE:
                if (!moved && !dragging && Math.hypot(x - originX, y - originY) < slop) return true;
                moved = true;
                sink.cancelHold();
                float dx = x - lastX;
                float dy = y - lastY;
                lastX = x;
                lastY = y;
                if (twoFingers) {
                    if (pointerCount < 2) return true;
                    if (zoom > 1f) {
                        panX += dx;
                        panY += dy;
                        layoutVideo();
                    } else if (!activelyScaling) {
                        scroll += dy / Math.max(1f, slop * 2f);
                        int lines = (int) scroll;
                        if (lines != 0) sink.sendPointer(SCROLL, 0, lines);
                        scroll -= lines;
                    }
                } else if (direct) {
                    absolute(ABSOLUTE, x, y);
                } else {
                    relRemainderX += (double) dx * videoWidth / imageWidth;
                    relRemainderY += (double) dy * videoHeight / imageHeight;
                    int moveX = (int) relRemainderX;
                    int moveY = (int) relRemainderY;
                    if (moveX != 0 || moveY != 0) {
                        sink.sendPointer(RELATIVE, moveX, moveY);
                        relRemainderX -= moveX;
                        relRemainderY -= moveY;
                    }
                }
                return true;
            default:
                return true;
        }
    }
}
