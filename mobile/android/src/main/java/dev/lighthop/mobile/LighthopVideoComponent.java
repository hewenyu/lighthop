package dev.lighthop.mobile;

import android.annotation.SuppressLint;
import android.graphics.RectF;
import android.graphics.SurfaceTexture;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.view.ViewConfiguration;
import android.widget.FrameLayout;

import com.longbridge.nsh.NshComponent;
import com.longbridge.nsh.NshComponentContext;

import java.util.HashMap;
import java.util.Map;

public final class LighthopVideoComponent implements NshComponent, TextureView.SurfaceTextureListener {
    private static final int ABSOLUTE = 1, RELATIVE = 2, SCROLL = 3, DOWN = 4, UP = 5, CLICK = 6, TAP = 7, HELD = 8;
    private static final long DRAG_CONFIRM_INTERVAL_MS = 32;
    private final NshComponentContext context;
    private final long core;
    private final FrameLayout viewport;
    private final TextureView video;
    private final ScaleGestureDetector pinch;
    private final RectF image = new RectF();
    private final int slop;
    private final Runnable hold = this::startDrag;
    private final Runnable confirmDrag = this::confirmDrag;
    private volatile int surfaceGeneration;
    private int width, height;
    private float zoom = 1f, panX, panY;
    private float originX, originY, lastX, lastY, scroll;
    private boolean attached, direct, moved, dragging, twoFingers;

    @SuppressLint("ClickableViewAccessibility")
    public LighthopVideoComponent(NshComponentContext context, long coreHandle) {
        this.context = context;
        core = coreHandle;
        viewport = new FrameLayout(context.getContext());
        video = new TextureView(context.getContext()) {
            @Override protected void onWindowVisibilityChanged(int visibility) {
                super.onWindowVisibilityChanged(visibility);
                if (getSurfaceTextureListener() != LighthopVideoComponent.this) return;
                if (visibility != View.VISIBLE) {
                    detach();
                } else if (isAvailable()) {
                    attach(getSurfaceTexture());
                }
            }
        };
        video.setOpaque(false);
        video.setSurfaceTextureListener(this);
        video.addOnLayoutChangeListener((view, left, top, right, bottom, l, t, r, b) -> layoutVideo());
        viewport.addView(video);
        viewport.setOnTouchListener((view, event) -> touch(event));
        slop = ViewConfiguration.get(context.getContext()).getScaledTouchSlop();
        pinch = new ScaleGestureDetector(context.getContext(), new ScaleGestureDetector.SimpleOnScaleGestureListener() {
            @Override public boolean onScale(ScaleGestureDetector detector) {
                float factor = detector.getScaleFactor();
                if (Math.abs(factor - 1f) < 0.04f) return false;
                float before = zoom;
                zoom = Math.max(1f, Math.min(5f, zoom * factor));
                float ratio = zoom / before;
                panX = panX * ratio + (1f - ratio) * (detector.getFocusX() - video.getWidth() / 2f);
                panY = panY * ratio + (1f - ratio) * (detector.getFocusY() - video.getHeight() / 2f);
                moved = true;
                layoutVideo();
                return true;
            }
        });
        pinch.setQuickScaleEnabled(false);
    }

    @Override public View view() { return viewport; }

    @Override public void setProp(String name, Object value) {
        if ("mode".equals(name)) {
            boolean next = "direct".equals(value);
            if (next != direct) cancelDrag();
            direct = next;
        } else if ("zoomReset".equals(name)) {
            zoom = 1f;
            panX = panY = 0f;
            layoutVideo();
        }
    }

    public void onVideoSize(int w, int h) {
        int generation = surfaceGeneration;
        video.post(() -> {
            if (!attached || generation != surfaceGeneration) return;
            width = w;
            height = h;
            layoutVideo();
            Map<String, Object> event = new HashMap<>();
            event.put("width", w);
            event.put("height", h);
            context.emit("videoSize", event);
        });
    }

    private void layoutVideo() {
        if (!attached) return;
        int w = video.getWidth(), h = video.getHeight();
        if (width <= 0 || height <= 0 || w <= 0 || h <= 0) {
            video.setAlpha(0f);
            return;
        }
        float fit = Math.min((float) w / width, (float) h / height) * zoom;
        float dx = Math.max(0f, (width * fit - w) / 2);
        float dy = Math.max(0f, (height * fit - h) / 2);
        panX = Math.max(-dx, Math.min(dx, panX));
        panY = Math.max(-dy, Math.min(dy, panY));
        image.set(0, 0, width * fit, height * fit);
        image.offset((w - image.width()) / 2 + panX, (h - image.height()) / 2 + panY);
        video.setScaleX(image.width() / w);
        video.setScaleY(image.height() / h);
        video.setTranslationX(panX);
        video.setTranslationY(panY);
        video.setAlpha(1f);
    }

    private void send(int action, int x, int y) {
        if (attached && core != 0) LighthopCoreBridge.nativePointer(core, action, x, y);
    }

    private boolean absolute(int action, float x, float y) {
        if (!image.contains(x, y)) return false;
        int px = Math.round((x - image.left) / image.width() * 65535f);
        int py = Math.round((y - image.top) / image.height() * 65535f);
        send(action, px, py);
        return true;
    }

    private void startDrag() {
        if (!attached || twoFingers || moved || (direct && !absolute(ABSOLUTE, lastX, lastY))) return;
        dragging = true;
        video.postDelayed(confirmDrag, DRAG_CONFIRM_INTERVAL_MS);
        send(DOWN, 1, 0);
    }

    private void confirmDrag() {
        if (!dragging || !attached) return;
        video.postDelayed(confirmDrag, DRAG_CONFIRM_INTERVAL_MS);
        send(HELD, 1, 0);
    }

    private void cancelDrag() {
        video.removeCallbacks(hold);
        video.removeCallbacks(confirmDrag);
        if (dragging) send(UP, 1, 0);
        dragging = false;
    }

    private boolean touch(MotionEvent event) {
        if (!attached || width <= 0 || height <= 0 || video.getAlpha() == 0f) return false;
        pinch.onTouchEvent(event);
        float x = event.getX(), y = event.getY();
        if (event.getPointerCount() >= 2) {
            x = (x + event.getX(1)) / 2;
            y = (y + event.getY(1)) / 2;
        }
        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                cancelDrag();
                moved = twoFingers = false;
                originX = lastX = x;
                originY = lastY = y;
                video.postDelayed(hold, ViewConfiguration.getLongPressTimeout());
                return true;
            case MotionEvent.ACTION_POINTER_DOWN:
                cancelDrag();
                twoFingers = true;
                scroll = 0;
                originX = lastX = x;
                originY = lastY = y;
                return true;
            case MotionEvent.ACTION_MOVE:
                if (!moved && !dragging && Math.hypot(x - originX, y - originY) < slop) return true;
                moved = true;
                video.removeCallbacks(hold);
                float dx = x - lastX, dy = y - lastY;
                lastX = x;
                lastY = y;
                if (twoFingers) {
                    if (event.getPointerCount() < 2) return true;
                    if (zoom > 1f) {
                        panX += dx;
                        panY += dy;
                        layoutVideo();
                    } else if (!pinch.isInProgress()) {
                        scroll += dy / Math.max(1f, slop * 2f);
                        int lines = (int) scroll;
                        if (lines != 0) send(SCROLL, 0, lines);
                        scroll -= lines;
                    }
                } else if (direct) {
                    absolute(ABSOLUTE, x, y);
                } else {
                    send(RELATIVE, Math.round(dx * width / image.width()), Math.round(dy * height / image.height()));
                }
                return true;
            case MotionEvent.ACTION_UP:
                if (!moved && !dragging) {
                    if (twoFingers) {
                        if (!direct || absolute(ABSOLUTE, x, y)) send(CLICK, 2, 0);
                    } else if (direct) {
                        absolute(TAP, x, y);
                    } else {
                        send(CLICK, 1, 0);
                    }
                }
                cancelDrag();
                return true;
            case MotionEvent.ACTION_CANCEL:
                cancelDrag();
                return true;
            default:
                return true;
        }
    }

    @Override public void onSurfaceTextureAvailable(SurfaceTexture texture, int w, int h) {
        if (video.getWindowVisibility() == View.VISIBLE) attach(texture);
    }

    private void attach(SurfaceTexture texture) {
        if (attached || texture == null || core == 0) return;
        surfaceGeneration++;
        video.setAlpha(0f);
        attached = true;
        Surface surface = new Surface(texture);
        try {
            LighthopCoreBridge.nativeAttachVideoSurface(core, surface, this);
            LighthopCoreBridge.nativeRequestKeyframe(core);
        } finally {
            surface.release();
        }
    }

    @Override public void onSurfaceTextureSizeChanged(SurfaceTexture texture, int w, int h) { layoutVideo(); }
    @Override public void onSurfaceTextureUpdated(SurfaceTexture texture) {}

    @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture texture) {
        detach();
        return true;
    }

    private void detach() {
        if (!attached) return;
        cancelDrag();
        attached = false;
        width = height = 0;
        LighthopCoreBridge.nativeDetachVideoSurface(core, this);
    }

    @Override public void destroy() {
        video.setSurfaceTextureListener(null);
        detach();
    }
}
