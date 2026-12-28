package dev.lighthop.mobile;

import android.annotation.SuppressLint;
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
import java.util.concurrent.atomic.AtomicInteger;

public final class LighthopVideoComponent implements NshComponent, TextureView.SurfaceTextureListener {
    private final NshComponentContext context;
    private final long core;
    private final AtomicInteger activeSessions;
    private final FrameLayout viewport;
    private final TextureView video;
    private final ScaleGestureDetector pinch;
    private final VideoTouchState state;
    private final Runnable hold;
    private final Runnable confirmDrag;
    private volatile int surfaceGeneration;
    private boolean attached;

    public LighthopVideoComponent(NshComponentContext context, long coreHandle) {
        this(context, coreHandle, null);
    }

    @SuppressLint("ClickableViewAccessibility")
    public LighthopVideoComponent(NshComponentContext context, long coreHandle, AtomicInteger activeSessions) {
        this.context = context;
        this.core = coreHandle;
        this.activeSessions = activeSessions;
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
        hold = () -> state().startDrag();
        confirmDrag = () -> state().confirmDrag();
        int slop = ViewConfiguration.get(context.getContext()).getScaledTouchSlop();
        state = new VideoTouchState(new VideoTouchState.Sink() {
            @Override public void sendPointer(int action, int x, int y) {
                if (attached && core != 0) LighthopCoreBridge.nativePointer(core, action, x, y);
            }
            @Override public void scheduleHold(long delayMs) { video.postDelayed(hold, delayMs); }
            @Override public void cancelHold() { video.removeCallbacks(hold); }
            @Override public void scheduleDragConfirm(long delayMs) { video.postDelayed(confirmDrag, delayMs); }
            @Override public void cancelDragConfirm() { video.removeCallbacks(confirmDrag); }
            @Override public void onTransformChanged(float scaleX, float scaleY, float tx, float ty, float alpha) {
                video.setScaleX(scaleX);
                video.setScaleY(scaleY);
                video.setTranslationX(tx);
                video.setTranslationY(ty);
                video.setAlpha(alpha);
            }
        }, slop, ViewConfiguration.getLongPressTimeout());
        video.setOpaque(false);
        video.setSurfaceTextureListener(this);
        video.addOnLayoutChangeListener((view, left, top, right, bottom, l, t, r, b) ->
            state.setViewportSize(video.getWidth(), video.getHeight()));
        viewport.addView(video);
        viewport.setOnTouchListener((view, event) -> touch(event));
        pinch = new ScaleGestureDetector(context.getContext(), new ScaleGestureDetector.SimpleOnScaleGestureListener() {
            @Override public boolean onScaleBegin(ScaleGestureDetector detector) {
                state.onScaleBegin();
                return true;
            }
            @Override public boolean onScale(ScaleGestureDetector detector) {
                return state.onScale(detector.getScaleFactor(), detector.getFocusX(), detector.getFocusY());
            }
            @Override public void onScaleEnd(ScaleGestureDetector detector) {
                state.onScaleEnd();
            }
        });
        pinch.setQuickScaleEnabled(false);
    }

    private VideoTouchState state() {
        return state;
    }

    @Override public View view() { return viewport; }

    @Override public void setProp(String name, Object value) {
        if ("mode".equals(name)) {
            state.setDirect("direct".equals(value));
        } else if ("zoomReset".equals(name)) {
            state.resetZoom();
        }
    }

    public void onVideoSize(int w, int h) {
        int generation = surfaceGeneration;
        video.post(() -> {
            if (!attached || generation != surfaceGeneration) return;
            state.onVideoSize(w, h);
            Map<String, Object> event = new HashMap<>();
            event.put("width", w);
            event.put("height", h);
            context.emit("videoSize", event);
        });
    }

    private boolean touch(MotionEvent event) {
        int count = event.getPointerCount();
        float[] xs = new float[count];
        float[] ys = new float[count];
        for (int i = 0; i < count; i++) {
            xs[i] = event.getX(i);
            ys[i] = event.getY(i);
        }
        int action = event.getActionMasked();
        boolean visible = video.getAlpha() > 0f;
        if (attached && state.hasImage() && visible) {
            pinch.onTouchEvent(event);
        } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
            pinch.onTouchEvent(event);
        }
        return state.touch(action, event.getActionIndex(), count, xs, ys, visible);
    }

    @Override public void onSurfaceTextureAvailable(SurfaceTexture texture, int w, int h) {
        if (video.getWindowVisibility() == View.VISIBLE) attach(texture);
    }

    private void attach(SurfaceTexture texture) {
        if (attached || texture == null || core == 0) return;
        surfaceGeneration++;
        video.setAlpha(0f);
        attached = true;
        state.setAttached(true);
        state.setViewportSize(video.getWidth(), video.getHeight());
        if (activeSessions != null) activeSessions.incrementAndGet();
        Surface surface = new Surface(texture);
        try {
            LighthopCoreBridge.nativeAttachVideoSurface(core, surface, this);
            LighthopCoreBridge.nativeRequestKeyframe(core);
        } finally {
            surface.release();
        }
    }

    @Override public void onSurfaceTextureSizeChanged(SurfaceTexture texture, int w, int h) {
        state.setViewportSize(w, h);
    }

    @Override public void onSurfaceTextureUpdated(SurfaceTexture texture) {}

    @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture texture) {
        detach();
        return true;
    }

    private void detach() {
        if (!attached) return;
        attached = false;
        state.setAttached(false);
        if (activeSessions != null) activeSessions.decrementAndGet();
        LighthopCoreBridge.nativeDetachVideoSurface(core, this);
    }

    @Override public void destroy() {
        video.setSurfaceTextureListener(null);
        detach();
    }
}
