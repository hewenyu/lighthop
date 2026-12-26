package dev.lighthop.mobile;

import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import com.longbridge.nsh.NshComponent;
import com.longbridge.nsh.NshComponentContext;

public final class LighthopVideoComponent implements NshComponent, SurfaceHolder.Callback {
    private final SurfaceView surfaceView;
    private final long coreHandle;

    public LighthopVideoComponent(NshComponentContext context, long coreHandle) {
        this.coreHandle = coreHandle;
        this.surfaceView = new SurfaceView(context.getContext());
        this.surfaceView.getHolder().addCallback(this);
    }

    @Override
    public View view() {
        return surfaceView;
    }

    @Override
    public void setProp(String name, Object value) {}

    @Override
    public void command(String name, Object args) {}

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        if (coreHandle != 0) {
            LighthopCoreBridge.nativeAttachVideoSurface(coreHandle, holder.getSurface());
        }
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {}

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        if (coreHandle != 0) {
            LighthopCoreBridge.nativeDetachVideoSurface(coreHandle);
        }
    }

    @Override
    public void destroy() {
        surfaceView.getHolder().removeCallback(this);
        if (coreHandle != 0) {
            LighthopCoreBridge.nativeDetachVideoSurface(coreHandle);
        }
    }
}
