package dev.lighthop.mobile;

import android.view.Surface;

public final class LighthopCoreBridge {
    static {
        System.loadLibrary("lighthop_jni");
    }

    private LighthopCoreBridge() {}

    public static native long nativeStartEngine(String stateDir);
    public static native String nativeReadEndpointJson(long handle);
    public static native void nativeOnBackgrounded(long handle);
    public static native void nativePointer(long handle, int action, int x, int y);
    public static native void nativeAttachVideoSurface(long handle, Surface surface, LighthopVideoComponent view);
    public static native void nativeDetachVideoSurface(long handle, LighthopVideoComponent view);
    public static native void nativeRequestKeyframe(long handle);
    public static native void nativeStopEngine(long handle);
}
