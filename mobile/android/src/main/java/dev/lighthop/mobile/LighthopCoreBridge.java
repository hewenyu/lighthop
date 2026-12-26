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
    public static native void nativeAttachVideoSurface(long handle, Surface surface);
    public static native void nativeDetachVideoSurface(long handle);
    public static native void nativeStopEngine(long handle);
}
