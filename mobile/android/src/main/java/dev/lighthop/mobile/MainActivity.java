package dev.lighthop.mobile;

import android.app.Activity;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.WindowInsetsController;
import android.widget.Toast;
import com.longbridge.nsh.NshView;
import java.io.File;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public final class MainActivity extends Activity {
    private static final long BACK_CONFIRM_WINDOW_MS = 2000L;
    private final AtomicLong coreHandle = new AtomicLong(0L);
    private final AtomicInteger activeVideoSessions = new AtomicInteger(0);
    private NshView nshView;
    private long lastBackPressMs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        KeystoreBridge.ensureMasterKey();

        File stateDir = new File(getFilesDir(), "lighthop");
        if (!stateDir.exists()) {
            stateDir.mkdirs();
        }
        long handle = LighthopCoreBridge.nativeStartEngine(stateDir.getAbsolutePath());
        coreHandle.set(handle);
        String endpointJson = handle != 0L ? LighthopCoreBridge.nativeReadEndpointJson(handle) : "";

        nshView = new NshView(this);
        nshView.registerComponent(
            "lighthop.video",
            ctx -> new LighthopVideoComponent(ctx, coreHandle.get(), activeVideoSessions));

        Map<String, Object> params = new HashMap<>();
        params.put("LH_ENDPOINT", endpointJson);
        params.put("platform", "android");
        params.put("deviceName", android.os.Build.MODEL);
        params.put("controllerOnly", Boolean.TRUE);
        nshView.setParams(params);

        setContentView(nshView);
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController controller = getWindow().getInsetsController();
            if (controller != null) controller.setSystemBarsAppearance(0,
                WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
        }
        nshView.loadAssetBundle("nsh");
    }

    @Override
    protected void onStop() {
        long handle = coreHandle.get();
        if (handle != 0L) {
            LighthopCoreBridge.nativeOnBackgrounded(handle);
        }
        if (nshView != null) {
            nshView.send("app.backgrounded", Collections.emptyMap());
        }
        super.onStop();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (nshView != null && nshView.handleBack()) {
            return;
        }
        if (activeVideoSessions.get() > 0) {
            long now = SystemClock.elapsedRealtime();
            if (now - lastBackPressMs <= BACK_CONFIRM_WINDOW_MS) {
                lastBackPressMs = 0L;
                moveTaskToBack(true);
            } else {
                lastBackPressMs = now;
                Toast.makeText(this, "再按一次返回将退到后台（会话保持）", Toast.LENGTH_SHORT).show();
            }
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        if (nshView != null) {
            nshView.destroy();
            nshView = null;
        }
        long handle = coreHandle.getAndSet(0L);
        if (handle != 0L) {
            LighthopCoreBridge.nativeStopEngine(handle);
        }
        super.onDestroy();
    }
}
