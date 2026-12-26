package dev.lighthop.mobile;

import android.app.Activity;
import android.os.Bundle;
import android.view.WindowInsetsController;
import com.longbridge.nsh.NshView;
import java.io.File;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

public final class MainActivity extends Activity {
    private NshView nshView;
    private long coreHandle;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        KeystoreBridge.ensureMasterKey();

        File stateDir = new File(getFilesDir(), "lighthop");
        if (!stateDir.exists()) {
            stateDir.mkdirs();
        }
        coreHandle = LighthopCoreBridge.nativeStartEngine(stateDir.getAbsolutePath());
        String endpointJson = coreHandle != 0 ? LighthopCoreBridge.nativeReadEndpointJson(coreHandle) : "";

        nshView = new NshView(this);
        nshView.registerComponent("lighthop.video", ctx -> new LighthopVideoComponent(ctx, coreHandle));

        Map<String, Object> params = new HashMap<>();
        params.put("LH_ENDPOINT", endpointJson);
        params.put("platform", "android");
        params.put("deviceName", android.os.Build.MODEL);
        params.put("controllerOnly", Boolean.TRUE);
        nshView.setParams(params);

        nshView.handle("input.reset", (data, reply) -> {
            if (coreHandle != 0) {
                LighthopCoreBridge.nativeOnBackgrounded(coreHandle);
            }
            reply.resolve(Collections.singletonMap("reset", Boolean.TRUE));
        });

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
        if (coreHandle != 0) {
            LighthopCoreBridge.nativeOnBackgrounded(coreHandle);
        }
        if (nshView != null) {
            nshView.send("app.backgrounded", Collections.emptyMap());
        }
        super.onStop();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (nshView == null || !nshView.handleBack()) {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        if (nshView != null) {
            nshView.destroy();
            nshView = null;
        }
        if (coreHandle != 0) {
            LighthopCoreBridge.nativeStopEngine(coreHandle);
            coreHandle = 0;
        }
        super.onDestroy();
    }
}
