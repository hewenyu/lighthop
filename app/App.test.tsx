import { expect, open, test } from "nsh/test";
import { parseEventSeq, resolveMainRoute, SessionSyncGuard } from "./sessionSync";

test("compact sign-in keeps diagnostics out of the way and cannot save to a missing core", async () => {
  const app = await open("./App.tsx", { width: 360, height: 720 });
  expect(app.value("id:server-address")).toBe("https://lighthop.local");
  expect(app.shows("id:auth-login")).toBe(true);
  expect(app.shows("id:start-session")).toBe(false);
  expect(app.shows("id:devices")).toBe(false);
  expect(app.texts()).toContain("核心离线");
  await app.clear("id:server-address");
  await app.type("id:server-address", "https://studio.example.com");
  await app.press("id:save-server");
  expect(app.texts()).toContain("请先连接本机核心");
  expect(app.texts()).not.toContain("已保存服务器地址");
});

test("switching account mode clears the secret and keeps the chosen server", async () => {
  const app = await open("./App.tsx", { width: 1080, height: 720, colorScheme: "dark" });
  await app.type("id:auth-password", "private");
  await app.press("id:switch-auth");
  expect(app.shows("id:auth-register")).toBe(true);
  expect(app.value("id:auth-password")).toBe("");
  expect(app.value("id:server-address")).toBe("https://lighthop.local");
  await app.press("id:switch-auth");
  expect(app.shows("id:auth-login")).toBe(true);
});

test("HTTP permission applies only to the address the user confirmed", async () => {
  const app = await open("./App.tsx");
  await app.clear("id:server-address");
  await app.type("id:server-address", "http://127.0.0.1:9090");
  expect(app.texts().some((t) => t.includes("明文 HTTP"))).toBe(true);
  await app.press("id:allow-insecure-http");
  expect(app.texts()).toContain("已允许 HTTP 调试");
  await app.type("id:server-address", "1");
  expect(app.texts()).not.toContain("已允许 HTTP 调试");
});

test("remembers the server and quality without granting HTTP or desktop access again", async () => {
  const app = await open("./App.tsx", {
    platform: "linux",
    storage: { "lighthop.server": "http://127.0.0.1:9000", "lighthop.quality": "gaming" },
  });
  await app.waitFor("允许此地址使用 HTTP");
  expect(app.value("id:server-address")).toBe("http://127.0.0.1:9000");
  expect(app.shows("id:allow-host")).toBe(false);
  await app.press("id:open-settings");
  expect(app.texts()).toContain("高帧率低延迟");
  await app.press("id:toggle-quality");
  await app.waitUntil(() => app.storage()["lighthop.quality"] === "office");
});

test("controller-only settings expose quality and routing but no desktop controls", async () => {
  const app = await open("./App.tsx", { host: { params: { controllerOnly: true } } });
  await app.press("id:open-settings");
  expect(app.shows("id:start-session")).toBe(false);
  expect(app.shows("id:allow-host")).toBe(false);
  expect(app.texts()).toContain("公共盲中继兜底");
  expect(app.texts()).toContain("文字清晰");
  await app.press("id:toggle-quality");
  expect(app.texts()).toContain("高帧率低延迟");
  await app.press("id:cycle-relay-policy");
  expect(app.texts()).toContain("私有自建中继");
  await app.press("id:cycle-relay-policy");
  expect(app.texts()).toContain("仅 P2P 直连");
  await app.press("id:close-settings");
  expect(app.shows("id:auth-login")).toBe(true);
});

test("Android back returns from settings to the account form", async () => {
  const app = await open("./App.tsx", { platform: "android", width: 360, height: 640 });
  await app.press("id:open-settings");
  await app.back();
  expect(app.shows("id:auth-login")).toBe(true);
});

test("Android only offers the HTTP override for the three local development hosts", async () => {
  const app = await open("./App.tsx", { platform: "android", width: 390, height: 800 });
  for (const address of ["http://studio.example.com", "http://localhost.example.com", "http://10.0.2.20:8000"]) {
    await app.clear("id:server-address");
    await app.type("id:server-address", address);
    expect(app.shows("id:allow-insecure-http")).toBe(false);
    expect(app.texts().some(t => t.includes("请使用 HTTPS"))).toBe(true);
  }
  for (const address of ["http://localhost/", "http://127.0.0.1:19365", "http://10.0.2.2:8000/"]) {
    await app.clear("id:server-address");
    await app.type("id:server-address", address);
    expect(app.shows("id:allow-insecure-http")).toBe(true);
  }
});

test("Windows standalone UI without LH_ENDPOINT guides users to Lighthop.exe and hides retry", async () => {
  const app = await open("./App.tsx", { platform: "windows", width: 960, height: 680 });
  expect(app.texts()).toContain("核心离线");
  expect(app.texts()).toContain("请关闭此窗口，打开 Lighthop.exe 启动应用");
  expect(app.texts()).not.toContain("重试");
  await app.press("id:open-settings");
  expect(app.texts()).toContain("核心离线");
  expect(app.texts()).not.toContain("重试");
  await app.press("id:close-settings");
  await app.clear("id:server-address");
  await app.type("id:server-address", "https://studio.example.com");
  await app.press("id:save-server");
  expect(app.texts()).toContain("请关闭此窗口，打开 Lighthop.exe 启动应用");
});

test("macOS host permission guide covers all 3 missing permission combinations and 3 device host states", async () => {
  const cases = [
    {
      screenCaptureOk: false,
      accessibilityOk: true,
      summary: "缺少「屏幕与系统音频录制」权限，暂无法被远控",
      screenBtn: true,
      axBtn: false,
      restartHint: true,
    },
    {
      screenCaptureOk: true,
      accessibilityOk: false,
      summary: "缺少「辅助功能」权限，暂无法被远控",
      screenBtn: false,
      axBtn: true,
      restartHint: false,
    },
    {
      screenCaptureOk: false,
      accessibilityOk: false,
      summary: "缺少「屏幕与系统音频录制」和「辅助功能」权限，暂无法被远控",
      screenBtn: true,
      axBtn: true,
      restartHint: true,
    },
  ];

  for (const c of cases) {
    const loginApp = await open("./e2e/host-permissions.fixture.tsx", {
      platform: "macos",
      width: 1000,
      height: 760,
      host: {
        params: {
          screen: "login",
          hostSupported: true,
          screenCaptureOk: c.screenCaptureOk,
          accessibilityOk: c.accessibilityOk,
        },
      },
    });
    expect(loginApp.shows("id:allow-host")).toBe(true);
    expect(loginApp.shows("id:host-permission-guide")).toBe(true);
    expect(loginApp.texts()).toContain(c.summary);
    expect(loginApp.shows("id:open-screen-capture-settings")).toBe(c.screenBtn);
    expect(loginApp.shows("id:open-accessibility-settings")).toBe(c.axBtn);
    expect(loginApp.texts().some((t) => t.includes("退出并重新打开 Lighthop"))).toBe(c.restartHint);
    if (c.screenBtn) {
      await loginApp.press("id:open-screen-capture-settings");
      expect(loginApp.texts()).toContain("opened:screen_capture");
    }
    if (c.axBtn) {
      await loginApp.press("id:open-accessibility-settings");
      expect(loginApp.texts()).toContain("opened:accessibility");
    }
    await loginApp.press("id:recheck-permissions");
    expect(loginApp.texts()).toContain("rechecks:1");

    const devicesApp = await open("./e2e/host-permissions.fixture.tsx", {
      platform: "macos",
      width: 1000,
      height: 760,
      host: {
        params: {
          screen: "devices",
          hostSupported: true,
          screenCaptureOk: c.screenCaptureOk,
          accessibilityOk: c.accessibilityOk,
        },
      },
    });
    expect(devicesApp.shows("id:toggle-host")).toBe(true);
    expect(devicesApp.texts()).toContain("未开启远控 · 缺少系统权限");
    expect(devicesApp.texts()).not.toContain("仅作为主控端");
    expect(devicesApp.texts()).toContain(c.summary);
  }

  const readyApp = await open("./e2e/host-permissions.fixture.tsx", {
    platform: "macos",
    width: 1000,
    height: 760,
    host: {
      params: {
        screen: "devices",
        hostSupported: true,
        screenCaptureOk: true,
        accessibilityOk: true,
      },
    },
  });
  expect(readyApp.shows("id:toggle-host")).toBe(true);
  expect(readyApp.shows("id:host-permission-guide")).toBe(false);
  expect(readyApp.texts()).toContain("已关闭远控");
  expect(readyApp.texts()).not.toContain("仅作为主控端");
  await readyApp.press("id:toggle-host");
  expect(readyApp.texts()).toContain("已开启远控");
  await readyApp.press("id:toggle-host");
  expect(readyApp.texts()).toContain("已关闭远控");

  const ctrlOnlyApp = await open("./e2e/host-permissions.fixture.tsx", {
    platform: "linux",
    width: 1000,
    height: 760,
    host: {
      params: {
        screen: "devices",
        hostSupported: false,
        screenCaptureOk: false,
        accessibilityOk: false,
      },
    },
  });
  expect(ctrlOnlyApp.shows("id:toggle-host")).toBe(false);
  expect(ctrlOnlyApp.shows("id:host-permission-guide")).toBe(false);
  expect(ctrlOnlyApp.texts()).toContain("仅作为主控端");
});

test("SessionSyncGuard enforces monotonic BigInt seq ordering and epoch guards", () => {
  const sync = new SessionSyncGuard();
  expect(parseEventSeq("9007199254740993")).toBe(9007199254740993n);
  expect(parseEventSeq("bad")).toBeNull();

  expect(sync.acceptEventSeq("9007199254740993")).toBe(true);
  expect(sync.acceptEventSeq("9007199254740993")).toBe(false);
  expect(sync.acceptEventSeq("9007199254740992")).toBe(false);
  expect(sync.acceptEventSeq("9007199254740994")).toBe(true);
  expect(sync.acceptEventSeq(undefined)).toBe(true);

  sync.resetForConnection();
  expect(sync.acceptEventSeq("1")).toBe(true);

  const refresh = sync.beginRefresh();
  sync.invalidateRefresh();
  expect(sync.isLatestRefresh(refresh)).toBe(false);

  const host = sync.beginHostUpdate();
  sync.invalidateHostUpdate();
  expect(sync.isLatestHostEpoch(host)).toBe(false);

  const auth = sync.currentAuthEpoch();
  sync.invalidateAuth();
  expect(sync.isLatestAuthEpoch(auth)).toBe(false);

  const attempt = sync.beginSessionAttempt();
  const metricsVer = sync.currentMetricsVersion();
  sync.recordMetricsUpdate();
  expect(sync.isLatestMetricsVersion(metricsVer)).toBe(false);
  sync.beginSessionAttempt();
  expect(sync.isLatestSessionAttempt(attempt)).toBe(false);
});

test("resolveMainRoute returns one mutually exclusive route with TOFU alert highest priority", () => {
  expect(resolveMainRoute({ alert: true, settings: true, inSession: true })).toBe("tofu");
  expect(resolveMainRoute({ alert: false, settings: true, inSession: true })).toBe("settings");
  expect(resolveMainRoute({ alert: false, settings: false, inSession: true })).toBe("session");
  expect(resolveMainRoute({ alert: false, settings: false, inSession: false })).toBe("devices");
});

test("TrustPrompt resets confirmation checkbox when fingerprint changes for the same deviceId", async () => {
  const app = await open("./e2e/tofu-prompt.fixture.tsx", {
    platform: "android",
    width: 390,
    height: 844,
  });
  expect(app.shows("id:tofu-modal")).toBe(true);
  expect(app.enabled("id:tofu-accept")).toBe(false);
  await app.press("id:tofu-confirm-checkbox");
  expect(app.enabled("id:tofu-accept")).toBe(true);

  const rotatedReceived = "cc".repeat(32);
  await app.host.send("test.tofu", {
    v: 1,
    event: "session.tofu_mismatch",
    seq: "2",
    targetDeviceId: "dev-host-1",
    expectedPubkeyHex: "aa".repeat(32),
    receivedPubkeyHex: rotatedReceived,
  });
  await app.waitFor(rotatedReceived);
  expect(app.enabled("id:tofu-accept")).toBe(false);
  expect(app.texts()).toContain("resolved:none");

  await app.press("id:tofu-confirm-checkbox");
  expect(app.enabled("id:tofu-accept")).toBe(true);
  const rotatedExpected = "dd".repeat(32);
  await app.host.send("test.tofu", {
    v: 1,
    event: "session.tofu_mismatch",
    seq: "3",
    targetDeviceId: "dev-host-1",
    expectedPubkeyHex: rotatedExpected,
    receivedPubkeyHex: rotatedReceived,
  });
  await app.waitFor(rotatedExpected);
  expect(app.enabled("id:tofu-accept")).toBe(false);
  expect(app.texts()).toContain("resolved:none");

  await app.press("id:tofu-confirm-checkbox");
  expect(app.enabled("id:tofu-accept")).toBe(true);
  await app.press("id:tofu-accept");
  await app.waitFor(`text:resolved:accept:${rotatedReceived}`);
});


