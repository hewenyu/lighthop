import { expect, open, test } from "nsh/test";
import {
  IpcRpcError,
  parseEndpointConfig,
  readEndpointFromEnv,
  SessionBridge,
  type SessionEvent,
} from "../SessionBridge";

async function waitForCondition(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs = 5000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 20);
    });
  }
  throw new Error("Timed out waiting for condition");
}

test("SessionBridge completes live authenticated session lifecycle and receives C++ push events", async () => {
  const endpoint = readEndpointFromEnv();
  expect(endpoint).not.toBeNull();

  const bridge = await SessionBridge.connect(endpoint!);
  const events: SessionEvent[] = [];
  bridge.onEvent((event) => {
    events.push(event);
  });

  const status = await bridge.engineStatus();
  expect(status.abiVersion).toBe(1);
  expect(status.coreVersion).toBe("0.1.0");
  expect(typeof status.hostSupported).toBe("boolean");
  expect(typeof status.screenCaptureOk).toBe("boolean");
  expect(typeof status.accessibilityOk).toBe("boolean");
  expect(typeof status.screenCaptureRestartRequired).toBe("boolean");

  const perms = await bridge.permissionsStatus();
  expect(perms.hostSupported).toBe(status.hostSupported);
  expect(perms.canShareDesktop).toBe(status.canShareDesktop);
  expect(perms.screenCaptureOk).toBe(status.screenCaptureOk);
  expect(perms.accessibilityOk).toBe(status.accessibilityOk);
  expect(perms.screenCaptureRestartRequired).toBe(status.screenCaptureRestartRequired);

  const created = await bridge.createSession();
  expect(/^[1-9][0-9]*$/.test(created.handle)).toBe(true);
  expect(created.state).toBe("stopped");

  const started = await bridge.startSession(created.handle);
  expect(started.state).toBe("running");
  expect(started.windowOpen).toBe(true);

  await waitForCondition(() =>
    events.some(
      (e) =>
        e.event === "session.state" &&
        e.handle === created.handle &&
        e.state === "running" &&
        e.windowOpen,
    ),
  );

  const emitted = await bridge.emitSessionEvent(created.handle, 1001, "9001");
  expect(emitted.emitted).toBe(true);

  await waitForCondition(() =>
    events.some(
      (e) =>
        e.event === "session.custom" &&
        e.handle === created.handle &&
        e.eventType === 1001 &&
        e.eventValue === "9001",
    ),
  );

  const stopped = await bridge.stopSession(created.handle);
  expect(stopped.state).toBe("stopped");
  expect(stopped.windowOpen).toBe(false);

  await waitForCondition(() =>
    events.some(
      (e) =>
        e.event === "session.state" &&
        e.handle === created.handle &&
        e.state === "stopped" &&
        !e.windowOpen,
    ),
  );

  const destroyed = await bridge.destroySession(created.handle);
  expect(destroyed.destroyed).toBe(true);

  let staleError: unknown = null;
  try {
    await bridge.getSessionState(created.handle);
  } catch (err) {
    staleError = err;
  }
  expect(staleError instanceof IpcRpcError).toBe(true);
  expect((staleError as IpcRpcError).code).toBe(-5);

  await bridge.close();
});

test("App TSX UI drives live C++ Core session controls over authenticated IPC", async () => {
  const endpoint = readEndpointFromEnv();
  expect(endpoint).not.toBeNull();

  const app = await open("../App.tsx", { network: "live", platform: "linux", width: 1000, height: 730 });
  await app.waitFor("核心已连接");
  expect(app.shows("id:start-session")).toBe(false);
  await app.press("id:open-settings");
  await app.waitFor("核心已连接 v0.1.0");
  await app.press("id:show-diagnostics");

  await app.press("id:start-session");
  await app.waitFor("会话运行中");
  await app.waitFor("窗口已打开");

  await app.press("id:emit-frame-ack");
  await app.waitFor("帧回执 9001");

  const peerBridge = await SessionBridge.connect(endpoint!);
  const peerSession = await peerBridge.createSession();
  await peerBridge.startSession(peerSession.handle);
  await peerBridge.emitSessionEvent(peerSession.handle, 1001, "7777");
  await peerBridge.stopSession(peerSession.handle);
  await peerBridge.destroySession(peerSession.handle);
  await peerBridge.close();

  await app.wait(100);
  expect(app.texts()).toContain("会话运行中");
  expect(app.texts()).toContain("窗口已打开");
  expect(app.texts()).toContain("帧回执 9001");
  expect(app.texts()).not.toContain("帧回执 7777");

  await app.press("id:stop-session");
  await app.waitFor("会话已停止");
  await app.waitFor("窗口已关闭");

  await app.press("id:destroy-session");
  await app.waitFor("会话已销毁");
  await app.press("id:close-settings");
  expect(app.texts()).toContain("核心已连接");
});

export interface DualDaemonE2eConfig {
  serverUrl: string;
  ctrlEndpointRaw: string;
  hostEndpointRaw: string;
  busyEndpointRaw: string;
  permStubEndpointRaw?: string;
  ctrlStateDir: string;
  hostStateDir: string;
  busyStateDir: string;
}

export function registerDualDaemonE2eTest(cfg: DualDaemonE2eConfig): void {
  test("Live dual-daemon control plane covers connect, HUD controls, TOFU block/re-pin, busy/offline errors, and 20x stress", async () => {
    const ctrl = await SessionBridge.connect(parseEndpointConfig(cfg.ctrlEndpointRaw), { requestTimeoutMs: 12000 });
    const host = await SessionBridge.connect(parseEndpointConfig(cfg.hostEndpointRaw), { requestTimeoutMs: 12000 });
    const busyCtrl = await SessionBridge.connect(parseEndpointConfig(cfg.busyEndpointRaw), { requestTimeoutMs: 12000 });

    const ctrlEvents: SessionEvent[] = [];
    const hostEvents: SessionEvent[] = [];
    ctrl.onEvent((e) => ctrlEvents.push(e));
    host.onEvent((e) => hostEvents.push(e));

    await ctrl.configureServer({ url: cfg.serverUrl, allowInsecureHttp: true, stateDir: cfg.ctrlStateDir, deviceName: "Ctrl", canHost: false });
    await host.configureServer({ url: cfg.serverUrl, allowInsecureHttp: true, stateDir: cfg.hostStateDir, deviceName: "Host", canHost: true });
    await busyCtrl.configureServer({ url: cfg.serverUrl, allowInsecureHttp: true, stateDir: cfg.busyStateDir, deviceName: "BusyCtrl", canHost: false });

    const hostReg = await host.authRegister("desktop-alice", "StrongPass!123");
    const mobile = await open("../App.tsx", {
      width: 360, height: 740, network: "live", colorScheme: "light",
      host: { params: { controllerOnly: true, LH_ENDPOINT: cfg.ctrlEndpointRaw } },
    });
    await mobile.waitUntil(() => mobile.value("id:server-address") === cfg.serverUrl);
    expect(mobile.shows("id:connect-core")).toBe(false);
    expect(mobile.value("id:server-address")).toBe(cfg.serverUrl);
    await mobile.type("id:auth-username", "desktop-alice");
    await mobile.type("id:auth-password", "StrongPass!123");
    await mobile.press("id:auth-login");
    let showedEmptyList = false;
    await mobile.waitUntil(() => {
      showedEmptyList ||= mobile.shows("id:empty-devices");
      return mobile.texts().includes("Host");
    });
    expect(showedEmptyList).toBe(false);
    await mobile.waitFor("Ctrl");
    expect(mobile.texts()).toContain("仅作为主控端");
    await mobile.setViewport(720, 350);
    expect(mobile.texts()).not.toContain("仅作为主控端");
    expect(mobile.shows("id:connect-device-" + hostReg.deviceId)).toBe(true);
    await mobile.setViewport(360, 740);
    expect(mobile.texts()).toContain("仅作为主控端");
    expect(mobile.shows("id:toggle-host")).toBe(false);
    expect(mobile.storage()["lighthop.server"]).toBe(cfg.serverUrl);
    expect(Object.keys(mobile.storage())).toEqual(["lighthop.server"]);
    expect(mobile.shows("id:connect-device-" + hostReg.deviceId)).toBe(true);
    expect(mobile.shows("id:allow-host")).toBe(false);
    const ctrlLogin = await ctrl.authStatus();
    expect(ctrlLogin.canHost).toBe(false);
    let changeError: unknown = null;
    try {
      await ctrl.configureServer({ url: "https://other.example.com", canHost: true });
    } catch (e) {
      changeError = e;
    }
    expect(changeError instanceof IpcRpcError).toBe(true);
    expect((await ctrl.authStatus()).serverUrl).toBe(cfg.serverUrl);
    await mobile.press("id:open-settings");
    await mobile.press("id:edit-device-name");
    await mobile.clear("id:device-name");
    await mobile.press("id:save-device-name");
    expect((await ctrl.authStatus()).deviceName).toBe("Ctrl");
    const warning = "text:请输入设备名称";
    const lightColor = mobile.spanStyle(warning).color;
    await mobile.setColorScheme("dark");
    expect(mobile.spanStyle(warning).color).not.toBe(lightColor);
    expect(mobile.value("id:device-name")).toBe("");
    await mobile.type("id:device-name", "工作室手机");
    expect(mobile.shows(warning)).toBe(false);
    await mobile.press("id:save-device-name");
    await mobile.waitFor("工作室手机");
    expect(mobile.storage()["lighthop.deviceName"]).toBe("工作室手机");
    const renamed = (await host.listDevices()).devices.find(d => d.id === ctrlLogin.deviceId);
    expect(renamed?.name).toBe("工作室手机");
    expect(renamed?.canHost).toBe(false);
    await mobile.press("id:close-settings");
    await busyCtrl.authLogin("desktop-alice", "StrongPass!123");
    expect(hostReg.loggedIn).toBe(true);
    expect(ctrlLogin.loggedIn).toBe(true);

    const list = await ctrl.listDevices();
    const hostEntry = list.devices.find((d) => d.id === hostReg.deviceId);
    expect(hostEntry !== undefined && hostEntry.online).toBe(true);

    let selfErr: unknown = null;
    try {
      await ctrl.connectDevice(ctrlLogin.deviceId, "office");
    } catch (err) {
      selfErr = err;
    }
    expect(selfErr instanceof IpcRpcError).toBe(true);

    ctrlEvents.length = 0;
    const metrics = await ctrl.connectDevice(hostReg.deviceId, "office");
    expect(metrics.active).toBe(true);
    expect(metrics.path).toBe("P2P 直连");
    await waitForCondition(() =>
      ctrlEvents.some((e) => e.event === "session.metrics" && e.active),
    );
    expect(ctrlEvents.some((e) => e.event === "session.metrics" && !e.active)).toBe(false);

    const updated = await ctrl.setSessionControls({ profile: "gaming", relativeMouse: true, muted: true });
    expect(updated.profile).toBe("gaming");
    expect(updated.relativeMouse).toBe(true);
    expect(updated.muted).toBe(true);

    await ctrl.sendClipboard("CLIPBOARD_E2E_OK");
    await waitForCondition(() =>
      hostEvents.some((e) => e.event === "clipboard.received" && e.text === "CLIPBOARD_E2E_OK"),
    );

    let busyErr: unknown = null;
    try {
      await busyCtrl.connectDevice(hostReg.deviceId, "office");
    } catch (err) {
      busyErr = err;
    }
    expect(busyErr instanceof IpcRpcError).toBe(true);
    expect((busyErr as IpcRpcError).code).toBe(-15);

    const waitForHostIdle = () =>
      waitForCondition(async () => {
        const d = (await ctrl.listDevices()).devices.find((x) => x.id === hostReg.deviceId);
        return Boolean(d && d.online && !d.busy);
      });

    ctrlEvents.length = 0;
    await host.disconnectRemoteSession();
    await waitForCondition(() =>
      ctrlEvents.some((e) => e.event === "session.metrics" && !e.active),
    );
    await waitForHostIdle();

    const fakeOldKey = "11".repeat(32);
    await ctrl.resolveTofu(hostReg.deviceId, true, fakeOldKey);
    ctrlEvents.length = 0;
    let tofuErr: unknown = null;
    try {
      await ctrl.connectDevice(hostReg.deviceId, "office");
    } catch (err) {
      tofuErr = err;
    }
    expect(tofuErr instanceof IpcRpcError).toBe(true);
    expect((tofuErr as IpcRpcError).code).toBe(-12);
    await waitForCondition(() => ctrlEvents.some((e) => e.event === "session.tofu_mismatch"));
    const mismatchEv = ctrlEvents.find((e) => e.event === "session.tofu_mismatch");
    expect(mismatchEv !== undefined && mismatchEv.event === "session.tofu_mismatch").toBe(true);
    const receivedKey = mismatchEv && mismatchEv.event === "session.tofu_mismatch" ? mismatchEv.receivedPubkeyHex : "";
    await waitForHostIdle();

    await mobile.waitFor("设备身份已更改");
    expect(mobile.texts()).toContain(receivedKey);
    await mobile.press("id:tofu-reject");
    await mobile.waitFor("已取消连接");
    let blockedAgain: unknown = null;
    try {
      await ctrl.connectDevice(hostReg.deviceId, "office");
    } catch (err) {
      blockedAgain = err;
    }
    expect(blockedAgain instanceof IpcRpcError).toBe(true);
    expect((blockedAgain as IpcRpcError).code).toBe(-12);
    await waitForHostIdle();

    await mobile.waitFor("设备身份已更改");
    await mobile.press("id:tofu-confirm-checkbox");
    await mobile.press("id:tofu-accept");
    await mobile.waitFor("已更新设备指纹，请重新连接");
    const repinned = await ctrl.connectDevice(hostReg.deviceId, "office");
    expect(repinned.active).toBe(true);
    hostEvents.length = 0;
    await ctrl.disconnectRemoteSession();
    await waitForCondition(() =>
      hostEvents.some((e) => e.event === "session.metrics" && !e.active),
    );

    for (let i = 0; i < 20; i++) {
      const m = await ctrl.connectDevice(hostReg.deviceId, i % 2 === 0 ? "office" : "gaming");
      expect(m.active).toBe(true);
      hostEvents.length = 0;
      await ctrl.disconnectRemoteSession();
      await waitForCondition(() =>
        hostEvents.some((e) => e.event === "session.metrics" && !e.active),
      );
    }
    const stAfter = await ctrl.engineStatus();
    expect(stAfter.activeSessions).toBe(0);

    await host.authLogout();
    let offErr: unknown = null;
    try {
      await ctrl.connectDevice(hostReg.deviceId, "office");
    } catch (err) {
      offErr = err;
    }
    expect(offErr instanceof IpcRpcError).toBe(true);

    await mobile.press("id:open-settings");
    await mobile.press("id:auth-logout");
    await mobile.waitFor("id:auth-login");
    expect((await ctrl.authStatus()).loggedIn).toBe(false);
    await ctrl.close();
    await host.close();
    await busyCtrl.close();
  });

  if (cfg.permStubEndpointRaw) {
    const stubEpRaw = cfg.permStubEndpointRaw;
    test("Live App.tsx over loopback IPC refreshes macOS permissions on foreground, enforces manual opt-in, and retries after core disconnect", async () => {
      const admin = await SessionBridge.connect(parseEndpointConfig(stubEpRaw));
      const setStub = (patch: Record<string, unknown>) =>
        admin.request<{ ok: boolean; openedTargets: string[]; setHostCalls: boolean[]; canHost: boolean }>("test.set_state", patch);

      await setStub({
        hostSupported: true,
        screenCaptureOk: true,
        accessibilityOk: false,
        screenCaptureRestartRequired: false,
        loggedIn: true,
        canHost: false,
        resetLogs: true,
      });

      const app = await open("../App.tsx", {
        network: "live",
        platform: "macos",
        width: 1000,
        height: 760,
        host: { params: { LH_ENDPOINT: stubEpRaw } },
      });
      await app.waitFor("id:toggle-host");
      expect(app.texts()).toContain("未开启远控 · 缺少系统权限");
      expect(app.texts()).not.toContain("仅作为主控端");
      expect(app.shows("id:open-accessibility-settings")).toBe(true);
      expect(app.shows("id:open-screen-capture-settings")).toBe(false);

      await app.press("id:open-accessibility-settings");
      const afterOpen = await setStub({});
      expect(afterOpen.openedTargets).toEqual(["accessibility"]);

      await app.setLifecycle("inactive");
      await setStub({ accessibilityOk: true });
      await app.setLifecycle("active");
      await app.waitFor("已关闭远控");
      expect(app.shows("id:host-permission-guide")).toBe(false);
      const afterGrant = await setStub({});
      expect(afterGrant.setHostCalls).toEqual([]);
      expect(afterGrant.canHost).toBe(false);

      await app.press("id:toggle-host");
      await app.waitFor("已开启远控");
      expect((await setStub({})).setHostCalls).toEqual([true]);

      await app.press("id:toggle-host");
      await app.waitFor("已关闭远控");
      expect((await setStub({})).setHostCalls).toEqual([true, false]);

      await setStub({ loggedIn: false, dropAppConnections: true });
      await app.waitFor("核心离线");
      expect(app.texts()).toContain("重试");
      await app.press("id:connect-core");
      await app.waitFor("核心已连接");

      await admin.close();
    });
  }
}
