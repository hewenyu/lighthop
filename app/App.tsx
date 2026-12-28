import { cleanup, effect, host, lifecycle, mount, platform, signal, Storage, View } from "nsh";
import { BackHandler } from "nsh/mobile";
import { Devices, TrustPrompt } from "./Devices";
import { missingPermissionsSummary } from "./HostPermissionGuide";
import { Login } from "./Login";
import { MobileSessionView } from "./MobileSessionView";
import { modifierMaskOf } from "./MobileTouchController";
import { resolveMainRoute, SessionSyncGuard } from "./sessionSync";
import { Settings } from "./Settings";
import {
  IpcRpcError,
  parseEndpointConfig,
  readEndpointFromEnv,
  SessionBridge,
  type DeviceEntry,
  type EngineStatusResult,
  type HostPermissionStatus,
  type HostPermissionTarget,
  type QualityProfile,
  type RelayPolicy,
  type SessionEvent,
  type SessionMetricsSnapshot,
  type TofuMismatchEvent,
} from "./SessionBridge";

function readEffectiveEndpoint() {
  if (typeof host.params.LH_ENDPOINT !== "string") return readEndpointFromEnv();
  try {
    return parseEndpointConfig(host.params.LH_ENDPOINT);
  } catch {
    return null;
  }
}

const idle: SessionMetricsSnapshot = {
  active: false, role: "", peerDeviceId: "", path: "", rttMs: 0,
  fps: 0, bitrateKbps: 0, profile: "office", relativeMouse: false,
};

const serverAddress = /^https?:\/\/[^\s/?#@]+\/?$/;
const androidDebugAddress = /^http:\/\/(?:localhost|127\.0\.0\.1|10\.0\.2\.2)(?::[0-9]+)?\/?$/i;

function messageFor(error: unknown, fallback: string) {
  if (!(error instanceof IpcRpcError)) return fallback;
  switch (error.code) {
    case -9: return "无法连接服务器，请检查地址和网络";
    case -14: return "无法建立安全连接，请确认两端的服务器地址一致";
    case -15: return "这台设备正在使用中，请稍后重试";
    case -16: return "目标设备未授权远程控制";
    case -17: return "此设备不支持该操作";
    case -18: return "连接超时，请检查两台设备的网络";
    default: return fallback;
  }
}

const noHostPermissions: HostPermissionStatus = {
  hostSupported: false,
  canShareDesktop: false,
  screenCaptureOk: false,
  accessibilityOk: false,
  screenCaptureRestartRequired: false,
};

function normalizePermissions(
  snapshot: Partial<HostPermissionStatus> | EngineStatusResult,
): HostPermissionStatus {
  const canShareDesktop = !!snapshot.canShareDesktop;
  const hostSupported = snapshot.hostSupported ?? canShareDesktop;
  const screenCaptureOk = snapshot.screenCaptureOk ?? canShareDesktop;
  const accessibilityOk = snapshot.accessibilityOk ?? canShareDesktop;
  const screenCaptureRestartRequired = snapshot.screenCaptureRestartRequired ?? false;
  return {
    hostSupported,
    canShareDesktop,
    screenCaptureOk,
    accessibilityOk,
    screenCaptureRestartRequired,
  };
}

function App() {
  const mobile = !!host.params.controllerOnly || platform.os === "android" || platform.os === "ios";
  const explicitDesktop = !mobile;
  const endpoint = readEffectiveEndpoint();
  const windowsStandalone = platform.os === "windows" && !endpoint;
  const missingCoreMessage = windowsStandalone
    ? "请关闭此窗口，打开 Lighthop.exe 启动应用"
    : "请先连接本机核心";
  const core = signal<SessionBridge | null>(null);
  const status = signal("核心离线");
  const busy = signal(false);
  const settings = signal(false);
  const notice = signal(windowsStandalone ? missingCoreMessage : "");
  const server = signal("https://lighthop.local");
  const httpBlocked = () => platform.os === "android" && server().trim().startsWith("http://") &&
    !androidDebugAddress.test(server().trim());
  const saved = signal(server());
  const insecure = signal(false);
  const sharing = signal(false);
  const hostPermissions = signal<HostPermissionStatus>(noHostPermissions);
  const canShare = () => hostPermissions().canShareDesktop;
  const username = signal("");
  const account = signal<string | null>(null);
  const devices = signal<DeviceEntry[] | null>(null);
  const syncError = signal("");
  const connecting = signal("");
  const alert = signal<TofuMismatchEvent | null>(null);
  const metrics = signal(idle);
  const profile = signal<QualityProfile>("office");
  const relay = signal<RelayPolicy>("public_fallback");
  const backgroundToken = signal(0);
  const inputResetToken = signal(0);

  const sync = new SessionSyncGuard();
  let disposed = false;
  let editedServer = false;
  let editedQuality = false;
  let connectAttempt = 0;
  let presenceRefreshTimer: ReturnType<typeof setTimeout> | null = null;
  let changingSharing = false;
  let refreshingPermissions = false;
  let lastLifecycle = lifecycle();
  void Storage.getItem("lighthop.server").then((address) => {
    if (!disposed && !editedServer && address && serverAddress.test(address)) {
      server.set(address);
      saved.set(address);
    }
  }).catch(() => {});
  void Storage.getItem("lighthop.quality").then((value) => {
    if (!disposed && !editedQuality && (value === "office" || value === "gaming")) profile.set(value);
  }).catch(() => {});

  function selectProfile(value: QualityProfile) {
    editedQuality = true;
    profile.set(value);
    void Storage.setItem("lighthop.quality", value).catch(() => notice.set("无法保存画质偏好"));
  }

  function clearPresenceTimer() {
    if (presenceRefreshTimer !== null) {
      clearTimeout(presenceRefreshTimer);
      presenceRefreshTimer = null;
    }
  }

  cleanup(() => {
    disposed = true;
    clearPresenceTimer();
    void core()?.close();
  });
  host.on("app.backgrounded", () => backgroundToken.update((n) => n + 1));
  if (platform.os === "android") BackHandler.on("press", () => {
    if (alert() || !settings()) return false;
    settings.set(false);
    return true;
  });

  function applyPermissionSnapshot(next: HostPermissionStatus) {
    if (!explicitDesktop) {
      hostPermissions.set(noHostPermissions);
      return;
    }
    hostPermissions.set(next);
    if (!next.canShareDesktop && sharing()) {
      sharing.set(false);
      if (account()) {
        const hostToken = sync.beginHostUpdate();
        void core()?.setHostEnabled(false)
          .then(() => {
            if (!disposed && sync.isLatestHostEpoch(hostToken)) void refresh();
          })
          .catch(() => {});
      }
    }
  }

  async function queryLatestPermissions(client: SessionBridge): Promise<HostPermissionStatus> {
    try {
      return normalizePermissions(await client.permissionsStatus());
    } catch {
      return normalizePermissions(await client.engineStatus());
    }
  }

  async function refreshPermissions(silent: boolean): Promise<HostPermissionStatus | null> {
    const client = core();
    if (!explicitDesktop || !client || client.isClosed || refreshingPermissions) return null;
    refreshingPermissions = true;
    try {
      const latest = await queryLatestPermissions(client);
      if (disposed || client !== core()) return null;
      applyPermissionSnapshot(latest);
      if (!silent) {
        if (latest.canShareDesktop) {
          notice.set("系统权限已就绪，请手动开启远控");
        } else if (latest.hostSupported) {
          const base = missingPermissionsSummary(latest);
          notice.set(!latest.screenCaptureOk
            ? base + "；如已在系统设置中开启屏幕录制，请退出并重新打开 Lighthop"
            : base);
        }
      }
      return latest;
    } catch {
      if (!silent) notice.set("检测系统权限失败，请稍后重试");
      return null;
    } finally {
      refreshingPermissions = false;
    }
  }

  effect(() => {
    const state = lifecycle();
    const prev = lastLifecycle;
    lastLifecycle = state;
    if (state === "active" && prev !== "active" && explicitDesktop && core()) {
      void refreshPermissions(true);
    }
  });

  function signOut() {
    sync.invalidateAuth();
    sync.invalidateHostUpdate();
    sync.invalidateRefresh();
    sync.beginSessionAttempt();
    sync.recordMetricsUpdate();
    clearPresenceTimer();
    account.set(null);
    devices.set(null);
    syncError.set("");
    connecting.set("");
    metrics.set(idle);
    alert.set(null);
    settings.set(false);
    sharing.set(false);
  }

  async function refresh() {
    const client = core();
    const user = account();
    if (!client || !user) return;
    const request = sync.beginRefresh();
    try {
      const result = await client.listDevices();
      if (!sync.isLatestRefresh(request) || client !== core() || user !== account()) return;
      devices.set(result.devices);
      syncError.set("");
    } catch (e) {
      if (sync.isLatestRefresh(request) && client === core() && user === account()) {
        syncError.set(messageFor(e, "设备列表刷新失败，请重试"));
      }
    }
  }

  function onEvent(event: SessionEvent) {
    if (!sync.acceptEventSeq(event.seq)) return;
    switch (event.event) {
      case "presence.updated":
        // Invalidate any in-flight devices.list snapshot so it cannot revert pushed state.
        sync.invalidateRefresh();
        if (
          devices() === null ||
          !!syncError() ||
          (event.online && !event.busy) ||
          !devices()?.some((d) => d.id === event.deviceId)
        ) {
          clearPresenceTimer();
          presenceRefreshTimer = setTimeout(() => {
            presenceRefreshTimer = null;
            void refresh();
          }, 200);
        }
        devices.update((list) => list?.map((d) => d.id === event.deviceId
          ? { ...d, online: event.online, busy: event.busy } : d) ?? null);
        return;
      case "auth.revoked":
        signOut();
        notice.set("登录已失效，请重新登录");
        return;
      case "session.tofu_mismatch":
        notice.set("");
        alert.set(event);
        return;
      case "session.metrics":
        sync.recordMetricsUpdate();
        if (!event.active && metrics().active && !changingSharing) void refresh();
        if (event.active && !metrics().active) settings.set(false);
        metrics.set(event);
        return;
      case "session.input_reset":
        inputResetToken.update((n) => n + 1);
        return;
      case "clipboard.received":
        return;
      case "session.error":
        notice.set("会话连接失败，请确认对方在线并允许远程控制");
    }
  }

  async function connectCore() {
    if (busy() || core()) return;
    if (!endpoint) {
      notice.set(missingCoreMessage);
      return;
    }
    busy.set(true);
    status.set("正在连接核心…");
    notice.set("");
    let client: SessionBridge | null = null;
    try {
      const attempt = ++connectAttempt;
      const startAuthEpoch = sync.currentAuthEpoch();
      const startHostEpoch = sync.currentHostEpoch();
      sync.resetForConnection();
      client = await SessionBridge.connect(endpoint, {
        requestTimeoutMs: 12000,
        onEvent: (event) => {
          if (disposed || attempt !== connectAttempt) return;
          onEvent(event);
        },
      });
      if (disposed || attempt !== connectAttempt) {
        await client.close();
        return;
      }
      client.onClosed(() => {
        if (disposed || client !== core()) return;
        core.set(null);
        hostPermissions.set(noHostPermissions);
        status.set("核心离线");
        signOut();
        notice.set("与本机核心的连接已断开，请重试");
      });
      const version = await client.engineStatus();
      const state = await client.authStatus();
      if (disposed || attempt !== connectAttempt) {
        await client.close();
        return;
      }
      core.set(client);
      if (explicitDesktop) applyPermissionSnapshot(normalizePermissions(version));
      status.set("核心已连接 v" + version.coreVersion);
      if (state.configured && state.serverUrl) {
        editedServer = true;
        server.set(state.serverUrl);
        saved.set(state.serverUrl);
        insecure.set(state.insecureHttp);
        if (sync.isLatestHostEpoch(startHostEpoch)) {
          sharing.set(canShare() && state.canHost);
        }
      }
      relay.set(state.relayPolicy);
      if (state.loggedIn && sync.isLatestAuthEpoch(startAuthEpoch)) {
        account.set(state.username);
        username.set(state.username);
        await refresh();
      }
    } catch {
      await client?.close();
      status.set("核心连接失败");
    } finally {
      busy.set(false);
    }
  }

  async function run(task: (client: SessionBridge) => Promise<void>, failure: string) {
    if (busy()) return;
    const client = core();
    if (!client || client.isClosed) {
      notice.set(missingCoreMessage);
      return;
    }
    busy.set(true);
    notice.set("");
    try {
      await task(client);
    } catch (e) {
      if (!(e instanceof IpcRpcError && e.code === -12 && alert())) notice.set(messageFor(e, failure));
    } finally {
      busy.set(false);
    }
  }

  async function configure(client: SessionBridge) {
    const url = server().trim();
    if (!serverAddress.test(url)) {
      notice.set("请输入完整的服务器地址，例如 https://server.example.com");
      return false;
    }
    if (httpBlocked()) return false;
    if (url.startsWith("http://") && !insecure()) {
      notice.set("请使用 HTTPS 或明确允许此地址使用 HTTP");
      return false;
    }
    const alias = await Storage.getItem("lighthop.deviceName").catch(() => null);
    const state = await client.configureServer({
      url, allowInsecureHttp: insecure(), canHost: canShare() && sharing(),
      deviceName: alias || (typeof host.params.deviceName === "string" ? host.params.deviceName : undefined),
      desktop: explicitDesktop,
    });
    editedServer = true;
    saved.set(state.serverUrl);
    server.set(state.serverUrl);
    await Storage.setItem("lighthop.server", state.serverUrl).catch(() => {
      notice.set("服务器地址仅在本次启动有效");
    });
    return true;
  }

  async function submit(password: string, register: boolean): Promise<boolean> {
    const name = username().trim();
    if (!name || !password) {
      notice.set("请填写用户名和密码");
      return false;
    }
    if (register && !/^[A-Za-z0-9][A-Za-z0-9._-]{1,30}[A-Za-z0-9]$/.test(name)) {
      notice.set("用户名为 3–32 位英文字母、数字、点、下划线或短横线，首尾须为字母或数字");
      return false;
    }
    let ok = false;
    await run(async (client) => {
      if (!(await configure(client))) return;
      const hostToken = sync.beginHostUpdate();
      const state = register ? await client.authRegister(name, password) : await client.authLogin(name, password);
      if (sync.isLatestHostEpoch(hostToken)) {
        sharing.set(canShare() && state.canHost);
      }
      account.set(state.username);
      ok = true;
      await refresh();
    }, register ? "注册失败，请检查账号、密码和服务器注册权限" : "登录失败，请检查用户名和密码");
    return ok;
  }

  function cyclePolicy() {
    const next: Record<RelayPolicy, RelayPolicy> = {
      public_fallback: "private_relay", private_relay: "p2p_only", p2p_only: "public_fallback",
    };
    const policy = next[relay()];
    if (!core()) relay.set(policy);
    else void run(async (client) => {
      relay.set((await client.setRelayPolicy(policy)).policy);
    }, "中继策略更新失败");
  }

  function controls(change: { profile?: QualityProfile; relativeMouse?: boolean }) {
    void run(async (client) => {
      const attempt = sync.currentSessionAttempt();
      const metricsAtStart = sync.currentMetricsVersion();
      const updated = await client.setSessionControls(change);
      if (disposed || client !== core() || !sync.isLatestSessionAttempt(attempt)) return;
      if (sync.isLatestMetricsVersion(metricsAtStart)) {
        metrics.set(updated);
      }
      if (change.profile) selectProfile(updated.profile);
    }, "会话设置更新失败");
  }

  function cycleProfile() {
    const next = profile() === "office" ? "gaming" : "office";
    if (!metrics().active) selectProfile(next);
    else controls({ profile: next });
  }

  function connect(device: DeviceEntry) {
    if (!device.online || device.isSelf || device.busy || !device.canHost || metrics().active) return;
    void run(async (client) => {
      const attempt = sync.beginSessionAttempt();
      const metricsAtStart = sync.currentMetricsVersion();
      connecting.set(device.id);
      try {
        const next = await client.connectDevice(device.id, profile());
        if (
          !disposed &&
          client === core() &&
          sync.isLatestSessionAttempt(attempt) &&
          sync.isLatestMetricsVersion(metricsAtStart)
        ) {
          metrics.set(next);
        }
      } finally {
        if (!disposed && sync.isLatestSessionAttempt(attempt)) {
          connecting.set("");
        }
      }
    }, "无法连接目标设备，请刷新后重试");
  }

  function disconnect() {
    const client = core();
    if (!client || client.isClosed) {
      notice.set(missingCoreMessage);
      return;
    }
    const attempt = sync.beginSessionAttempt();
    notice.set("");
    void client.disconnectRemoteSession().then(() => {
      if (disposed || client !== core() || !sync.isLatestSessionAttempt(attempt)) return;
      sync.recordMetricsUpdate();
      connecting.set("");
      metrics.set(idle);
      void refresh();
    }).catch((e) => {
      if (disposed || client !== core() || !sync.isLatestSessionAttempt(attempt)) return;
      notice.set(messageFor(e, "断开远控失败"));
    });
  }

  function openPermission(target: HostPermissionTarget) {
    void run(async (client) => {
      await client.openPermissionSettings(target);
    }, "无法打开系统设置，请在系统设置 > 隐私与安全性中手动开启");
  }

  function toggleLoginSharing() {
    if (sharing()) {
      sharing.set(false);
      return;
    }
    if (canShare()) {
      sharing.set(true);
      return;
    }
    void refreshPermissions(false).then((latest) => {
      if (latest?.canShareDesktop) {
        sharing.set(true);
        notice.set("");
      }
    });
  }

  function toggleHost() {
    const enable = !sharing();
    void run(async (client) => {
      if (enable && !canShare()) {
        const latest = await queryLatestPermissions(client);
        applyPermissionSnapshot(latest);
        if (!latest.canShareDesktop) {
          const base = missingPermissionsSummary(latest);
          notice.set(!latest.screenCaptureOk
            ? base + "；如已在系统设置中开启屏幕录制，请退出并重新打开 Lighthop"
            : base);
          return;
        }
      }
      changingSharing = true;
      const hostToken = sync.beginHostUpdate();
      try {
        const res = await client.setHostEnabled(enable);
        if (!disposed && client === core() && sync.isLatestHostEpoch(hostToken)) {
          sharing.set(res.enabled);
        }
      } catch (error) {
        const latest = await queryLatestPermissions(client).catch(() => null);
        if (latest && !disposed && client === core()) applyPermissionSnapshot(latest);
        const auth = await client.authStatus();
        if (!disposed && client === core() && sync.isLatestHostEpoch(hostToken)) {
          sharing.set(auth.canHost);
        }
        if (error instanceof IpcRpcError && error.code === -16 && !canShare()) {
          notice.set(missingPermissionsSummary(hostPermissions()));
          return;
        }
        if (account() && error instanceof IpcRpcError && (error.code === -9 || error.code === -18)) {
          syncError.set(!enable && !sharing()
            ? "本机已关闭远控。服务恢复后，请刷新设备列表以同步更改。"
            : "未能同步远控权限，请检查网络后刷新设备列表");
          return;
        }
        throw error;
      } finally {
        changingSharing = false;
      }
      await refresh();
    }, "无法同步远程控制权限，请重新登录");
  }

  async function renameDevice(name: string) {
    let renamed = false;
    await run(async (client) => {
      const result = await client.renameDevice(name);
      devices.update(list => list?.map(d => d.isSelf ? { ...d, name: result.name } : d) ?? null);
      renamed = true;
      await Storage.setItem("lighthop.deviceName", result.name).catch(() => {
        notice.set("本次已改名，但无法将名称保存在本机");
      });
    }, "设备改名失败，请检查网络或缩短名称");
    return renamed;
  }

  if (endpoint) void connectCore();
  const inSession = () => mobile && metrics().active;
  const mainRoute = () => resolveMainRoute({
    alert: !!alert(),
    settings: settings(),
    inSession: inSession(),
  });
  const retryCore = endpoint ? connectCore : undefined;
  return (
    <View class="flex-1 bg-background pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)]">
      <If when={!account() && !settings()} else={
        <View class="flex-1 bg-[#102044] pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)]">
          <View class="flex-1 bg-background">
            <If when={mainRoute() === "tofu"} else={
              <If when={mainRoute() === "settings"} else={
                <If when={mainRoute() === "session"} else={
                  <Devices username={account() ?? ""} devices={devices()} busy={busy()} metrics={metrics()}
                    sharing={sharing()} hostPermissions={hostPermissions()}
                    toggleHost={explicitDesktop && hostPermissions().hostSupported ? toggleHost : undefined}
                    openPermissionSettings={openPermission}
                    recheckPermissions={() => { void refreshPermissions(false); }}
                    connecting={connecting()} notice={notice()} syncError={syncError()} refresh={() => run(refresh, "刷新失败")}
                    connect={connect} disconnect={disconnect} openSettings={() => settings.set(true)}
                    profile={cycleProfile} mouse={() => controls({ relativeMouse: !metrics().relativeMouse })} />
                }>
                  <MobileSessionView sessionId={metrics().peerDeviceId} profile={metrics().profile}
                    name={devices()?.find((d) => d.id === metrics().peerDeviceId)?.name}
                    network={metrics().path + " · " + metrics().rttMs + " ms · " + metrics().fps + " fps"}
                    notice={notice()} onProfile={cycleProfile}
                    backgroundToken={backgroundToken} inputResetToken={inputResetToken} onDisconnect={disconnect}
                    onInputReset={() => { void core()?.resetInputState().catch(() => {}); }}
                    onCtrlAltDel={() => { void core()?.sendCtrlAltDel().catch(() => {}); }}
                    onSendText={(text) => { void core()?.sendClipboard(text).catch(() => {}); }}
                    onSpecialKey={(_label, key, modifiers) => {
                      void core()?.tapKey(key, modifierMaskOf(modifiers)).catch(() => {});
                    }} />
                </If>
              }>
                <Settings back={() => settings.set(false)} username={account()} server={saved()}
                  deviceName={devices()?.find(d => d.isSelf)?.name} rename={renameDevice}
                  status={status()} online={!!core()} retry={retryCore} busy={busy()} notice={notice()}
                  logout={() => run(async (client) => {
                    await client.authLogout();
                    signOut();
                  }, "退出登录失败")}
                  profile={profile()} policy={relay()} cycleProfile={cycleProfile} cyclePolicy={cyclePolicy} />
              </If>
            }>
              <TrustPrompt alert={alert()!} disabled={busy()} notice={notice()}
                resolve={(trust) => run(async (client) => {
                  const changed = alert();
                  if (!changed) return;
                  await client.resolveTofu(changed.targetDeviceId, trust, changed.receivedPubkeyHex);
                  alert.set(null);
                  notice.set(trust ? "已更新设备指纹，请重新连接" : "已取消连接");
                }, "处理设备指纹变更失败")} />
            </If>
          </View>
        </View>
      }>
        <Login server={server()} saved={saved()} online={!!core()} status={status()} retry={retryCore}
          updateServer={(s) => {
            if (s === server()) return;
            editedServer = true;
            server.set(s);
            insecure.set(false);
            notice.set("");
          }}
          save={() => run(async (client) => {
            if (await configure(client) && !notice()) notice.set("已保存服务器地址");
          }, "服务器配置失败")}
          sharing={sharing()} hostPermissions={hostPermissions()}
          toggleSharing={explicitDesktop && hostPermissions().hostSupported ? toggleLoginSharing : undefined}
          openPermissionSettings={openPermission}
          recheckPermissions={() => { void refreshPermissions(false); }}
          insecure={insecure()} httpBlocked={httpBlocked()}
          toggleHttp={() => { insecure.set(!insecure()); notice.set(""); }}
          username={username()} updateUser={username.set} submit={submit}
          settings={() => settings.set(true)} notice={notice()} clearNotice={() => notice.set("")} busy={busy()} />
      </If>
    </View>
  );
}

mount(App);
