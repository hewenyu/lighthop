import { host, mount, signal, Text, View } from "nsh";
import { Input } from "nsh/base";
import { MobileSessionView } from "./MobileSessionView";
import {
  IpcRpcError,
  parseEndpointConfig,
  readEndpointFromEnv,
  SessionBridge,
  type DeviceEntry,
  type IpcEndpointConfig,
  type QualityProfile,
  type RelayPolicy,
  type SessionEvent,
  type SessionMetricsSnapshot,
  type TofuMismatchEvent,
} from "./SessionBridge";

function readEffectiveEndpoint(): IpcEndpointConfig | null {
  const fromEnv = readEndpointFromEnv();
  if (fromEnv) return fromEnv;
  if (typeof host.params.LH_ENDPOINT === "string" && host.params.LH_ENDPOINT.trim().length > 0) {
    try {
      return parseEndpointConfig(host.params.LH_ENDPOINT);
    } catch {
      return null;
    }
  }
  return null;
}

const defaultServer = "https://lighthop.local";
const paths = ["P2P 直连", "盲转发中继"] as const;
const qualityModes = ["文字清晰", "高帧率低延迟"] as const;
const relayPolicies: readonly RelayPolicy[] = [
  "p2p_only",
  "public_fallback",
  "private_relay",
];

type ConnectionPath = (typeof paths)[number];
type QualityMode = (typeof qualityModes)[number];

function next<T extends string>(options: readonly T[], current: T): T {
  return options[(options.indexOf(current) + 1) % options.length];
}

function relayPolicyLabel(policy: RelayPolicy): string {
  if (policy === "p2p_only") return "仅 P2P 直连";
  if (policy === "private_relay") return "私有自建中继";
  return "公共盲中继兜底";
}

function shortFingerprint(hex: string): string {
  if (hex.length <= 16) return hex;
  return `${hex.slice(0, 8)}…${hex.slice(-8)}`;
}

function App() {
  const endpoint = readEffectiveEndpoint();
  const isControllerOnly = Boolean(host.params.controllerOnly);
  const bgToken = signal(0);
  let bridge: SessionBridge | null = null;
  host.on("app.backgrounded", () => {
    bgToken.set(bgToken() + 1);
    if (bridge && !bridge.isClosed) {
      void bridge.resetInputState().catch(() => {});
    }
  });
  const draftServer = signal(defaultServer);
  const savedServer = signal(defaultServer);
  const allowInsecureHttp = signal(false);
  const connectionPath = signal<ConnectionPath>(paths[0]);
  const qualityMode = signal<QualityMode>(qualityModes[0]);
  const relayPolicy = signal<RelayPolicy>("public_fallback");

  const coreStatus = signal(endpoint ? "核心就绪" : "核心离线");
  const sessionState = signal("无会话");
  const windowState = signal("窗口未打开");
  const lastEvent = signal("无事件");
  const activeHandle = signal<string | null>(null);

  const username = signal("");
  const password = signal("");
  const loggedInUser = signal<string | null>(null);
  const authNotice = signal("");
  const devices = signal<DeviceEntry[]>([]);
  const localDeviceId = signal("");

  const tofuAlert = signal<TofuMismatchEvent | null>(null);
  const tofuConfirmChecked = signal(false);

  const hudMetrics = signal<SessionMetricsSnapshot>({
    active: false,
    role: "",
    peerDeviceId: "",
    path: "未连接",
    rttMs: 0,
    fps: 0,
    bitrateKbps: 0,
    profile: "office",
    relativeMouse: false,
    muted: false,
  });

  const refreshDevices = async () => {
    if (!bridge || bridge.isClosed || !loggedInUser()) return;
    try {
      const res = await bridge.listDevices();
      localDeviceId.set(res.localDeviceId);
      devices.set(res.devices);
    } catch {
      authNotice.set("设备列表刷新失败");
    }
  };

  const handleGlobalEvent = (event: SessionEvent) => {
    if (event.event === "session.state" || event.event === "session.custom") {
      const currentHandle = activeHandle();
      if (!currentHandle || event.handle !== currentHandle) {
        return;
      }
      if (event.event === "session.state") {
        sessionState.set(event.state === "running" ? "会话运行中" : "会话已停止");
        windowState.set(event.windowOpen ? "窗口已打开" : "窗口已关闭");
      } else {
        lastEvent.set(`帧回执 ${event.eventValue}`);
      }
      return;
    }
    if (event.event === "presence.updated") {
      devices.update((list) =>
        list.map((d) =>
          d.id === event.deviceId
            ? { ...d, online: event.online, busy: event.busy }
            : d,
        ),
      );
      return;
    }
    if (event.event === "auth.revoked") {
      loggedInUser.set(null);
      devices.set([]);
      authNotice.set("登录已失效，请重新登录");
      return;
    }
    if (event.event === "session.tofu_mismatch") {
      tofuConfirmChecked.set(false);
      tofuAlert.set(event);
      authNotice.set("检测到目标设备身份密钥变化");
      return;
    }
    if (event.event === "session.metrics") {
      hudMetrics.set({
        active: event.active,
        role: event.role,
        peerDeviceId: event.peerDeviceId,
        path: event.path,
        rttMs: event.rttMs,
        fps: event.fps,
        bitrateKbps: event.bitrateKbps,
        profile: event.profile,
        relativeMouse: event.relativeMouse,
        muted: event.muted,
      });
      return;
    }
    if (event.event === "session.error") {
      authNotice.set(`连接错误: ${event.code}`);
    }
  };

  const connectCore = async () => {
    if (!endpoint) {
      coreStatus.set("核心离线");
      return;
    }
    try {
      if (bridge && !bridge.isClosed) {
        await bridge.close();
      }
      activeHandle.set(null);
      bridge = await SessionBridge.connect(endpoint);
      bridge.onEvent(handleGlobalEvent);
      const status = await bridge.engineStatus();
      coreStatus.set(`核心已连接 v${status.coreVersion}`);
      const st = await bridge.authStatus();
      if (st.configured && st.serverUrl) {
        draftServer.set(st.serverUrl);
        savedServer.set(st.serverUrl);
        allowInsecureHttp.set(st.insecureHttp);
      }
      relayPolicy.set(st.relayPolicy);
      localDeviceId.set(st.deviceId);
      if (st.loggedIn) {
        loggedInUser.set(st.username);
        await refreshDevices();
      }
    } catch {
      coreStatus.set("核心连接失败");
    }
  };

  const saveServerAddress = async () => {
    const url = draftServer().trim();
    savedServer.set(url);
    if (!bridge || bridge.isClosed) return;
    try {
      const st = await bridge.configureServer({
        url,
        allowInsecureHttp: allowInsecureHttp(),
      });
      savedServer.set(st.serverUrl);
      authNotice.set(st.insecureHttp ? "已启用明文 HTTP（仅限内网调试）" : "Server 已配置");
    } catch (err: unknown) {
      authNotice.set(err instanceof IpcRpcError ? err.message : "Server 配置失败");
    }
  };

  const loginAccount = async () => {
    if (!bridge || bridge.isClosed) return;
    try {
      const st = await bridge.authLogin(username().trim(), password());
      password.set("");
      loggedInUser.set(st.username);
      localDeviceId.set(st.deviceId);
      authNotice.set(`已登录 ${st.username}`);
      await refreshDevices();
    } catch (err: unknown) {
      password.set("");
      authNotice.set(err instanceof IpcRpcError ? err.message : "登录失败");
    }
  };

  const registerAccount = async () => {
    if (!bridge || bridge.isClosed) return;
    try {
      const st = await bridge.authRegister(username().trim(), password());
      password.set("");
      loggedInUser.set(st.username);
      localDeviceId.set(st.deviceId);
      authNotice.set(`已注册并登录 ${st.username}`);
      await refreshDevices();
    } catch (err: unknown) {
      password.set("");
      authNotice.set(err instanceof IpcRpcError ? err.message : "注册失败");
    }
  };

  const logoutAccount = async () => {
    if (!bridge || bridge.isClosed) return;
    try {
      await bridge.authLogout();
      loggedInUser.set(null);
      devices.set([]);
      authNotice.set("已退出登录");
    } catch {
      authNotice.set("退出登录失败");
    }
  };

  const cycleRelayPolicy = async () => {
    const nextPolicy = next(relayPolicies, relayPolicy());
    relayPolicy.set(nextPolicy);
    connectionPath.set(nextPolicy === "p2p_only" ? "P2P 直连" : "盲转发中继");
    if (!bridge || bridge.isClosed) return;
    try {
      await bridge.setRelayPolicy(nextPolicy);
    } catch {
      authNotice.set("中继策略更新失败");
    }
  };

  const connectRemoteDevice = async (device: DeviceEntry) => {
    if (!bridge || bridge.isClosed || device.isSelf) return;
    const profile: QualityProfile =
      qualityMode() === "高帧率低延迟" ? "gaming" : "office";
    try {
      const m = await bridge.connectDevice(device.id, profile);
      hudMetrics.set(m);
      authNotice.set(`已连接 ${device.name}`);
    } catch (err: unknown) {
      if (err instanceof IpcRpcError && err.code === -12) {
        return;
      }
      authNotice.set(err instanceof IpcRpcError ? err.message : "远控连接失败");
    }
  };

  const resolveTofuDecision = async (accept: boolean) => {
    const alert = tofuAlert();
    if (!alert || !bridge || bridge.isClosed) {
      tofuAlert.set(null);
      return;
    }
    if (accept && !tofuConfirmChecked()) {
      authNotice.set("请先勾选确认设备已重装");
      return;
    }
    try {
      await bridge.resolveTofu(alert.targetDeviceId, accept, alert.receivedPubkeyHex);
      tofuAlert.set(null);
      tofuConfirmChecked.set(false);
      authNotice.set(accept ? "已更新设备指纹信任" : "已阻断本次连接");
    } catch {
      authNotice.set("处理设备指纹变更失败");
    }
  };

  const toggleHudProfile = async () => {
    const nextMode = next(qualityModes, qualityMode());
    qualityMode.set(nextMode);
    if (!bridge || bridge.isClosed || !hudMetrics().active) return;
    try {
      const m = await bridge.setSessionControls({
        profile: nextMode === "高帧率低延迟" ? "gaming" : "office",
      });
      hudMetrics.set(m);
    } catch {
      authNotice.set("画质模式切换失败");
    }
  };

  const toggleHudMouse = async () => {
    if (!bridge || bridge.isClosed || !hudMetrics().active) return;
    try {
      const m = await bridge.setSessionControls({
        relativeMouse: !hudMetrics().relativeMouse,
      });
      hudMetrics.set(m);
    } catch {
      authNotice.set("鼠标锁定切换失败");
    }
  };

  const toggleHudMute = async () => {
    if (!bridge || bridge.isClosed || !hudMetrics().active) return;
    try {
      const m = await bridge.setSessionControls({
        muted: !hudMetrics().muted,
      });
      hudMetrics.set(m);
    } catch {
      authNotice.set("静音切换失败");
    }
  };

  const disconnectRemote = async () => {
    if (!bridge || bridge.isClosed) return;
    try {
      await bridge.disconnectRemoteSession();
      authNotice.set("远控会话已断开");
    } catch {
      authNotice.set("断开远控失败");
    }
  };

  const startSession = async () => {
    if (!bridge || bridge.isClosed) return;
    try {
      let handle = activeHandle();
      if (!handle) {
        const created = await bridge.createSession();
        handle = created.handle;
        activeHandle.set(handle);
      }
      const started = await bridge.startSession(handle);
      sessionState.set(started.state === "running" ? "会话运行中" : "会话已停止");
      windowState.set(started.windowOpen ? "窗口已打开" : "窗口已关闭");
    } catch {
      sessionState.set("会话启动失败");
    }
  };

  const emitFrameAck = async () => {
    const handle = activeHandle();
    if (!bridge || bridge.isClosed || !handle) return;
    try {
      await bridge.emitSessionEvent(handle, 1001, "9001");
    } catch {
      lastEvent.set("事件发送失败");
    }
  };

  const stopSession = async () => {
    const handle = activeHandle();
    if (!bridge || bridge.isClosed || !handle) return;
    try {
      const stopped = await bridge.stopSession(handle);
      sessionState.set(stopped.state === "running" ? "会话运行中" : "会话已停止");
      windowState.set(stopped.windowOpen ? "窗口已打开" : "窗口已关闭");
    } catch {
      sessionState.set("会话停止失败");
    }
  };

  const destroySession = async () => {
    const handle = activeHandle();
    if (!bridge || bridge.isClosed || !handle) return;
    try {
      await bridge.destroySession(handle);
      activeHandle.set(null);
      sessionState.set("会话已销毁");
      windowState.set("窗口已关闭");
      await bridge.close();
      bridge = null;
    } catch {
      sessionState.set("会话销毁失败");
    }
  };

  const isInsecureDraft = () => draftServer().trim().startsWith("http://");

  return (
    <View class="flex-1 pt-[env(safe-area-inset-top)] pr-[env(safe-area-inset-right)] pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] items-center justify-center gap-4 bg-background">
      <Text class="text-3xl font-semibold text-foreground">Lighthop</Text>

      <View class="w-full max-w-md gap-2">
        <Text class="text-sm text-muted-foreground">Server 地址</Text>
        <Input
          testID="server-address"
          value={draftServer()}
          placeholder="https://server.example.com"
          onChange={(event) => draftServer.set(event.value)}
        />
        <If when={isInsecureDraft()}>
          <View class="rounded-(--radius) border border-destructive px-3 py-2 gap-1">
            <Text class="text-xs text-destructive">
              警告：明文 HTTP 仅用于本地调试，生产环境请使用 HTTPS。
            </Text>
            <View
              testID="allow-insecure-http"
              role="button"
              class="rounded-(--radius) bg-secondary px-3 py-1"
              onPress={() => allowInsecureHttp.update((v) => !v)}
            >
              <Text class="text-xs text-foreground">
                {allowInsecureHttp() ? "已允许 HTTP 调试" : "允许 HTTP 调试"}
              </Text>
            </View>
          </View>
        </If>
        <View
          testID="save-server"
          role="button"
          class="rounded-(--radius) bg-primary px-5 py-3 active:bg-primary/90"
          onPress={() => {
            void saveServerAddress();
          }}
        >
          <Text class="text-primary-foreground">保存地址</Text>
        </View>
        <Text>{savedServer()}</Text>
      </View>

      <If when={endpoint !== null && loggedInUser() === null}>
        <View class="w-full max-w-md gap-2">
          <Text class="text-sm text-muted-foreground">账号登录</Text>
          <Input
            testID="auth-username"
            value={username()}
            placeholder="用户名"
            onChange={(event) => username.set(event.value)}
          />
          <Input
            testID="auth-password"
            value={password()}
            placeholder="密码"
            onChange={(event) => password.set(event.value)}
          />
          <View class="flex-row gap-2">
            <View
              testID="auth-login"
              role="button"
              class="flex-1 rounded-(--radius) bg-primary px-4 py-2"
              onPress={() => {
                void loginAccount();
              }}
            >
              <Text class="text-primary-foreground">登录</Text>
            </View>
            <View
              testID="auth-register"
              role="button"
              class="flex-1 rounded-(--radius) bg-secondary px-4 py-2"
              onPress={() => {
                void registerAccount();
              }}
            >
              <Text class="text-foreground">注册</Text>
            </View>
          </View>
        </View>
      </If>

      <If when={loggedInUser() !== null}>
        <View class="w-full max-w-md flex-row items-center justify-between">
          <Text class="text-sm text-foreground">
            当前账号：{loggedInUser()} ({localDeviceId()})
          </Text>
          <View
            testID="auth-logout"
            role="button"
            class="rounded-(--radius) bg-secondary px-3 py-1"
            onPress={() => {
              void logoutAccount();
            }}
          >
            <Text class="text-xs text-foreground">退出</Text>
          </View>
        </View>
      </If>

      <View class="w-full max-w-md gap-2">
        <Text class="text-sm text-muted-foreground">个人设备</Text>
        <If when={devices().length === 0}>
          <Text>暂无设备</Text>
        </If>
        {devices().map((device) => (
            <View
              class="flex-row items-center justify-between rounded-(--radius) border border-border px-3 py-2"
            >
              <View class="gap-1">
                <Text class="text-sm text-foreground">
                  {device.name} {device.isSelf ? "(本机)" : ""}
                </Text>
                <Text class="text-xs text-muted-foreground">
                  {device.platform} · {device.online ? (device.busy ? "占用中" : "在线") : "离线"}
                </Text>
              </View>
              <If when={!device.isSelf && device.online && device.canHost}>
                <View
                  testID={`connect-device-${device.id}`}
                  role="button"
                  class="rounded-(--radius) bg-primary px-3 py-1"
                  onPress={() => {
                    void connectRemoteDevice(device);
                  }}
                >
                  <Text class="text-xs text-primary-foreground">连接</Text>
                </View>
              </If>
            </View>
        ))}
      </View>

      <If when={tofuAlert() !== null}>
        <View testID="tofu-modal" class="w-full max-w-md rounded-(--radius) border border-destructive p-4 gap-2">
          <Text class="text-base font-semibold text-destructive">
            安全警告：设备身份指纹发生变化
          </Text>
          <Text class="text-xs text-foreground">
            目标设备：{tofuAlert()!.targetDeviceId}
          </Text>
          <Text class="text-xs text-muted-foreground">
            原指纹：{shortFingerprint(tofuAlert()!.expectedPubkeyHex)}
          </Text>
          <Text class="text-xs text-muted-foreground">
            新指纹：{shortFingerprint(tofuAlert()!.receivedPubkeyHex)}
          </Text>
          <View
            testID="tofu-reject"
            role="button"
            class="rounded-(--radius) bg-destructive px-4 py-2"
            onPress={() => {
              void resolveTofuDecision(false);
            }}
          >
            <Text class="text-primary-foreground">取消并阻断</Text>
          </View>
          <View
            testID="tofu-confirm-checkbox"
            role="button"
            class="rounded-(--radius) bg-secondary px-3 py-2"
            onPress={() => tofuConfirmChecked.update((v) => !v)}
          >
            <Text class="text-xs text-foreground">
              {tofuConfirmChecked()
                ? "[x] 我已核实设备重装"
                : "[ ] 我已核实设备重装"}
            </Text>
          </View>
          <View
            testID="tofu-accept"
            role="button"
            class="rounded-(--radius) border border-destructive px-4 py-2"
            onPress={() => {
              void resolveTofuDecision(true);
            }}
          >
            <Text class="text-xs text-destructive">信任新指纹并重绑</Text>
          </View>
        </View>
      </If>

      <If when={hudMetrics().active}>
        <View testID="session-hud" class="w-full max-w-md rounded-(--radius) border border-border p-3 gap-2">
          <Text class="text-sm font-semibold text-foreground">
            {hudMetrics().path} · {hudMetrics().rttMs}ms · {hudMetrics().fps}fps · {hudMetrics().bitrateKbps}kbps
          </Text>
          <Text class="text-xs text-muted-foreground">
            角色：{hudMetrics().role === "host" ? "被控端" : "控制端"} · 对端：{hudMetrics().peerDeviceId}
          </Text>
          <View class="flex-row gap-2">
            <View
              testID="hud-relative-mouse"
              role="button"
              class="rounded-(--radius) bg-secondary px-3 py-1"
              onPress={() => {
                void toggleHudMouse();
              }}
            >
              <Text class="text-xs text-foreground">
                {hudMetrics().relativeMouse ? "相对鼠标: 开" : "相对鼠标: 关"}
              </Text>
            </View>
            <View
              testID="hud-mute"
              role="button"
              class="rounded-(--radius) bg-secondary px-3 py-1"
              onPress={() => {
                void toggleHudMute();
              }}
            >
              <Text class="text-xs text-foreground">
                {hudMetrics().muted ? "音频: 静音" : "音频: 开启"}
              </Text>
            </View>
            <View
              testID="hud-disconnect"
              role="button"
              class="rounded-(--radius) bg-destructive px-3 py-1"
              onPress={() => {
                void disconnectRemote();
              }}
            >
              <Text class="text-xs text-primary-foreground">
                {hudMetrics().role === "host" ? "立即断开当前远控" : "断开"}
              </Text>
            </View>
          </View>
        </View>
      </If>

      <View class="w-full max-w-md gap-2">
        <Text class="text-sm text-muted-foreground">连接路径</Text>
        <View
          testID="toggle-path"
          role="button"
          class="rounded-(--radius) bg-primary px-5 py-3 active:bg-primary/90"
          onPress={() => connectionPath.update((current) => next(paths, current))}
        >
          <Text>{connectionPath()}</Text>
        </View>
        <View
          testID="cycle-relay-policy"
          role="button"
          class="rounded-(--radius) bg-secondary px-4 py-2"
          onPress={() => {
            void cycleRelayPolicy();
          }}
        >
          <Text class="text-xs text-foreground">{relayPolicyLabel(relayPolicy())}</Text>
        </View>
        <Text class="text-sm text-muted-foreground">画质模式</Text>
        <View
          testID="toggle-quality"
          role="button"
          class="rounded-(--radius) bg-primary px-5 py-3 active:bg-primary/90"
          onPress={() => {
            void toggleHudProfile();
          }}
        >
          <Text>{qualityMode()}</Text>
        </View>
      </View>

      <If when={authNotice().length > 0}>
        <Text testID="auth-notice" class="text-xs text-muted-foreground">
          {authNotice()}
        </Text>
      </If>

      <View class="w-full max-w-md gap-2">
        <Text class="text-sm text-muted-foreground">本机核心 IPC</Text>
        <Text testID="core-status">{coreStatus()}</Text>
        <Text testID="session-state">{sessionState()}</Text>
        <Text testID="window-state">{windowState()}</Text>
        <Text testID="last-event">{lastEvent()}</Text>
        <If when={endpoint !== null}>
          <View class="gap-2">
            <View
              testID="connect-core"
              role="button"
              class="rounded-(--radius) bg-primary px-5 py-2 active:bg-primary/90"
              onPress={() => {
                void connectCore();
              }}
            >
              <Text class="text-primary-foreground">连接本机核心</Text>
            </View>
            <View
              testID="start-session"
              role="button"
              class="rounded-(--radius) bg-primary px-5 py-2 active:bg-primary/90"
              onPress={() => {
                void startSession();
              }}
            >
              <Text class="text-primary-foreground">启动桌面会话</Text>
            </View>
            <View
              testID="emit-frame-ack"
              role="button"
              class="rounded-(--radius) bg-primary px-5 py-2 active:bg-primary/90"
              onPress={() => {
                void emitFrameAck();
              }}
            >
              <Text class="text-primary-foreground">发送合成帧回执</Text>
            </View>
            <View
              testID="stop-session"
              role="button"
              class="rounded-(--radius) bg-primary px-5 py-2 active:bg-primary/90"
              onPress={() => {
                void stopSession();
              }}
            >
              <Text class="text-primary-foreground">停止桌面会话</Text>
            </View>
            <View
              testID="destroy-session"
              role="button"
              class="rounded-(--radius) bg-primary px-5 py-2 active:bg-primary/90"
              onPress={() => {
                void destroySession();
              }}
            >
              <Text class="text-primary-foreground">销毁桌面会话</Text>
            </View>
          </View>
        </If>
        <If when={isControllerOnly && hudMetrics().active}>
          <MobileSessionView
            sessionId={hudMetrics().peerDeviceId}
            profile={hudMetrics().profile}
            backgroundToken={bgToken}
            onInputReset={() => {
              if (bridge && !bridge.isClosed) {
                void bridge.resetInputState().catch(() => {});
              }
            }}
            onSpecialKey={(_label, hidUsage, modifiers) => {
              if (!bridge || bridge.isClosed) return;
              let mask = 0;
              for (const m of modifiers) {
                if (m === "ctrl") mask |= 1;
                else if (m === "shift") mask |= 2;
                else if (m === "alt") mask |= 4;
                else if (m === "meta") mask |= 8;
              }
              void bridge
                .sendKey(hidUsage, true, mask)
                .then(() => bridge?.sendKey(hidUsage, false, mask))
                .catch(() => {});
            }}
            onCtrlAltDel={() => {
              if (bridge && !bridge.isClosed) {
                void bridge.sendCtrlAltDel().catch(() => {});
              }
            }}
            onDisconnect={() => {
              void disconnectRemote();
            }}
          />
        </If>
      </View>
    </View>
  );
}

mount(App);
