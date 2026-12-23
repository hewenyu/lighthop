import { mount, signal, Text, View } from "nsh";
import { Input } from "nsh/base";
import {
  readEndpointFromEnv,
  SessionBridge,
  type SessionEvent,
} from "./SessionBridge";

const defaultServer = "https://lighthop.local";
const paths = ["P2P 直连", "盲转发中继"] as const;
const qualityModes = ["文字清晰", "高帧率低延迟"] as const;

type ConnectionPath = (typeof paths)[number];
type QualityMode = (typeof qualityModes)[number];

function next<T extends string>(options: readonly T[], current: T): T {
  return options[(options.indexOf(current) + 1) % options.length];
}

function App() {
  const endpoint = readEndpointFromEnv();
  const draftServer = signal(defaultServer);
  const savedServer = signal(defaultServer);
  const connectionPath = signal<ConnectionPath>(paths[0]);
  const qualityMode = signal<QualityMode>(qualityModes[0]);

  const coreStatus = signal(endpoint ? "核心就绪" : "核心离线");
  const sessionState = signal("无会话");
  const windowState = signal("窗口未打开");
  const lastEvent = signal("无事件");
  const activeHandle = signal<string | null>(null);

  let bridge: SessionBridge | null = null;

  const handleEvent = (event: SessionEvent) => {
    const currentHandle = activeHandle();
    if (!currentHandle || event.handle !== currentHandle) {
      return;
    }
    if (event.event === "session.state") {
      sessionState.set(event.state === "running" ? "会话运行中" : "会话已停止");
      windowState.set(event.windowOpen ? "窗口已打开" : "窗口已关闭");
    } else if (event.event === "session.custom") {
      lastEvent.set(`帧回执 ${event.eventValue}`);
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
      bridge.onSessionEvent(() => activeHandle(), handleEvent);
      const status = await bridge.engineStatus();
      coreStatus.set(`核心已连接 v${status.coreVersion}`);
    } catch {
      coreStatus.set("核心连接失败");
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
        <View
          testID="save-server"
          role="button"
          class="rounded-(--radius) bg-primary px-5 py-3 active:bg-primary/90"
          onPress={() => savedServer.set(draftServer())}
        >
          <Text class="text-primary-foreground">保存地址</Text>
        </View>
        <Text>{savedServer()}</Text>
      </View>

      <View class="w-full max-w-md gap-2">
        <Text class="text-sm text-muted-foreground">个人设备</Text>
        <Text>暂无设备</Text>
      </View>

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
        <Text class="text-sm text-muted-foreground">画质模式</Text>
        <View
          testID="toggle-quality"
          role="button"
          class="rounded-(--radius) bg-primary px-5 py-3 active:bg-primary/90"
          onPress={() => qualityMode.update((current) => next(qualityModes, current))}
        >
          <Text>{qualityMode()}</Text>
        </View>
      </View>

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
      </View>
    </View>
  );
}

mount(App);
