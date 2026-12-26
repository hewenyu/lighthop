import { cleanup, signal, Text, View } from "nsh";
import { Action } from "./Design";
import type { SessionBridge, SessionStateResult } from "./SessionBridge";

export function Diagnostics(props: { bridge: SessionBridge }) {
  const bridge = props.bridge;
  const expanded = signal(false);
  const handle = signal<string | null>(null);
  const status = signal("无会话");
  const windowState = signal("窗口未打开");
  const lastEvent = signal("无事件");
  const pending = signal(false);

  const sync = (event: Pick<SessionStateResult, "state" | "windowOpen">) => {
    status.set(event.state === "running" ? "会话运行中" : "会话已停止");
    windowState.set(event.windowOpen ? "窗口已打开" : "窗口已关闭");
  };
  const unsubscribe = bridge.onSessionEvent(handle, (event) => {
    if (event.event === "session.state") sync(event);
    if (event.event === "session.custom") lastEvent.set("帧回执 " + event.eventValue);
  });
  let disposed = false;
  cleanup(() => {
    disposed = true;
    unsubscribe();
    const id = handle();
    if (id) void bridge.destroySession(id).catch(() => {});
  });

  const run = async (op: "start" | "stop" | "emit" | "destroy") => {
    if (pending()) return;
    pending.set(true);
    try {
      if (op === "start" && !handle()) {
        const created = await bridge.createSession();
        if (disposed) {
          await bridge.destroySession(created.handle);
          return;
        }
        handle.set(created.handle);
      }
      const id = handle();
      if (!id) return;
      if (op === "start") sync(await bridge.startSession(id));
      if (op === "stop") sync(await bridge.stopSession(id));
      if (op === "emit") await bridge.emitSessionEvent(id, 1001, "9001");
      if (op === "destroy") {
        await bridge.destroySession(id);
        handle.set(null);
        status.set("会话已销毁");
        windowState.set("窗口已关闭");
      }
    } catch {
      status.set("操作失败，请重试");
    } finally {
      pending.set(false);
    }
  };

  return (
    <View class="gap-3">
      <Action id="show-diagnostics" label={expanded() ? "收起会话诊断" : "会话诊断"} tone="plain"
        press={() => expanded.set(!expanded())} />
      <If when={expanded()}>
        <View class="gap-2">
          <Text class="text-foreground" testID="session-state">{status()}</Text>
          <Text class="text-muted-foreground" testID="window-state">{windowState()}</Text>
          <Text class="text-muted-foreground" testID="last-event">{lastEvent()}</Text>
        </View>
        <View class="flex-row flex-wrap gap-2">
          <Action id="start-session" label="启动" disabled={pending()} press={() => run("start")} />
          <Action id="emit-frame-ack" label="发送回执" tone="plain" disabled={pending() || !handle()} press={() => run("emit")} />
          <Action id="stop-session" label="停止" tone="plain" disabled={pending() || !handle()} press={() => run("stop")} />
          <Action id="destroy-session" label="销毁" tone="plain" disabled={pending() || !handle()} press={() => run("destroy")} />
        </View>
      </If>
    </View>
  );
}
