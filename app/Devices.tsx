import { effect, Image, Scroll, signal, Text, View, windowSize, type JSX } from "nsh";
import { Action, Icon, IconButton, Notice, Panel, Status, Wordmark } from "./Design";
import { HostPermissionGuide } from "./HostPermissionGuide";
import type {
  DeviceEntry,
  HostPermissionStatus,
  HostPermissionTarget,
  SessionMetricsSnapshot,
  TofuMismatchEvent,
} from "./SessionBridge";
import beacon from "./assets/beacon.svg";

function platformLabel(id: string) {
  switch (id.toLowerCase()) {
    case "linux": return "Linux";
    case "windows": return "Windows";
    case "macos": return "macOS";
    case "ios": return "iOS";
    case "android": return "Android";
    default: return id;
  }
}

function DeviceRow(props: {
  device: DeviceEntry;
  stale: boolean;
  busy: boolean;
  connected: boolean;
  connecting: boolean;
  connect: () => void;
}) {
  const mobile = () => ["android", "ios"].includes(props.device.platform.toLowerCase());
  const available = () => !props.stale && !props.connected && !props.device.isSelf && props.device.canHost && props.device.online && !props.device.busy;
  const description = () => {
    if (props.connected) return "已连接";
    if (props.stale) return "待刷新";
    if (!props.device.online) return "离线";
    if (props.device.busy) return "使用中";
    if (!props.device.canHost) return "仅主控";
    return "在线";
  };
  return (
    <View class="flex-row gap-3 items-center bg-card border border-border rounded-2xl p-4">
      <View class={available() ? "size-12 rounded-xl bg-primary/10 items-center justify-center"
        : "size-12 rounded-xl bg-muted items-center justify-center"}>
        <Icon name={mobile() ? "phone" : "display"} size={25} color={available() ? "#4481fc" : undefined} />
      </View>
      <View class="flex-1 gap-1">
        <Text class="text-base text-foreground font-semibold" style={{ numberOfLines: 1 }}>{props.device.name}</Text>
        <Status text={platformLabel(props.device.platform) + " · " + description()}
          live={props.connected || (!props.stale && props.device.online)} />
      </View>
      <If when={available()}>
        <Action id={"connect-device-" + props.device.id} label={props.connecting ? "连接中" : "连接"}
          disabled={props.busy} press={props.connect} />
      </If>
    </View>
  );
}

function DeviceBanner(props: { children: JSX.Element }) {
  return (
    <View class="relative rounded-2xl bg-[#103267] overflow-hidden">
      <Image src={beacon} fadeDuration={0} class="absolute top-0 right-0 h-full"
        style={{ width: windowSize().width < 600 ? "80%" : "66%", objectFit: "cover", objectPosition: "center 47%" }} />
      <View class="absolute inset-0" style={{
        backgroundImage: "linear-gradient(90deg, #103267 0%, #103267 34%, #103267da 47%, #10326700 80%)",
      }} />
      {props.children}
    </View>
  );
}

function LocalDevice(props: {
  device: DeviceEntry;
  stale: boolean;
  enabled: boolean;
  hostPermissions: HostPermissionStatus;
  toggle?: () => void;
  disabled: boolean;
  compact: boolean;
}) {
  const hostStateLabel = () => {
    if (!props.hostPermissions.canShareDesktop) return "未开启远控 · 缺少系统权限";
    return props.enabled ? "已开启远控" : "已关闭远控";
  };
  return (
    <DeviceBanner>
      <View class={props.compact ? "px-5 py-3 gap-1" : "px-5 py-5 gap-2"} style={{ width: "75%" }}>
        <View class="flex-row gap-2 items-center">
          <View class={!props.stale && props.device.online ? "size-2 rounded-full bg-[#58efcb]" : "size-2 rounded-full bg-[#ffc483]"} />
          <Text class="text-[13px] font-medium text-[#cce1ff]">
            {"本机 · " + platformLabel(props.device.platform) + (props.stale ? " · 待刷新" : props.device.online ? "" : " · 离线")}
          </Text>
        </View>
        <Text class="text-[23px] font-bold text-white" style={{ numberOfLines: 1 }}>{props.device.name}</Text>
        <If when={!!props.toggle}>
          <View testID="toggle-host" role="switch" accessibilityState={{ checked: props.enabled }}
            accessibilityLabel="允许同一账号远程控制本机" disabled={props.disabled}
            class="flex-row items-center min-h-11 gap-2.5" onPress={() => props.toggle?.()}>
            <View class={props.enabled ? "w-10 h-6 rounded-full bg-[#36d3b2] justify-center items-end px-1"
              : "w-10 h-6 rounded-full bg-[#607ba3] justify-center items-start px-1"}>
              <View class="size-4 rounded-full bg-white" />
            </View>
            <Text class="flex-1 text-sm text-white">允许同一账号远控</Text>
          </View>
          <If when={!props.compact}>
            <Text class="text-xs text-[#d5e7ff]">{hostStateLabel()}</Text>
          </If>
        </If>
        <If when={!props.toggle && !props.compact}>
          <Text class="text-sm text-[#d5e7ff]">{props.device.canHost ? "允许远程控制" : "仅作为主控端"}</Text>
        </If>
      </View>
    </DeviceBanner>
  );
}

export function TrustPrompt(props: {
  alert: TofuMismatchEvent;
  resolve: (trust: boolean) => void;
  notice: string;
  disabled: boolean;
}) {
  const checked = signal(false);
  const promptKey = () => [
    props.alert.targetDeviceId,
    props.alert.expectedPubkeyHex,
    props.alert.receivedPubkeyHex,
  ].join("\n");
  let lastPromptKey = promptKey();
  effect(() => {
    const nextKey = promptKey();
    if (nextKey !== lastPromptKey) {
      lastPromptKey = nextKey;
      checked.set(false);
    }
  });
  return (
    <Scroll class="flex-1" contentClass="grow justify-center items-center px-6 py-8">
      <View testID="tofu-modal" class="w-full max-w-[500px]">
        <Panel>
          <Icon name="shield" color="#df465e" size={32} />
          <Text class="text-xl font-bold text-foreground">设备身份已更改</Text>
          <Text class="text-sm text-muted-foreground">连接已暂停。请向设备所有者核对新指纹，无法确认时请取消连接。</Text>
          <Text class="text-sm font-semibold text-foreground">原指纹</Text>
          <Text class="text-sm text-muted-foreground">{props.alert.expectedPubkeyHex}</Text>
          <Text class="text-sm font-semibold text-foreground">新指纹</Text>
          <Text class="text-sm text-foreground">{props.alert.receivedPubkeyHex}</Text>
          <View testID="tofu-confirm-checkbox" role="button" class="flex-row gap-2 items-center min-h-11"
            onPress={() => checked.set(!checked())}>
            <View class={checked() ? "size-5 rounded bg-primary items-center justify-center" : "size-5 rounded border border-input"}>
              <If when={checked()}><Icon name="check" size={16} color="#ffffff" /></If>
            </View>
            <Text class="text-sm text-foreground">我已核对设备的新指纹</Text>
          </View>
          <Notice message={props.notice} />
          <Action id="tofu-reject" label="取消连接" disabled={props.disabled} press={() => props.resolve(false)} />
          <Action id="tofu-accept" label="信任新指纹" tone="plain"
            disabled={!checked() || props.disabled} press={() => props.resolve(true)} />
        </Panel>
      </View>
    </Scroll>
  );
}

export function Devices(props: {
  username: string;
  sharing: boolean;
  hostPermissions: HostPermissionStatus;
  toggleHost?: () => void;
  openPermissionSettings: (target: HostPermissionTarget) => void;
  recheckPermissions: () => void;
  devices: DeviceEntry[] | null;
  syncError: string;
  metrics: SessionMetricsSnapshot;
  notice: string;
  busy: boolean;
  connecting: string;
  openSettings: () => void;
  refresh: () => void;
  connect: (device: DeviceEntry) => void;
  disconnect: () => void;
  profile: () => void;
  mouse: () => void;
}) {
  const short = () => windowSize().height < 500;
  const narrow = () => windowSize().width < 440;
  const loading = () => props.devices === null && !props.syncError;
  const devices = () => props.devices ?? [];
  const others = () => devices().filter((d) => !d.isSelf).sort((a, b) =>
    Number(b.online && b.canHost) - Number(a.online && a.canHost) || Number(b.online) - Number(a.online));
  const peer = () => others().find((d) => d.id === props.metrics.peerDeviceId);
  const sharing = () => props.metrics.role === "host";
  return (
    <View testID="devices" class="flex-1">
      <View class="bg-card border-b border-border px-5">
        <View class="w-full max-w-[820px] self-center flex-row items-center justify-between gap-3"
          style={{ height: short() ? 56 : 72 }}>
          <Wordmark />
          <View class="flex-row flex-1 items-center justify-end gap-3">
            <Text class="text-sm text-muted-foreground" style={{ numberOfLines: 1, flexShrink: 1 }}>{props.username}</Text>
            <IconButton id="open-settings" label="设置" icon="settings" press={props.openSettings} />
          </View>
        </View>
      </View>
      <Scroll class="flex-1" contentClass="grow items-center px-5 pb-8">
        <View class="w-full max-w-[820px] gap-3"
          style={{ paddingTop: short() ? 12 : windowSize().width < 600 ? 20 : 32 }}>
          <Notice message={props.notice || props.syncError} />
          <If when={props.metrics.active}>
            <View testID="session-hud" class="rounded-2xl bg-[#102c5e] gap-4 p-5">
              <View class="flex-row gap-3 items-center">
                <If when={!narrow()}>
                  <Icon name="bars" color="#61ebd5" size={26} />
                </If>
                <View class="flex-1 gap-1">
                  <Text class="text-white text-base font-semibold" style={{ numberOfLines: 1 }}>
                    {(sharing() ? "正在共享给 " : "已连接 ") + (peer()?.name ?? props.metrics.peerDeviceId)}
                  </Text>
                  <Text class="text-[#cee5ff]" style={{ fontSize: narrow() ? 13 : 14 }}>
                    {props.metrics.path + " · " + props.metrics.rttMs + "\u00a0ms · " + props.metrics.fps + "\u00a0fps"}
                  </Text>
                </View>
                <Action id="hud-disconnect" label="断开" tone="danger" press={props.disconnect} />
              </View>
              <If when={!sharing()}>
                <View class="flex-row gap-2 flex-wrap">
                  <Action id="hud-quality" label={props.metrics.profile === "office" ? "文字清晰" : "高帧率低延迟"}
                    tone="plain" press={props.profile} />
                  <Action id="hud-relative-mouse" label={props.metrics.relativeMouse ? "解锁鼠标 · Esc" : "锁定鼠标"}
                    tone="plain" press={props.mouse} />
                </View>
              </If>
            </View>
          </If>
          <If when={loading()}>
            <DeviceBanner>
              <View testID="sync-devices" class="flex-row items-center gap-3 px-5"
                style={{ height: short() ? 76 : props.toggleHost ? 150 : 118 }}>
                <Icon name="refresh" size={22} color="#58efcb" />
                <Text class="text-base font-semibold text-white">正在同步设备…</Text>
              </View>
            </DeviceBanner>
          </If>
          {devices().filter((d) => d.isSelf).map((d) => (
            <View class="gap-2.5">
              <LocalDevice device={d} stale={!!props.syncError} enabled={props.sharing}
                hostPermissions={props.hostPermissions} toggle={props.toggleHost} compact={short()}
                disabled={props.busy || (props.metrics.active && !sharing())} />
              <If when={!!props.toggleHost && props.hostPermissions.hostSupported && !props.hostPermissions.canShareDesktop}>
                <HostPermissionGuide
                  permissions={props.hostPermissions}
                  disabled={props.busy}
                  surface="devices"
                  openSettings={props.openPermissionSettings}
                  recheck={props.recheckPermissions}
                />
              </If>
            </View>
          ))}
          <If when={!loading()}>
            <View class="flex-row items-center justify-between gap-3" style={{ marginTop: short() ? 0 : 12 }}>
              <Text class="text-xl text-foreground font-bold">{!devices().length && props.syncError ? "设备列表" : "其他设备"}</Text>
              <If when={!props.syncError}>
                <IconButton id="refresh-devices" label="刷新设备" icon="refresh" press={props.refresh} />
              </If>
              <If when={!!props.syncError}>
                <Action id="refresh-devices" label={props.busy ? "同步中" : "刷新"} icon="refresh" disabled={props.busy} press={props.refresh} />
              </If>
            </View>
          </If>
          <If when={!loading() && !props.syncError && others().length === 0}>
            <View testID="empty-devices" class="items-center gap-3 rounded-2xl border border-border bg-card py-10 px-6">
              <View class="rounded-full bg-muted size-16 justify-center items-center">
                <Icon name="link" size={30} />
              </View>
              <Text class="text-lg text-foreground font-semibold">添加另一台设备</Text>
              <Text class="text-sm text-muted-foreground text-center">
                在另一台电脑上登录同一账号，允许远程控制后即可连接。
              </Text>
            </View>
          </If>
          {others().map((d) => (
            <DeviceRow device={d} stale={!!props.syncError} busy={props.busy || props.metrics.active}
              connected={props.metrics.active && props.metrics.peerDeviceId === d.id}
              connecting={props.connecting === d.id} connect={() => props.connect(d)} />
          ))}
        </View>
      </Scroll>
    </View>
  );
}
