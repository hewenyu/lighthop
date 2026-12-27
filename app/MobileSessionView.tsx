import { cleanup, effect, nativeComponent, platform, Scroll, signal, Text, View, windowSize } from "nsh";
import { BackHandler } from "nsh/mobile";
import { Icon, type SymbolName } from "./Design";
import {
  MobileTouchController,
  SPECIAL_KEYS,
  STICKY_MODIFIERS,
  type StickyModifier,
  type TouchMode,
} from "./MobileTouchController";

export interface LighthopVideoProps {
  sessionId?: string;
  profile?: string;
  mode?: TouchMode;
  zoomReset?: number;
}

export interface LighthopVideoEvents {
  videoSize: { width: number; height: number };
}

export const LighthopVideoSurface = nativeComponent<LighthopVideoProps, LighthopVideoEvents>(
  "lighthop.video",
  {
    props: ["sessionId", "profile", "mode", "zoomReset"],
    events: ["videoSize"],
  },
);

export interface MobileSessionViewProps {
  sessionId: string;
  name?: string;
  profile: string;
  network?: string;
  notice?: string;
  onProfile?: () => void;
  onInputReset?: () => void;
  onDisconnect?: () => void;
  onSpecialKey?: (label: string, hidUsage: number, modifiers: readonly StickyModifier[]) => void;
  onCtrlAltDel?: () => void;
  backgroundToken?: () => number;
}

const editing = [
  ...SPECIAL_KEYS.filter((key) => !key.id.startsWith("f")),
  { id: "enter", label: "Enter", hidUsage: 40 },
  { id: "backspace", label: "退格", hidUsage: 42 },
  { id: "delete", label: "Del", hidUsage: 76 },
  { id: "space", label: "空格", hidUsage: 44 },
];
const functions = SPECIAL_KEYS.filter((key) => key.id.startsWith("f"));
const digits = Array.from("1234567890", (label, i) => ({
  id: label, label, hidUsage: 0x1e + i,
}));
const letters = [
  ...digits,
  ...Array.from("QWERTYUIOPASDFGHJKLZXCVBNM", (label) => ({
    id: label.toLowerCase(), label, hidUsage: 0x04 + label.charCodeAt(0) - 65,
  })),
];
const symbols = [
  { id: "minus", label: "-", hidUsage: 0x2d },
  { id: "equal", label: "=", hidUsage: 0x2e },
  { id: "lbracket", label: "[", hidUsage: 0x2f },
  { id: "rbracket", label: "]", hidUsage: 0x30 },
  { id: "backslash", label: "\\", hidUsage: 0x31 },
  { id: "semicolon", label: ";", hidUsage: 0x33 },
  { id: "quote", label: "'", hidUsage: 0x34 },
  { id: "grave", label: "`", hidUsage: 0x35 },
  { id: "comma", label: ",", hidUsage: 0x36 },
  { id: "period", label: ".", hidUsage: 0x37 },
  { id: "slash", label: "/", hidUsage: 0x38 },
];

function Key(props: { id: string; label: string; press: () => void; selected?: boolean }) {
  return (
    <View testID={props.id} role="button" onPress={props.press}
      class={props.selected
        ? "h-11 min-w-11 grow items-center justify-center rounded-lg bg-primary px-2"
        : "h-11 min-w-11 grow items-center justify-center rounded-lg bg-[#22334e] px-2 active:bg-[#345481]"}>
      <Text class="text-[14px] text-white font-medium">{props.label}</Text>
    </View>
  );
}

function Tool(props: {
  id: string;
  icon: SymbolName;
  label: string;
  rail: boolean;
  selected?: boolean;
  danger?: boolean;
  press: () => void;
}) {
  const color = () => props.danger ? "#ff9caa" : props.selected ? "#72e6ed" : "#e0edff";
  return (
    <View testID={props.id} role="button" accessibilityLabel={props.label} onPress={props.press}
      class={props.rail ? "flex-1 gap-1 w-16 items-center justify-center rounded-xl active:bg-[#243759]"
        : "grow flex-row gap-1.5 h-12 items-center justify-center rounded-xl active:bg-[#243759]"}>
      <Icon name={props.icon} color={color()} size={19} />
      <If when={!props.rail || windowSize().height >= 270}>
        <Text style={{ fontSize: props.rail ? 12 : 13, color: color() }}>{props.label}</Text>
      </If>
    </View>
  );
}

export function MobileSessionView(props: MobileSessionViewProps) {
  const controller = new MobileTouchController();
  const mode = signal<TouchMode>("trackpad");
  const zoomReset = signal(0);
  const latched = signal<readonly StickyModifier[]>([]);
  const lastAction = signal("轻点左键 · 双指轻点右键 · 长按拖动");
  const keyboard = signal(false);
  const tab = signal<"edit" | "function" | "letters" | "symbols">("edit");
  const video = signal<"waiting" | "playing" | "error">("waiting");

  function release() {
    latched.set(controller.resetInput().stickyModifiers);
    props.onInputReset?.();
  }

  function toggleKeyboard() {
    if (keyboard() && latched().length) release();
    keyboard.set(!keyboard());
  }

  const removeBackHandler = platform.os === "android"
    ? BackHandler.on("press", () => {
      if (!keyboard()) return false;
      toggleKeyboard();
      return true;
    })
    : undefined;
  cleanup(() => {
    if (typeof removeBackHandler === "function") removeBackHandler();
    if (latched().length) props.onInputReset?.();
  });

  let background = props.backgroundToken?.() ?? 0;
  effect(() => {
    const token = props.backgroundToken?.() ?? 0;
    if (token !== background) {
      background = token;
      release();
      lastAction.set("后台已释放按键");
    }
  });

  function switchMode() {
    const next = mode() === "trackpad" ? "direct" : "trackpad";
    latched.set(controller.setMode(next).stickyModifiers);
    mode.set(next);
    lastAction.set(next === "trackpad" ? "单指移动指针，轻点左键" : "轻点画面中的目标位置");
    props.onInputReset?.();
  }

  function pressKey(label: string, hid: number) {
    const mods = controller.consumeModifiersForKey();
    latched.set([]);
    lastAction.set([...mods, label].join(" + "));
    props.onSpecialKey?.(label, hid, mods);
  }

  const keys = () => tab() === "edit" ? editing : tab() === "function" ? functions : tab() === "symbols" ? symbols : letters;
  const rail = () => windowSize().width > windowSize().height && windowSize().width >= 520;
  const disconnect = () => { release(); props.onDisconnect?.(); };
  const quality = () => props.profile === "office" ? "清晰" : "流畅";
  return (
    <View testID="mobile-session-view" class={rail() ? "flex-1 flex-row bg-[#070f1f]" : "flex-1 bg-[#070f1f]"}>
      <If when={!rail()}>
        <View class="h-14 flex-row gap-3 items-center px-4 bg-[#101e35]">
          <Icon name="bars" size={20} color="#72e6ed" />
          <View class="flex-1 gap-0.5">
            <Text style={{ numberOfLines: 1 }} class="text-white font-semibold text-[15px]">{props.name ?? "远程桌面"}</Text>
            <Text style={{ numberOfLines: 1 }} class="text-[#b0c4e0] text-xs">{props.network ?? ""}</Text>
          </View>
          <View testID="mobile-quality" role="button" class="min-h-11 justify-center px-1" onPress={() => props.onProfile?.()}>
            <Text class="text-[#b8d4ff] text-[13px]">{quality()}</Text>
          </View>
          <View testID="mobile-disconnect" role="button" class="h-11 flex-row items-center gap-1.5 px-2"
            onPress={disconnect}>
            <Icon name="power" size={17} color="#ff8a98" />
            <Text class="text-[#ff9caa] font-semibold text-sm">断开</Text>
          </View>
        </View>
      </If>
      <View class="flex-1">
        <View class="flex-1 relative overflow-hidden items-center justify-center">
          <If when={video() !== "playing"}>
            <View class="gap-2 items-center px-6">
              <Icon name="display" color="#b4cced" size={38} />
              <Text class="text-white text-base">
                {video() === "error" ? "解码失败，正在重试…" : "正在等待远端画面…"}
              </Text>
              <Text class="text-[#9eb6d9] text-sm text-center">请确认电脑已允许远程控制</Text>
            </View>
          </If>
          <LighthopVideoSurface testID="mobile-video-surface" class="absolute inset-0 w-full h-full"
            sessionId={props.sessionId} profile={props.profile} mode={mode()} zoomReset={zoomReset()}
            onVideoSize={(size) => video.set(size.width && size.height ? "playing" : "error")} />
        </View>
        <If when={!!props.notice}>
          <Text class="text-[#ffafba] text-center px-4 py-2 text-sm">{props.notice}</Text>
        </If>
      </View>
      <View class={rail() ? "bg-[#101e35] flex-row-reverse py-1" : "bg-[#101e35] px-2 py-1"}>
        <View testID={rail() ? "landscape-tools" : "portrait-tools"}
          class={rail() ? "w-16 items-center" : "flex-row items-center"}>
          <Tool id="mobile-touch-mode-toggle" icon="cursor" rail={rail()}
            label={mode() === "trackpad" ? rail() ? "触控板" : "触控板模式" : "触屏直点"}
            press={switchMode} selected={mode() === "direct"} />
          <Tool id="mobile-zoom-reset" icon="zoom" label="重置缩放" rail={rail()} press={() => {
            zoomReset.update((n) => n + 1);
            lastAction.set("缩放已重置");
          }} />
          <Tool id="mobile-keyboard" icon="keyboard" label={keyboard() ? "收起" : "键盘"} rail={rail()}
            selected={keyboard()} press={toggleKeyboard} />
          <If when={rail()}>
            <Tool id="mobile-quality" label={quality()} icon="display" rail press={() => props.onProfile?.()} />
            <Tool id="mobile-disconnect" label="断开" icon="power" rail danger press={disconnect} />
          </If>
        </View>
        <If when={keyboard()}>
          <Scroll style={rail() ? { width: Math.min(352, windowSize().width * 0.46) }
            : { height: Math.min(284, windowSize().height * 0.42) }}
            contentClass="gap-2 p-2">
            <View class="flex-row gap-1.5">
              <Key id="mobile-edit" label="常用" selected={tab() === "edit"} press={() => tab.set("edit")} />
              <Key id="mobile-letters" label="字母 / 数字" selected={tab() === "letters"} press={() => tab.set("letters")} />
              <Key id="mobile-symbols" label="符号" selected={tab() === "symbols"} press={() => tab.set("symbols")} />
              <Key id="mobile-fn-toggle" label="F1–F12" selected={tab() === "function"} press={() => tab.set("function")} />
            </View>
            <View class="flex-row flex-wrap gap-1.5">
              {STICKY_MODIFIERS.map((m) => (
                <Key id={"mobile-mod-" + m.id} label={m.label} selected={latched().includes(m.id)}
                  press={() => {
                    latched.set(controller.toggleModifier(m.id).stickyModifiers);
                    lastAction.set("修饰键: " + (latched().join("+") || "无"));
                  }} />
              ))}
            </View>
            <View class="flex-row flex-wrap gap-1.5">
              {keys().map((k) => (
                <Key id={"mobile-key-" + k.id} label={k.label} press={() => pressKey(k.label, k.hidUsage)} />
              ))}
              <Key id="mobile-key-cad" label="Ctrl+Alt+Del" press={() => {
                release();
                lastAction.set("Ctrl + Alt + Del");
                props.onCtrlAltDel?.();
              }} />
            </View>
            <Text testID="mobile-touch-status" class="text-xs text-[#b0c4e0]">{lastAction()}</Text>
          </Scroll>
        </If>
      </View>
    </View>
  );
}
