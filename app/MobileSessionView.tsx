import { effect, nativeComponent, signal, Text, View } from "nsh";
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
  scale?: number;
  panX?: number;
  panY?: number;
}

export interface LighthopVideoEvents {
  videoSize: { width: number; height: number };
}

export const LighthopVideoSurface = nativeComponent<LighthopVideoProps, LighthopVideoEvents>(
  "lighthop.video",
  {
    props: ["sessionId", "profile", "scale", "panX", "panY"],
    events: ["videoSize"],
  },
);

export interface MobileSessionViewProps {
  sessionId: string;
  profile: string;
  onInputReset?: () => void;
  onDisconnect?: () => void;
  onSpecialKey?: (label: string, hidUsage: number, modifiers: readonly StickyModifier[]) => void;
  onCtrlAltDel?: () => void;
  backgroundToken?: () => number;
}

export function MobileSessionView(props: MobileSessionViewProps) {
  const controller = new MobileTouchController();
  const mode = signal<TouchMode>("trackpad");
  const scale = signal(1);
  const panX = signal(0);
  const panY = signal(0);
  const latched = signal<readonly StickyModifier[]>([]);
  const lastAction = signal("触控就绪");
  const showFnKeys = signal(false);

  let seenBg = props.backgroundToken ? props.backgroundToken() : 0;
  const syncBackgroundReset = () => {
    if (!props.backgroundToken) return;
    const cur = props.backgroundToken();
    if (cur !== seenBg) {
      seenBg = cur;
      const snap = controller.resetInput();
      latched.set(snap.stickyModifiers);
      lastAction.set("后台已释放按键");
      props.onInputReset?.();
    }
  };
  effect(() => {
    syncBackgroundReset();
  });

  const applySnapshot = (snap = controller.snapshot()) => {
    mode.set(snap.mode);
    scale.set(snap.transform.scale);
    panX.set(snap.transform.panX);
    panY.set(snap.transform.panY);
    latched.set(snap.stickyModifiers);
  };

  const toggleMode = () => {
    syncBackgroundReset();
    const nextMode: TouchMode = mode() === "trackpad" ? "direct" : "trackpad";
    applySnapshot(controller.setMode(nextMode));
    lastAction.set(nextMode === "trackpad" ? "已切至触控板模式" : "已切至触屏直点");
    props.onInputReset?.();
  };

  const resetZoom = () => {
    applySnapshot(controller.resetZoom());
    lastAction.set("缩放已重置");
  };

  const pressModifier = (mod: StickyModifier) => {
    syncBackgroundReset();
    applySnapshot(controller.toggleModifier(mod));
    lastAction.set(`修饰键: ${latched().join("+") || "无"}`);
  };

  const pressKey = (label: string, hidUsage: number) => {
    syncBackgroundReset();
    const mods = controller.consumeModifiersForKey();
    latched.set([]);
    lastAction.set(`发送: ${mods.length ? `${mods.join("+")}+` : ""}${label}`);
    props.onSpecialKey?.(label, hidUsage, mods);
  };

  const pressCtrlAltDel = () => {
    syncBackgroundReset();
    applySnapshot(controller.resetInput());
    lastAction.set("发送: Ctrl+Alt+Del");
    props.onInputReset?.();
    props.onCtrlAltDel?.();
  };

  const handleDisconnect = () => {
    applySnapshot(controller.resetInput());
    props.onInputReset?.();
    props.onDisconnect?.();
  };

  const isLatched = (mod: StickyModifier) => latched().includes(mod);
  const visibleKeys = () =>
    showFnKeys() ? SPECIAL_KEYS : SPECIAL_KEYS.filter((k) => !k.id.startsWith("f"));

  return (
    <View testID="mobile-session-view" class="w-full max-w-md rounded-lg border border-border bg-card p-2 gap-2">
      <View class="h-44 w-full rounded bg-muted overflow-hidden">
        <LighthopVideoSurface
          testID="mobile-video-surface"
          class="flex-1"
          sessionId={props.sessionId}
          profile={props.profile}
          scale={scale()}
          panX={panX()}
          panY={panY()}
        />
      </View>

      <View class="flex-row items-center justify-between gap-2">
        <View
          testID="mobile-touch-mode-toggle"
          class="rounded-md bg-secondary px-3 py-1.5"
          onPress={toggleMode}
        >
          <Text class="text-xs font-medium text-secondary-foreground">
            {mode() === "trackpad" ? "触控板模式" : "触屏直点"}
          </Text>
        </View>
        <View
          testID="mobile-zoom-reset"
          class="rounded-md bg-secondary px-3 py-1.5"
          onPress={resetZoom}
        >
          <Text class="text-xs text-secondary-foreground">{`重置缩放 ${scale().toFixed(1)}x`}</Text>
        </View>
        <View
          testID="mobile-fn-toggle"
          class="rounded-md bg-secondary px-3 py-1.5"
          onPress={() => showFnKeys.set(!showFnKeys())}
        >
          <Text class="text-xs text-secondary-foreground">{showFnKeys() ? "隐藏 F 键" : "F1–F12"}</Text>
        </View>
      </View>

      <View class="flex-row flex-wrap gap-1.5">
        {STICKY_MODIFIERS.map((m) => (
          <View
            testID={`mobile-mod-${m.id}`}
            class={isLatched(m.id) ? "rounded-md bg-primary px-2.5 py-1" : "rounded-md bg-muted px-2.5 py-1"}
            onPress={() => pressModifier(m.id)}
          >
            <Text class={isLatched(m.id) ? "text-xs font-semibold text-primary-foreground" : "text-xs text-foreground"}>
              {m.label}
            </Text>
          </View>
        ))}
        <View
          testID="mobile-key-cad"
          class="rounded-md bg-destructive px-2.5 py-1"
          onPress={pressCtrlAltDel}
        >
          <Text class="text-xs font-medium text-white">Ctrl+Alt+Del</Text>
        </View>
      </View>

      <View class="flex-row flex-wrap gap-1.5">
        {visibleKeys().map((k) => (
          <View
            testID={`mobile-key-${k.id}`}
            class="rounded-md bg-secondary px-2 py-1"
            onPress={() => pressKey(k.label, k.hidUsage)}
          >
            <Text class="text-xs text-secondary-foreground">{k.label}</Text>
          </View>
        ))}
      </View>

      <View class="flex-row items-center justify-between">
        <Text testID="mobile-touch-status" class="text-xs text-muted-foreground">{lastAction()}</Text>
        <View
          testID="mobile-disconnect"
          class="rounded-md bg-secondary px-3 py-1"
          onPress={handleDisconnect}
        >
          <Text class="text-xs text-secondary-foreground">断开移动端</Text>
        </View>
      </View>
    </View>
  );
}
