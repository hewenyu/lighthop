import { Canvas, colorScheme, Image, Path2D, Text, View, type JSX } from "nsh";
import mark from "./assets/mark.svg";

const paths = {
  arrow: "M4 12H20M13 5L20 12 13 19",
  back: "M20 12H4M11 5L4 12 11 19",
  check: "M4 12 10 18 20 6",
  close: "M6 6 18 18M18 6 6 18",
  chevron: "M9 5 16 12 9 19",
  pencil: "M14 5l5 5M4 15l12-12a2 2 0 0 1 3 0l2 2a2 2 0 0 1 0 3L9 20l-6 1Z",
  user: "M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21v-2c0-7 16-7 16 0v2",
  lock: "M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2M8 10V7a4 4 0 1 1 8 0v3M12 14v3",
  shield: "M12 2 20 5v6q0 7-8 11-8-4-8-11V5ZM8.5 11.5l2.4 2.4L16 9",
  server: "M4 3h16q1 0 1 1v5q0 1-1 1H4q-1 0-1-1V4q0-1 1-1ZM4 14h16q1 0 1 1v5q0 1-1 1H4q-1 0-1-1v-5q0-1 1-1ZM7 6.5h.5M7 17.5h.5",
  eye: "M2 12q10-15 20 0-10 15-20 0ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0",
  hidden: "M3 3l18 18M6 7q-3 2-4 5 7 10 15 5M10 5q7-1 12 7l-2 3M9 10q-1 6 5 5",
  settings: "M3 6h4m5 0h9M3 18h9m5 0h4M12 6a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0M17 18a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0",
  display: "M4 4h16q2 0 2 2v9q0 2-2 2H4q-2 0-2-2V6q0-2 2-2ZM12 17v4M8 21h8",
  phone: "M7 2h10q2 0 2 2v16q0 2-2 2H7q-2 0-2-2V4q0-2 2-2ZM11 18h2",
  refresh: "M4 11a8 8 0 0 1 14-4l2 2M20 4v5h-5M20 13a8 8 0 0 1-14 4l-2-2M4 20v-5h5",
  swap: "M4 8h16l-4-4M20 16H4l4 4",
  power: "M12 2v10M6 5a9 9 0 1 0 12 0",
  keyboard: "M4 5h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V7q0-2 2-2ZM6 9h.1M10 9h.1M14 9h.1M18 9h.1M6 12h.1M10 12h.1M14 12h.1M18 12h.1M9 15h6",
  cursor: "M4 3 10 21 13 13 21 10ZM14 14l6 6",
  zoom: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6M7 10h6",
  link: "M10 14l4-4M7 12l-2 2a4 4 0 0 0 5.7 5.7l3-3M17 12l2-2a4 4 0 0 0-5.7-5.7l-3 3",
  bars: "M5 20v-4M10 20v-8M15 20V8M20 20V4",
};

export type SymbolName = keyof typeof paths;

export function Icon(props: { name: SymbolName; size?: number; color?: string }) {
  return (
    <Canvas
      style={{ width: props.size ?? 20, height: props.size ?? 20, flexShrink: 0 }}
      draw={(ctx, size) => {
        ctx.scale(size.width / 24, size.height / 24);
        ctx.strokeStyle = props.color ?? (colorScheme() === "dark" ? "#a9bad5" : "#536884");
        ctx.lineWidth = 1.85;
        ctx.lineCap = "round";
        ctx.lineJoin = "round";
        ctx.stroke(new Path2D(paths[props.name]));
      }}
    />
  );
}

export function Wordmark(props: { inverse?: boolean }) {
  return (
    <View class="flex-row items-center gap-2.5">
      <Image src={mark} class="size-9" fadeDuration={0} />
      <Text class={props.inverse ? "text-white" : "text-foreground"}
        style={{ fontSize: 23, fontWeight: "700", letterSpacing: -0.9 }}>Lighthop</Text>
    </View>
  );
}

export function IconButton(props: {
  id: string;
  label: string;
  icon: SymbolName;
  press: () => void;
  inverse?: boolean;
}) {
  return (
    <View
      testID={props.id}
      role="button"
      accessibilityLabel={props.label}
      class={props.inverse
        ? "size-11 rounded-full items-center justify-center bg-white/15 active:bg-white/30"
        : "size-11 rounded-full items-center justify-center bg-muted active:bg-border"}
      onPress={props.press}
    >
      <Icon name={props.icon} color={props.inverse ? "#ffffff" : undefined} />
    </View>
  );
}

export function Action(props: {
  id: string;
  label: string;
  icon?: SymbolName;
  tone?: "plain" | "danger" | "main";
  disabled?: boolean;
  press: () => void;
}) {
  return (
    <View
      testID={props.id}
      role="button"
      accessibilityLabel={props.label}
      onPress={props.press}
      disabled={props.disabled}
      style={{ opacity: props.disabled ? 0.56 : 1 }}
      class={props.tone === "plain"
        ? "h-12 flex-row items-center justify-center gap-2 rounded-xl bg-muted active:bg-border px-4"
        : props.tone === "danger"
        ? "h-12 flex-row items-center justify-center gap-2 rounded-xl bg-destructive active:opacity-80 px-4"
        : "h-12 flex-row items-center justify-center gap-2 rounded-xl bg-primary active:opacity-80 px-4"}
    >
      <Text class={props.tone === "plain" ? "text-foreground text-[15px] font-semibold" : "text-white text-[15px] font-semibold"}>
        {props.label}
      </Text>
      <If when={props.icon !== undefined}>
        <Icon name={props.icon!} color={props.tone === "plain" ? undefined : "#ffffff"} size={18} />
      </If>
    </View>
  );
}

export function Status(props: { text: string; live: boolean }) {
  return (
    <View class="items-center flex-row gap-2">
      <View class={props.live ? "size-2 rounded-full bg-[#13b58b]" : "size-2 rounded-full bg-[#ed9656]"} />
      <Text class="text-[13px] text-muted-foreground">{props.text}</Text>
    </View>
  );
}

export function Panel(props: { children: JSX.Element }) {
  return (
    <View class="rounded-2xl border border-border bg-card p-5 gap-4">
      {props.children}
    </View>
  );
}

export function Notice(props: { message: string }) {
  return (
    <If when={props.message.length > 0}>
      <View role="alert" class="bg-muted rounded-xl px-4 py-3">
        <Text testID="auth-notice" class="text-sm text-foreground">{props.message}</Text>
      </View>
    </If>
  );
}
