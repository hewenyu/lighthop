import { expect, open, test } from "nsh/test";
import {
  MobileTouchController,
  modifierMaskOf,
} from "./MobileTouchController";

test("modifierMaskOf encodes sticky modifiers to match core bitmask", () => {
  expect(modifierMaskOf([])).toBe(0);
  expect(modifierMaskOf(["ctrl"])).toBe(1);
  expect(modifierMaskOf(["shift"])).toBe(2);
  expect(modifierMaskOf(["alt"])).toBe(4);
  expect(modifierMaskOf(["meta"])).toBe(8);
  expect(modifierMaskOf(["ctrl", "shift", "alt", "meta"])).toBe(15);
  expect(modifierMaskOf(["ctrl", "meta"])).toBe(9);
});

test("MobileTouchController resets sticky modifiers on mode switch and background", () => {
  const ctrl = new MobileTouchController();
  expect(ctrl.toggleModifier("ctrl").stickyModifiers.includes("ctrl")).toBe(true);
  expect(ctrl.toggleModifier("alt").stickyModifiers.length).toBe(2);

  const switched = ctrl.setMode("direct");
  expect(switched.mode).toBe("direct");
  expect(switched.stickyModifiers.length).toBe(0);
  expect(switched.resetCount).toBe(1);

  ctrl.toggleModifier("meta");
  const consumed = ctrl.consumeModifiersForKey();
  expect(consumed.length).toBe(1);
  expect(consumed[0]).toBe("meta");
  expect(ctrl.snapshot().stickyModifiers.length).toBe(0);

  ctrl.toggleModifier("shift");
  const reset = ctrl.resetInput();
  expect(reset.stickyModifiers.length).toBe(0);
  expect(reset.resetCount).toBe(2);
});

test("MobileSessionView switches touch mode, latches modifiers, sends Ctrl+Alt+Del, and resets on background", async () => {
  const app = await open("./e2e/mobile-touch.fixture.tsx");
  expect(app.shows("id:mobile-key-esc")).toBe(false);
  expect(app.shows("id:mobile-disconnect")).toBe(true);
  await app.press("id:mobile-touch-mode-toggle");
  expect(app.texts()).toContain("触屏直点");
  expect(app.texts()).toContain("resets:1");

  await app.press("id:mobile-keyboard");
  await app.press("id:mobile-mod-ctrl");
  await app.press("id:mobile-key-esc");
  expect(app.texts()).toContain("key:ctrl+Esc");

  await app.press("id:mobile-fn-toggle");
  expect(app.texts()).toContain("F12");

  await app.press("id:mobile-key-cad");
  expect(app.texts()).toContain("cad:1");
  await app.press("id:mobile-letters");
  await app.press("id:mobile-mod-ctrl");
  await app.press("id:mobile-key-c");
  expect(app.texts()).toContain("key:ctrl+C");

  await app.press("id:mobile-symbols");
  expect(app.shows("id:mobile-key-slash")).toBe(true);
  await app.press("id:mobile-key-slash");
  expect(app.texts()).toContain("key:/");

  await app.press("id:mobile-mod-shift");
  expect(app.texts()).toContain("修饰键: shift");
  await app.host.send("app.backgrounded");
  await app.waitFor("后台已释放按键");
  expect(app.texts()).toContain("resets:3");
  await app.press("id:mobile-mod-alt");
  expect(app.texts()).toContain("修饰键: alt");
  await app.press("id:mobile-disconnect");
  expect(app.texts()).toContain("resets:4");
});

test("Android back closes the remote keyboard before leaving the session", async () => {
  const app = await open("./e2e/mobile-touch.fixture.tsx", { platform: "android" });
  await app.press("id:mobile-keyboard");
  await app.press("id:mobile-mod-ctrl");
  await app.back();
  expect(app.shows("id:mobile-key-esc")).toBe(false);
  expect(app.shows("id:mobile-disconnect")).toBe(true);
  expect(app.texts()).toContain("resets:1");
});

test("landscape moves controls to the side and keeps them reachable with the keyboard", async () => {
  const app = await open("./e2e/mobile-touch.fixture.tsx", { platform: "android", width: 720, height: 360 });
  expect(app.shows("id:landscape-tools")).toBe(true);
  await app.press("id:mobile-touch-mode-toggle");
  await app.press("id:mobile-keyboard");
  await app.press("id:mobile-key-esc");
  expect(app.texts()).toContain("key:Esc");
  expect(app.shows("id:mobile-disconnect")).toBe(true);
});

test("Android back requires second press to disconnect when keyboard is closed and releases modifiers", async () => {
  const app = await open("./e2e/mobile-touch.fixture.tsx", { platform: "android" });
  await app.back();
  expect(app.texts()).toContain("disconnects:0");
  expect(app.texts()).toContain("再按一次返回键断开远程连接");
  expect(app.shows("id:mobile-disconnect")).toBe(true);

  await app.back();
  expect(app.texts()).toContain("resets:1");
  expect(app.texts()).toContain("disconnects:1");
});

test("session.input_reset clears sticky modifiers without echoing onInputReset", async () => {
  const app = await open("./e2e/mobile-touch.fixture.tsx", { platform: "android" });
  await app.press("id:mobile-keyboard");
  await app.press("id:mobile-mod-ctrl");
  expect(app.texts()).toContain("修饰键: ctrl");

  await app.host.send("test.input_reset");
  await app.waitFor("输入状态已重置");
  expect(app.texts()).toContain("resets:0");
  await app.press("id:mobile-key-esc");
  expect(app.texts()).toContain("key:Esc");
});

test("IME text input submits non-empty text via onSendText and clears the field", async () => {
  const app = await open("./e2e/mobile-touch.fixture.tsx", { platform: "android" });
  await app.press("id:mobile-keyboard");
  expect(app.shows("id:mobile-ime-input")).toBe(true);
  await app.type("id:mobile-ime-input", "你好Lighthop");
  await app.press("id:mobile-ime-send");
  expect(app.texts()).toContain("text:你好Lighthop");
  expect(app.value("id:mobile-ime-input")).toBe("");
});

