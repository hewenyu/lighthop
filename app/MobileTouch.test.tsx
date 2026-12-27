import { expect, open, test } from "nsh/test";
import {
  clampTransform,
  mapDirectTouchPoint,
  MobileTouchController,
} from "./MobileTouchController";

test("direct touch maps video area and rejects letterbox bars with zoom", () => {
  const view = { width: 800, height: 600 };
  const video = { width: 1920, height: 1080 };
  const bar = mapDirectTouchPoint(400, 20, view, video);
  expect(bar.insideVideo).toBe(false);

  const center = mapDirectTouchPoint(400, 300, view, video);
  expect(center.insideVideo).toBe(true);
  expect(Math.abs(center.absX - 32768) <= 2).toBe(true);
  expect(Math.abs(center.absY - 32768) <= 2).toBe(true);

  const zoomed = clampTransform({ scale: 10, panX: 5000, panY: -5000 }, view);
  expect(zoomed.scale).toBe(5);

  const zCenter = mapDirectTouchPoint(600, 300, view, video, { scale: 2, panX: 0, panY: 0 });
  expect(zCenter.insideVideo).toBe(true);
  expect(Math.abs(zCenter.absX - 40960) <= 5).toBe(true);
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
