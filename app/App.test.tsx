import { expect, open, test } from "nsh/test";

test("shows saved server, empty device list, path and quality defaults", async () => {
  const app = await open("./App.tsx");
  const texts = app.texts();
  expect(texts).toContain("https://lighthop.local");
  expect(texts).toContain("暂无设备");
  expect(texts).toContain("P2P 直连");
  expect(texts).toContain("文字清晰");
  expect(texts).toContain("核心离线");
  expect(app.value("id:server-address")).toBe("https://lighthop.local");
});

test("saves an edited server address", async () => {
  const app = await open("./App.tsx");
  await app.clear("id:server-address");
  await app.type("id:server-address", "https://studio.example.com");
  await app.press("id:save-server");
  expect(app.texts()).toContain("https://studio.example.com");
  expect(app.texts()).not.toContain("https://lighthop.local");
});

test("cycles connection path and quality mode", async () => {
  const app = await open("./App.tsx");
  await app.press("id:toggle-path");
  expect(app.texts()).toContain("盲转发中继");
  await app.press("id:toggle-path");
  expect(app.texts()).toContain("P2P 直连");
  await app.press("id:toggle-quality");
  expect(app.texts()).toContain("高帧率低延迟");
  await app.press("id:toggle-quality");
  expect(app.texts()).toContain("文字清晰");
});
