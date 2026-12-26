import { expect, open, test } from "nsh/test";

test("compact sign-in keeps diagnostics out of the way and cannot save to a missing core", async () => {
  const app = await open("./App.tsx", { width: 360, height: 720 });
  expect(app.value("id:server-address")).toBe("https://lighthop.local");
  expect(app.shows("id:auth-login")).toBe(true);
  expect(app.shows("id:start-session")).toBe(false);
  expect(app.shows("id:devices")).toBe(false);
  expect(app.texts()).toContain("核心离线");
  await app.clear("id:server-address");
  await app.type("id:server-address", "https://studio.example.com");
  await app.press("id:save-server");
  expect(app.texts()).toContain("请先连接本机核心");
  expect(app.texts()).not.toContain("已保存服务器地址");
});

test("switching account mode clears the secret and keeps the chosen server", async () => {
  const app = await open("./App.tsx", { width: 1080, height: 720, colorScheme: "dark" });
  await app.type("id:auth-password", "private");
  await app.press("id:switch-auth");
  expect(app.shows("id:auth-register")).toBe(true);
  expect(app.value("id:auth-password")).toBe("");
  expect(app.value("id:server-address")).toBe("https://lighthop.local");
  await app.press("id:switch-auth");
  expect(app.shows("id:auth-login")).toBe(true);
});

test("HTTP permission applies only to the address the user confirmed", async () => {
  const app = await open("./App.tsx");
  await app.clear("id:server-address");
  await app.type("id:server-address", "http://127.0.0.1:9090");
  expect(app.texts().some((t) => t.includes("明文 HTTP"))).toBe(true);
  await app.press("id:allow-insecure-http");
  expect(app.texts()).toContain("已允许 HTTP 调试");
  await app.type("id:server-address", "1");
  expect(app.texts()).not.toContain("已允许 HTTP 调试");
});

test("remembers the server and quality without granting HTTP or desktop access again", async () => {
  const app = await open("./App.tsx", {
    platform: "linux",
    storage: { "lighthop.server": "http://127.0.0.1:9000", "lighthop.quality": "gaming" },
  });
  await app.waitFor("允许此地址使用 HTTP");
  expect(app.value("id:server-address")).toBe("http://127.0.0.1:9000");
  expect(app.shows("id:allow-host")).toBe(false);
  await app.press("id:open-settings");
  expect(app.texts()).toContain("高帧率低延迟");
  await app.press("id:toggle-quality");
  await app.waitUntil(() => app.storage()["lighthop.quality"] === "office");
});

test("controller-only settings expose quality and routing but no desktop controls", async () => {
  const app = await open("./App.tsx", { host: { params: { controllerOnly: true } } });
  await app.press("id:open-settings");
  expect(app.shows("id:start-session")).toBe(false);
  expect(app.shows("id:allow-host")).toBe(false);
  expect(app.texts()).toContain("公共盲中继兜底");
  expect(app.texts()).toContain("文字清晰");
  await app.press("id:toggle-quality");
  expect(app.texts()).toContain("高帧率低延迟");
  await app.press("id:cycle-relay-policy");
  expect(app.texts()).toContain("私有自建中继");
  await app.press("id:cycle-relay-policy");
  expect(app.texts()).toContain("仅 P2P 直连");
  await app.press("id:close-settings");
  expect(app.shows("id:auth-login")).toBe(true);
});

test("Android back returns from settings to the account form", async () => {
  const app = await open("./App.tsx", { platform: "android", width: 360, height: 640 });
  await app.press("id:open-settings");
  await app.back();
  expect(app.shows("id:auth-login")).toBe(true);
});

test("Android only offers the HTTP override for the three local development hosts", async () => {
  const app = await open("./App.tsx", { platform: "android", width: 390, height: 800 });
  for (const address of ["http://studio.example.com", "http://localhost.example.com", "http://10.0.2.20:8000"]) {
    await app.clear("id:server-address");
    await app.type("id:server-address", address);
    expect(app.shows("id:allow-insecure-http")).toBe(false);
    expect(app.texts().some(t => t.includes("请使用 HTTPS"))).toBe(true);
  }
  for (const address of ["http://localhost/", "http://127.0.0.1:19365", "http://10.0.2.2:8000/"]) {
    await app.clear("id:server-address");
    await app.type("id:server-address", address);
    expect(app.shows("id:allow-insecure-http")).toBe(true);
  }
});
