# app — 纯 TSX NSH 桌面控制面

本目录是 Lighthop 跨平台交互界面的 NSH 应用，使用纯 TSX，不包含业务 Rust 扩展与外部 npm 依赖。

## 模块边界

- `nsh.json` 声明应用标识 `io.github.hewenyu.lighthop`、显示名 `Lighthop`、版本及最小本机权限（`capabilities.network.http` 仅限 `ws://127.0.0.1/ipc`，`capabilities.process.env` 仅限 `LH_ENDPOINT`）；不声明 `rust`、`root` 或 `license` 字段。
- `SessionBridge.ts` 封装 NSH `websocket` 客户端：连接前校验目标 URL 严格为 `ws://127.0.0.1:<1..65535>/ipc` 且 Bearer Token 非空，通过 `Authorization: Bearer <token>` 建连，支持并发 `id` 路由、超时控制、账号/设备/连接/TOFU/剪贴板/输入（`input.reset`、`input.key`、`input.ctrl_alt_del`）/HUD 类型化 RPC 以及全部 `v === 1` 推送事件转发。
- `App.tsx` 支持从环境变量或 `host.params.LH_ENDPOINT` 读取核心端点，提供控制服务端配置（含明文 `http://` 风险提示）、登录/注册/登出、设备列表一键直连（隐藏自连）、TOFU 公钥变更确认弹窗、中继策略切换与实时 HUD 状态栏；当 `host.params.controllerOnly` 为真且会话激活时挂载 `MobileSessionView.tsx`。
- `MobileSessionView.tsx` 与 `MobileTouchController.ts` 提供 `"lighthop.video"` 原生视频组件声明、触控板/直点双模式、双指缩放平移反投影、粘性修饰键及 `F1–F12`/`Ctrl+Alt+Del` 虚拟键栏，并在 `app.backgrounded` 时响应式释放全部按键。
- `App.test.tsx`、`SessionBridge.test.tsx` 与 `MobileTouch.test.tsx` 通过 `nsh/test` 运行常规无头测试；`e2e/desktop-ipc.live.tsx` 由 [verify-desktop-ipc-e2e.mjs](../scripts/verify-desktop-ipc-e2e.mjs) 驱动，连接真实 `lighthop-server`、`lighthop-relay` 与多实例 `lighthop_ipc_daemon`。
- `.nsh/` 由 NSH 生成并已被 `.gitignore` 忽略，不入库。

客户端底层能力归 C++ 核心（[core/README.md](../core/README.md)）；线协议契约见 [protocol/README.md](../protocol/README.md)；无 Rust 门禁由 `verify-boundaries.mjs` 强制执行。

## 命令

```sh
cd app
nsh check
nsh test
nsh build
```
