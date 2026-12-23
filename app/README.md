# app — 纯 TSX NSH 桌面控制面

本目录是 Lighthop 跨平台交互界面的 NSH 应用，使用纯 TSX，不包含业务 Rust 扩展与外部 npm 依赖。

## 模块边界

- `nsh.json` 声明应用标识 `io.github.hewenyu.lighthop`、显示名 `Lighthop`、版本及最小本机权限（`capabilities.network.http` 仅限 `ws://127.0.0.1/ipc`，`capabilities.process.env` 仅限 `LH_ENDPOINT`）；不声明 `rust`、`root` 或 `license` 字段。
- `SessionBridge.ts` 封装 NSH `websocket` 客户端：连接前校验目标 URL 严格为 `ws://127.0.0.1:<1..65535>/ipc` 且 Bearer Token 非空，通过 `Authorization: Bearer <token>` 建连，支持并发 `id` 路由、超时控制、实时推送事件订阅（`session.state` / `session.custom`）以及断连时挂起请求统一清理。
- `App.tsx` 维护控制面状态（Server 地址、个人设备列表、连接路径、画质模式）及可选本机核心 IPC 会话控制；未设置 `LH_ENDPOINT` 时保持离线配置态。
- `App.test.tsx` 与 `SessionBridge.test.tsx` 通过 `nsh/test` 运行常规无头测试；`e2e/desktop-ipc.live.tsx` 由 [verify-desktop-ipc-e2e.mjs](../scripts/verify-desktop-ipc-e2e.mjs) 驱动，连接真实编译出的 `lighthop_ipc_daemon`。
- `.nsh/` 由 NSH 生成并已被 `.gitignore` 忽略，不入库。

客户端底层能力归 C++ 核心（[core/README.md](../core/README.md)）；线协议契约见 [protocol/README.md](../protocol/README.md)；无 Rust 门禁由 `verify-boundaries.mjs` 强制执行。

## 命令

```sh
cd app
nsh check
nsh test
nsh build
```
