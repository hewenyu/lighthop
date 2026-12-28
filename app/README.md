# app — 纯 TSX NSH 控制面

本目录是 Lighthop 跨平台交互界面的 NSH 应用，使用纯 TSX，不包含业务 Rust 扩展与外部 npm 依赖。

## 模块边界

- `nsh.json` 声明应用标识 `io.github.hewenyu.lighthop`、显示名 `Lighthop`、版本及最小本机权限（`capabilities.network.http` 仅限 `ws://127.0.0.1/ipc`，`capabilities.process.env` 仅限 `LH_ENDPOINT`）；不声明 `rust`、`root` 或 `license` 字段。
- `SessionBridge.ts` 封装 NSH `websocket` 客户端。连接前校验目标 URL 严格为 `ws://127.0.0.1:<1..65535>/ipc` 且 Bearer Token 非空，通过 `Authorization: Bearer <token>` 建连，支持并发 `id` 路由、连接/销毁超时控制、`15s` `connectDevice` 超时、监听器异常隔离、类型化 RPC 和全部 `v === 1` 推送事件转发。虚拟键盘用一次 `input.key_tap` 发送按键及其修饰键，独立按下和松开使用 `input.key`。
- `sessionSync.ts` 提供 `SessionSyncGuard`（单调 `BigInt(seq)` 事件序列与刷新/主机/鉴权/会话域 epoch 守卫，防乱序回复覆盖新状态或复活已取消会话）及互斥主路由判定 `resolveMainRoute`。
- `App.tsx` 从环境变量或 `host.params.LH_ENDPOINT` 读取核心端点，自动连接本机核心；缺少启动端点时不显示无效「重试」，在 Windows 误开独立界面时提示关闭窗口并打开 `Lighthop.exe`。登录页与本机卡片结合编译期 `hostSupported` 与 `HostPermissionGuide.tsx` 区分「缺少系统权限」「用户未开启/已开启远控」与「仅作为主控端」三种状态：macOS 缺权限时列出具体缺失项、提供打开系统设置入口并在返回应用后自动复检，屏幕录制变更需重启生效且授权后仍须用户主动开启远控。设置页管理设备名称、画质、中继策略与登出。NSH 本地存储只保留服务器地址、名称与画质偏好，重启后使用 HTTP 与桌面远控授权均须重新确认。
- `Design.tsx` 统一登录、设备、设置和会话的深浅色组件。`Devices.tsx` 分开显示本机与其他设备，仅同账号可被控、在线且空闲的其他设备显示连接按钮。当前会话的设备标记为「已连接」。设备指纹变化时暂停连接并重置旧指纹确认状态，需核对新指纹后确认信任。
- 登录后先显示「正在同步设备」，收到列表且没有其他设备时才显示添加提示。刷新失败时保留设备名，未连接设备显示「待刷新」并隐藏连接按钮。再次同步成功后恢复显示服务端返回的在线状态。正在传输的会话保留操作栏。
- `MobileSessionView.tsx` 在主控会话中挂载 `lighthop.video`，支持双击返回退出、IME / `modifierMask` 与 `input_reset`。竖屏使用上下工具栏，横屏使用侧栏，按键分为常用、字母 / 数字（QWERTY）、符号与 F1–F12 四组。切换控制模式、退到后台、收起键盘或断开连接时重置按键。Android 手势在原生视图中按实际画面位置映射，参见 [mobile/README.md](../mobile/README.md)。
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
