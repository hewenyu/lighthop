# app — 纯 TSX NSH 桌面控制面

本目录是 Lighthop 跨平台交互界面的 NSH 应用骨架，使用纯 TSX，不包含业务 Rust 扩展。

## 模块边界

- `nsh.json` 声明应用标识 `io.github.hewenyu.lighthop`、显示名 `Lighthop` 与版本；不声明 `rust`、`root` 或 `license` 字段。
- `App.tsx` 维护控制面状态并渲染界面：可编辑的 Server 地址与保存结果、个人设备列表空状态、连接路径（`P2P 直连` / `盲转发中继`）与画质模式（`文字清晰` / `高帧率低延迟`）。
- `App.test.tsx` 通过 `nsh/test` 无头驱动真实入口，校验初始状态与交互后的状态变化。
- `.nsh/` 由 NSH 生成并已被 `.gitignore` 忽略，不入库。

客户端采集、编解码、端到端加密与原生渲染边界归 C++ 核心（[core/README.md](../core/README.md)）；线协议契约见 [protocol/README.md](../protocol/README.md)；无 Rust 门禁由 `verify-boundaries.mjs` 强制执行。

## 命令

```sh
cd app
nsh check
nsh test
nsh build
```
