# Agent Note: Native X11 and Android video over frame delivery through TSX

Status: implemented

## Problem

设备在线和信令成功只证明连接可达。Linux 被控端需要持续输出能被 Android 系统解码的桌面画面，主控端要将手势映射回实际屏幕，断开时释放输入。只有控制面测试无法发现黑屏、分片拥塞或窗口失焦后按键残留。

## Decision

在已有加密会话内追加画面请求、H.264 分片和指针消息，复用现有分片器、输入账本和路径迁移。Linux 通过可选 X11 适配器使用 Xlib、Xfixes、XTest、libyuv 和 OpenH264。Android 在原生视图挂载时通过 C ABI 注册视频接收回调，交给 MediaCodec 解码到 TextureView。手势使用同一视图的缩放、平移和留白计算。

显示组件按需请求视频。Linux 要求本机明确授权才允许共享，关闭授权立即结束会话。集成测试使用两个独立的虚拟 X 服务器，分别核对画面像素与输入事件。

服务端在收到连接请求时占用主机，收到应答后会保持占用。主控端或被控端在建立会话途中都可能暂停，另一端在超时或启动失败时主动按会话 ID 释放占用，避免后续连接一直看到「使用中」。

## Alternatives considered

经 NSH IPC 传图需要重复序列化，且会让大帧与账号和设备请求争用回环连接。合成帧能测试编解码接口，却无法验证真实抓屏和输入。Wayland 的屏幕共享需要桌面门户授权和独立媒体接口，XWayland 根窗口无法代表整个桌面。

## Consequences

完整 Linux 桌面包依赖系统媒体库。无头与移动构建不引入 X11 依赖。Android 的视图切换可以丢弃积压画面并从关键帧恢复，后台不再持续请求抓屏。新增消息只对支持相应能力的两端生效，服务端、中继和外层线协议保持独立。
