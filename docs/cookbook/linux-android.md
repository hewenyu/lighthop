# 在 Linux 与 Android 之间连接桌面

使用同一个 Lighthop 账号，Android 主控可以查看并操作 Linux 的整个当前桌面。另一台 Linux 也可以作为主控。被控机需要登录原生 X11 会话，屏幕色深为 24 位，X 服务器启用 XTEST。Wayland 会话不开放被控开关。Linux 桌面会话传输画面、鼠标和键盘，范围不含登录前无人值守、系统音频或系统剪贴板同步。

## 构建客户端

先装好[开发工具](../development.md)和简体中文字体。Debian 13 或 Ubuntu 24.04 可使用以下命令安装系统依赖。

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake libssl-dev libx11-dev libxtst-dev \
  libxfixes-dev libopenh264-dev libyuv-dev libgtk-4-1 libwebkitgtk-6.0-4 \
  fonts-noto-cjk zip unzip
bash scripts/build-linux.sh
bash scripts/build-mobile-android.sh
```

Linux 包为 `build/linux/Lighthop.tar.gz`。在与构建机 ABI 兼容的系统解压后运行 `Lighthop/Lighthop`，它会同时启动本地核心和界面。也可在仓库根目录直接运行 `./build/linux/Lighthop/Lighthop`。

可在 Linux 解压目录或 Android APK 的 `assets/` 下查看 `LICENSE` 和 `licenses/` 中的许可声明。

Android 默认构建 ARM64 调试包。用 USB 连接已启用调试的手机，或选择 x86_64 模拟器对应的命令。

```sh
# ARM64 手机
adb install -r build/mobile-android/lighthop-mobile-debug.apk

# x86_64 模拟器
ANDROID_ABI=x86_64 bash scripts/build-mobile-android.sh
adb install -r build/mobile-android/x86_64/lighthop-mobile-debug.apk
```

## 连接和验证

1. [部署控制服务端](deploy-server.md)，两端填写相同的 HTTPS 地址，使用同一账号登录。服务端启用注册时也可在客户端创建账号。
2. 在 Linux 本机卡片打开「允许同一账号远控」。在「设置」中可给两台设备分别命名。开启期间，同一账号的其他设备可以直接操作此 X11 桌面。
3. 等 Android 同步完设备，在「其他设备」中找到该主机，点「连接」。如果显示「添加另一台设备」，检查两端的服务器地址和账号是否一致。看到桌面后切换到「触屏直点」，点一下 Linux 界面的设置按钮，两边应同时显示设置页。点开设备改名框，在虚拟键盘「字母 / 数字」中依次点 Shift、C、C，检查只输入了 `Cc`，然后取消改名。
4. 打开手机上的远控键盘，选中 Shift，按手机主屏幕键。几秒后 Linux 的共享卡片应显示 0 fps。在电脑上打开设置，再点手机桌面的 Lighthop 图标，应回到原会话，看到设置页，且 Shift 已释放。支持深色主题的手机还可在系统设置中切换主题，再返回应用，检查画面和触控能否恢复。
5. 点「断开」，确认 Android 回到设备列表，Linux 的共享状态消失。竖屏重新连接横向桌面，检查第一帧是否保持桌面宽高比，上下应有留白。
6. 若不再接受连接，在 Linux 关闭远控开关。会话中直接关闭此开关也会断开连接。

要验证拖动，在电脑上打开一个能拖动的普通窗口。手机切换到「触屏直点」，长按窗口标题栏，停顿两秒再移动。窗口应跟随手指，抬手后停止。也可用另一台 Linux 在远控窗口里按住鼠标左键，重复这一步。验证缩放时，双指放大桌面并平移，在新位置点一个按钮，然后点「重置缩放」恢复整屏显示。

控制服务重启或设备显示「待刷新」时，等服务恢复后，在被控机上点「其他设备」旁的刷新按钮。即使列表还显示旧状态，刷新也会核对服务端记录并在需要时重连。等本机状态点变绿，主控端就可以刷新列表或直接点「连接」。若提示登录已失效，请重新登录。

如果能登录却始终无法上线，检查手机、电脑和控制服务端的系统时间。设备和服务端的时差超过 5 分钟时，设备注册和上线请求会被拒绝。开启自动设置时间，校准后再刷新设备列表。

检查首次连接时，先完全退出手机应用再打开，登录后只点一次「连接」。等桌面出现，断开再连接。若首次连接超时而重试成功，先确认被控端也已更新。被控端的等待规则见[核心会话说明](../../core/README.md#linux-桌面会话)。

可在本机调试时验证服务中断。连接成功后暂停控制服务，确认手机仍能操作桌面。在 Linux 关闭远控，手机应退出远控画面。Linux 应提示「本机已关闭远控」，并保留刷新按钮。服务恢复后，两端按上述顺序刷新，手机上的 Linux 主机应显示「仅主控」，没有「连接」按钮。

如果对端突然断网，持续约 30 秒收不到任何数据后，会话会自动结束。仅把手机切到后台时，只要双方仍能交换心跳，就可以保持会话。

## 单机调试

在 Linux 上用临时目录运行仅监听回环地址的控制服务端。以下配置允许本机注册，限本地联调使用。

```sh
run_dir="$(mktemp -d)"
printf '{"listen_addr":"127.0.0.1:19365","database":{"driver":"sqlite","path":"%s/demo.db"},"auth":{"allow_registration":true},"admin":{"runtime_dir":"%s/admin"},"relays":[]}' \
  "$run_dir" "$run_dir" > "$run_dir/server.json"
adb reverse tcp:19365 tcp:19365
go run ./cmd/lighthop-server serve --config "$run_dir/server.json"
```

两端均填写 `http://127.0.0.1:19365`，显式允许 HTTP 后使用临时账号。端口映射只用于访问控制服务端，设备之间仍需要 UDP 互通或配置[中继](deploy-relay.md)。如果模拟器能登录却连接超时，先确认模拟器已接入虚拟网络，再重试。结束后按 Ctrl+C 停止服务，用 `adb reverse --remove tcp:19365` 撤销端口映射。
