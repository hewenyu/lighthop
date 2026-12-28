# 开发环境与常用命令

本文档列出 Lighthop 各语言组件的环境前置依赖与标准命令。组件边界见 [architecture.md](architecture.md)，模块契约见各模块 README。

## 前置依赖

| 组件 | 工具与版本 |
|---|---|
| Go 控制服务端与中继 | Go `1.27.3`（`go.mod` 声明 `go 1.27.0`，全仓支持 `CGO_ENABLED=0` 纯 Go 构建）；PostgreSQL `16`（`initdb`/`pg_ctl` 或设置 `LIGHTHOP_TEST_PG_DSN`，用于运行真实双驱动集成测试） |
| C++20 客户端核心 | CMake `3.22+`、支持 C11 与 C++20 的 C/C++ 编译器；兼容 Unix Makefiles 与 Windows Visual Studio 多配置生成器，不依赖 `ninja` 或 `pkg-config` |
| NSH 桌面控制面 | Node.js `22+`（CI 使用 `24` 运行治理脚本）；NSH CLI `v0.6.1` |
| Linux 桌面 | Bash 5.1+、OpenSSL、X11、XTest、Xfixes、OpenH264、libyuv 开发包与 GTK 4、WebKitGTK 6.0 运行库，见[构建指南](cookbook/linux-android.md) |
| Android 主控 | JDK 17+、Android SDK 平台 35、Build Tools 35+、NDK r27c、`zip` 和 `unzip` |

NSH 安装（优先使用仓库内 SHA-256 固定校验的 `scripts/install-nsh.sh` / `scripts/install-nsh.ps1`）：

```sh
# macOS / Linux
bash scripts/install-nsh.sh
```

```powershell
# Windows PowerShell
pwsh -NoProfile -File scripts/install-nsh.ps1
```

默认安装至 `$HOME/.local/nsh`（Unix）或 `$HOME\.local\nsh`（Windows），可通过首参或 `NSH_INSTALL_DIR` 覆盖。`scripts/launch-linux.sh` 未设置运行时目录时回退至 `${HOME}/.cache/lighthop/runtime`。

## 治理脚本

```sh
node scripts/governance/verify-doc-budgets.mjs --list
node scripts/governance/verify-doc-budgets.mjs
node scripts/governance/verify-agent-notes.mjs --warn-words 900
node scripts/governance/verify-md-links.mjs
node scripts/governance/verify-governance-tree.mjs --append-only internal/server/store/migrations --base main
node scripts/governance/verify-diff-hygiene.mjs --base main
node scripts/governance/verify-boundaries.mjs
node --test scripts/governance/verify-boundaries.test.mjs
```

- `verify-doc-budgets.mjs`：按 [doc-budgets.manifest.json](../scripts/governance/doc-budgets.manifest.json) 校验常驻文档字数上限；`--list` 打印用量与占比，`--base origin/main` 阻止无理由抬高上限。
- `verify-agent-notes.mjs`：校验 `.agents/notes/` 的路径、标题与格式；`--base origin/main` 冻结 `archived/` 与 `rejected/` 笔记，`--warn-words 900` 检查超长笔记。
- `verify-md-links.mjs`：校验仓内 Markdown 相对链接与锚点。
- `verify-governance-tree.mjs`：校验治理目录约束、只追加迁移目录（`internal/server/store/migrations`）与变更面一致性（支持 `--check-change-face` 及 `DEP_FILES` 笔记耦合 `core/CMakeLists.txt`、`core/cmake/dependencies.cmake`）。
- `verify-diff-hygiene.mjs`：基于比较基线检查改动文件的注释与卫生问题。
- `verify-boundaries.mjs`：校验单一根 `go.mod`（Server / Relay / Wire 依赖隔离及 Relay 禁止依赖 `database/sql` / SQL 驱动 / `argon2`）、零业务 Rust（含全仓 `nsh.json`）、自有许可证（`LicenseRef-MITNC-1.0`）及第三方依赖白名单 [dependency-licenses.json](../scripts/governance/dependency-licenses.json)（覆盖 `go.mod`、npm 依赖台账、`FetchContent` 与 `find_package(OpenSSL)` / `find_library` / `pkg_check_modules`，拒绝非 `package-lock.json` 锁文件及越界符号链接）。回归测试位于 `scripts/governance/verify-boundaries.test.mjs`，取舍见[门禁与多平台 CI 决策笔记](../.agents/notes/implemented/process/2026-12-23-mechanical-boundary-license-gates-and-multi-os-ci.md)。

上述治理脚本均支持 `--root <dir>`（或清单路径）与 `--help`，退出码 `0` 通过、`1` 违规、`2` 用法或环境错误。

## Go

```sh
CGO_ENABLED=0 go build ./...
go test -race -count=1 -v ./...
go run ./cmd/lighthop-server --version
go run ./cmd/lighthop-server --validate-config
go run ./cmd/lighthop-server serve --config server.json
go run ./cmd/lighthop-server user list --config server.json
go run ./cmd/lighthop-server ticket-pubkey --config server.json
go run ./cmd/lighthop-relay --version
go run ./cmd/lighthop-relay --validate-config
```

`--config <path>` 传入 JSON 配置文件，`--validate-config` 校验默认配置或指定文件后退出。`cmd/lighthop-server` 与 `cmd/lighthop-relay` 为独立入口，互不依赖；控制服务端存储、鉴权与账号管理 CLI 契约见 [internal/server/README.md](../internal/server/README.md)。Go 测试默认同时实跑真实 SQLite 与真实 PostgreSQL：设置 `LIGHTHOP_TEST_PG_DSN` 时直接使用外部实例并以独立随机 `SCHEMA` 隔离；未设置时由 `internal/server/pgtest` 查找本机 `initdb`/`pg_ctl` 拉起临时 PostgreSQL 集群，缺失时直接报错，不跳过用例。跨语言协议向量由 `internal/wire` 读取 [protocol/wire-v1-vectors.json](../protocol/wire-v1-vectors.json)。

## C++20 核心

```sh
cmake -S core -B build/core -DCMAKE_BUILD_TYPE=Release
cmake --build build/core --config Release
ctest --test-dir build/core -C Release --output-on-failure --no-tests=error --timeout 120
```

Windows 多配置生成器下 `--config Release` 与 `-C Release` 选择 Release 配置；可通过 `LIGHTHOP_CORE_VERSION` 注入核心版本号（默认 `"0.1.0"`），调试并发或内存问题时可在 Linux/macOS 以 `-DCMAKE_BUILD_TYPE=Debug` 叠加 `-fsanitize=address,undefined` 或 `-fsanitize=thread`（`ASan+UBSan` / `TSan`）运行 CTest。CMake 经 `core/cmake/dependencies.cmake` 通过 `FetchContent` 拉取并校验 `libsodium-1.0.23` 与 `opus-1.6.1` 静态依赖（`OPUS_DISABLE_INTRINSICS` 仅在 `if(IOS OR ANDROID)` 启用）；`wire_test` 经 CTest 参数读取 `protocol/wire-v1-vectors.json`。NSH 安装与嵌入归档、Android cmdline-tools、Windows PostgreSQL 的下载校验统一通过固定 SHA-256 的安装脚本（如 `scripts/install-nsh.sh` / `scripts/install-nsh.ps1`）执行。

## 纯 TSX NSH 界面与桌面 IPC 端到端验证

```sh
cd app
nsh --version
nsh check
nsh test
nsh build
```

`nsh check` 执行 TypeScript 静态类型检查，`nsh test` 运行 `*.test.tsx` 无头测试，`nsh build` 将字节码产物输出到 `app/.nsh/out/`（`.nsh/` 被 `.gitignore` 忽略）。

跨进程桌面 IPC 端到端验证（拉起编译出的 `lighthop_ipc_daemon`、校验端点文件权限与负向鉴权探测，再驱动纯 TSX NSH 连接真实本机核心）：

```sh
node scripts/verify-desktop-ipc-e2e.mjs
node scripts/verify-desktop-full-e2e.mjs --self-test-canary
node scripts/verify-desktop-full-e2e.mjs --require-postgres
node scripts/verify-desktop-full-e2e.mjs --long-private-relay
```

`--long-private-relay` 单独运行 Linux CI 中的私有中继测试。两组客户端分别预绑定 UDP 和 WebSocket 中继，保持直连 125 秒，确认空闲绑定已回收且中继业务流量为零，再切断直连。测试检查两端报告的路径、双向剪贴板传输和中继验票结果。

## Linux X11 桌面

```sh
bash scripts/build-linux.sh
cmake --build build/core --parallel
ctest --test-dir build/core -C Release --output-on-failure --no-tests=error --timeout 120
bash scripts/verify-linux-package.sh
bash scripts/verify-linux-desktop.sh --require-postgres
```

`build-linux.sh` 打开 `LIGHTHOP_ENABLE_X11` 并构建完整桌面包。两项脚本验证依赖 `xvfb xauth xdotool x11-utils x11-xserver-utils imagemagick`。前者从压缩包启动窗口，检查核心存活与退出清理。后者在两个隔离的 X 服务器上运行全链路测试，依次暂停被控端和主控端进程，检查连接超时后主机能否恢复可用，再验证直连、UDP 中继与 WSS 中继的画面和键鼠事件。

## Windows 桌面

```powershell
pwsh -NoProfile -File scripts/build-windows.ps1
pwsh -NoProfile -File scripts/verify-windows-package.ps1
```

`build-windows.ps1` 构建 C++20 核心、`Lighthop.exe` 原生启动器与 NSH Windows 桌面包并归档为 `build/windows/Lighthop.zip`。`verify-windows-package.ps1` 从压缩包启动桌面端，校验本机回环 IPC 响应、跨 30 秒超时保活以及退出后的临时目录清理。

## macOS 桌面

```sh
bash scripts/build-macos.sh
bash scripts/verify-macos-package.sh
```

`build-macos.sh` 以 `14.0` 部署目标构建 C++20 核心、Mach-O 启动器与 NSH `Lighthop.app`，写入 `Info.plist` 元数据与隐私权限说明，校验并修复动态库依赖，启用 Hardened Runtime 签名并制作带 `/Applications` 快捷方式的 `build/macos/Lighthop.dmg`。PR 与本地默认走无证书 `adhoc` 模式；`v*` tag 发布由 Kiln `macos-release` 环境注入临时 `$KILN_KEYCHAIN`（`MACOS_SIGN_MODE=developer-id`），对 `.app` 与 `.dmg` 依次完成 Developer ID 签名、Apple `notarytool` 公证与 `stapler` 装订。`verify-macos-package.sh`（支持 `--require-notarized`）校验签名、公证、Gatekeeper（`spctl`）、动态库与 `0600` 回环 IPC 跨 30 秒保活。

## 移动端主控专用薄宿主

```sh
bash scripts/verify-android-network.sh
bash scripts/build-mobile-android.sh
ANDROID_ABI=x86_64 bash scripts/build-mobile-android.sh
bash scripts/build-mobile-ios.sh
node scripts/verify-mobile-isolation.mjs \
  --self-test build/core/liblighthop_core.a \
  --lib build/mobile-android/cmake-arm64-v8a/core/liblighthop_core.a \
  --lib build/mobile-android/cmake-arm64-v8a/liblighthop_jni.so
```

`verify-mobile-isolation.mjs` 使用 `nm --defined-only` 校验导出符号并拒绝 `RECORD_AUDIO`/`NSMicrophoneUsageDescription` 等采集权限与符号；详见 [mobile/README.md](../mobile/README.md)。

## 容器镜像构建与校验

```sh
docker build -f deploy/Dockerfile --build-arg VERSION=v0.1.0 -t lighthop:local .
docker run --rm lighthop:local server --version
docker run --rm lighthop:local relay --version
docker run --rm lighthop:local server --validate-config
docker run --rm lighthop:local relay --validate-config
```

`deploy/Dockerfile` 采用多阶段构建、`CGO_ENABLED=0` 静态编译与 `gcr.io/distroless/static-debian12:nonroot`（`65532:65532`）运行镜像，内置纯标准库入口 `deploy/entrypoint` 按 `server` / `relay` 首参 `syscall.Exec` 启动单一服务并提供 `healthcheck`。OCI 布局结构门禁 `go run ./deploy/verify-oci <oci-dir> <arch>` 校验目标架构、非 root 用户、CA 证书、`0700` 目录权限及零配置/密钥/数据库泄漏。

## CI

[.kiln/workflows/ci.yml](../.kiln/workflows/ci.yml) 在 Kiln 的 `linux/amd64`、`darwin/arm64`、`windows/amd64`（声明式 `msvc: x64`）Runner 上运行 Go 构建与双库测试、C++20 CMake 构建与 CTest（含 `-DLIGHTHOP_CONTROLLER_ONLY=ON`）、NSH 静态检查/无头测试/字节码构建、`verify-desktop-ipc-e2e.mjs`、`verify-desktop-full-e2e.mjs`、Linux/Windows/macOS 桌面打包验证以及 Android APK 与 iOS Simulator `.app` 符号隔离门禁；[.kiln/workflows/governance.yml](../.kiln/workflows/governance.yml) 执行基于变更基线的治理门禁；[.kiln/workflows/release.yml](../.kiln/workflows/release.yml) 在 PR 上校验各平台无证书打包（含 Android Debug APK），在合入 `main` 自动打 `v*` tag 后分别经 `macos-release` 完成 macOS 正式签名/公证 DMG、经独立 `android-apk` 任务（`cache: false`、`android-release` 环境）完成 Android PKCS12 v2/v3 正式签名与证书 SHA-256 校验，并由 `publish` 统一发布含多平台 `lighthop-server`/`lighthop-relay` 二进制、正式签名 `lighthop-android-arm64.apk` 与 `Lighthop-macos-arm64.dmg` 在内的 GitHub Release；[.kiln/workflows/docker.yml](../.kiln/workflows/docker.yml) 使用 Kiln 原生 `buildkit: true` 在 `linux/arm64` 与 `linux/amd64` Runner 上构建并校验 OCI 布局，PR 阶段仅构建验证不推送，正式 `v*` tag 通过 `docker-release` 环境合并多架构 index 并发布至 `docker.io/${{ vars.DOCKERHUB_NAMESPACE }}/lighthop`（`latest` 仅随最新稳定版本更新，预发布版本不覆盖 `latest`）；自动合并与打 tag 规则位于 [.kiln/merge.yml](../.kiln/merge.yml)。
