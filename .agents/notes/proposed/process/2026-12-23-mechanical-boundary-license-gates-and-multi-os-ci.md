# Agent Note: Mechanical boundary and license gates with multi-OS CI over manual review

Status: proposed

## Problem

Lighthop 在同一仓内并行维护 Go 控制服务端、Go 独立中继节点、C++20 客户端核心与纯 TSX NSH 界面，且以 `MITNC-1.0` 发布。若架构边界（`Server` 与 `Relay` 双向隔离、`Wire` 不反向依赖业务服务、前端零业务 Rust）和许可证边界（自有文件统一 `LicenseRef-MITNC-1.0`、第三方依赖仅限宽松 SPDX 协议）只靠人工代码评审维护，随着多语言代码和 AI 协作提交增长，隐藏的跨包引用、未经登记的锁文件或 CMake 外部拉取、copyleft 传染依赖以及平台专属编译告警都会悄然进入主干。

## Proposal

用零外部依赖的自动化脚本 [verify-boundaries.mjs](../../../../scripts/governance/verify-boundaries.mjs)、配套回归单测 [verify-boundaries.test.mjs](../../../../scripts/governance/verify-boundaries.test.mjs) 以及三平台 CI 工作流 [.github/workflows/ci.yml](../../../../.github/workflows/ci.yml) 将核心边界转为机械门禁：

- **Go 模块与双向依赖隔离**：强制全仓仅保留单一根 `go.mod`（禁止嵌套 `go.mod` 与 `go.work`），解析并校验主模块路径为 `github.com/hewenyu/lighthop`，再以解析结果调用 `go list -mod=readonly -deps -test` 校验 `Server`、`Relay` 双向互不引用且 `internal/wire` 不依赖二者。
- **零业务 Rust 与 NSH 清单约束**：拦截任意 `.rs`、`Cargo.toml`、`Cargo.lock`，并扫描全仓所有 `nsh.json`（含 `third_party/`，文件名大小写不敏感），禁止 `rust`、`root` 与会触发构建警告的 `license` 字段。
- **自有与第三方许可证台账**：根 `LICENSE` 必须存在且仅有唯一一行精确的 `SPDX-License-Identifier: LicenseRef-MITNC-1.0`；非 `third_party/` 的 `package.json` 必须声明 `LicenseRef-MITNC-1.0`。所有 Go、npm/pnpm、CMake（剥离注释后扫描 `FetchContent_Declare` / `ExternalProject_Add`）与 `third_party/<name>/` 依赖（禁止 `third_party/` 根目录下放裸源码文件）必须在 [dependency-licenses.json](../../../../scripts/governance/dependency-licenses.json) 以精确 `ecosystem` 登记，经严格 SPDX 表达式语法解析、copyleft 黑名单（`GPL`/`AGPL`/`LGPL`/`SSPL`/`MPL`）与台账 `allowed_spdx` 白名单校验。含依赖的 `package.json` 必须配有 `package-lock.json` 或 `pnpm-lock.yaml`（禁止 `yarn.lock`/`bun.lock`/`bun.lockb`），锁文件自带的 `license`/`licenses` 须与台账一致。
- **三平台 CI 与门禁拆分**：[.github/workflows/ci.yml](../../../../.github/workflows/ci.yml) 在 `ubuntu-latest`、`macos-latest`、`windows-latest` 全量运行治理脚本、门禁自测、Go 构建测试、C++20 CMake/CTest 与 NSH 检查测试构建；需要比较基线的文档预算与笔记冻结检查独立放在 [.github/workflows/governance.yml](../../../../.github/workflows/governance.yml)。

## Alternatives considered

- **仅依靠代码评审清单与文档约束。** Rejected: 跨语言依赖泄漏、锁文件字段篡改与平台编译差异难以肉眼发现，随贡献者和 Agent 并发增加必然退化。
- **引入重型第三方许可证扫描平台（如 FOSSA、REUSE、cargo-deny 或专用 npm 工具链）。** Rejected: 在仓库初始化阶段引入额外工具链或外部服务会增加三平台 CI 环境复杂度与自身依赖面；零依赖 Node 脚本可读可测，且直接覆盖仓库特有的 Go 双向隔离与零 Rust 规则。
- **仅为 `Server`、`Relay`、`Wire` 拆分多个子 `go.mod` 靠模块边界隔离。** Rejected: 多模块仓需要 `replace` 或 `go.work` 联调，反而增加本地版本漂移与误用 `go.work` 绕过隔离的风险；单一根 `go.mod` 配合 `go list -deps -test` 门禁更简洁且无替换配置负担。
- **只在 Linux 单平台运行 CI。** Rejected: C++20 编译器（MSVC 与 Clang/GCC）、Windows 多配置 CMake 生成器与 NSH CLI 在不同操作系统上存在真实行为差异，单平台 CI 会漏掉跨平台回归。

## Acceptance criteria

- `node scripts/governance/verify-boundaries.mjs` 与 `node --test scripts/governance/verify-boundaries.test.mjs` 全部通过，覆盖全部正向与绕过/误杀负向用例。
- `verify-doc-budgets.mjs`、`verify-agent-notes.mjs` 与 `verify-md-links.mjs` 在当前分支与 `--base origin/main` 下零错误通过。
- [.github/workflows/ci.yml](../../../../.github/workflows/ci.yml) 在 `ubuntu-latest`、`macos-latest`、`windows-latest` 均包含门禁脚本、门禁自测、Go、C++20 与 NSH 全套步骤。

## Risks

- `pnpm-lock.yaml` 与 CMake 的轻量正则/状态机解析器覆盖主流格式，但若未来引入极端语法（如复杂 YAML 锚点或动态变量拼装的 `FetchContent_Declare`），需随实际依赖接入同步扩展解析与测试。
- CI 中 NSH CLI 固定下载 `v0.6.1`，升级 NSH 版本时需同步更新 `docs/development.md` 与 `.github/workflows/ci.yml`，避免本地与 CI 工具版本漂移。
