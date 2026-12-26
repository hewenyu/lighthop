# Agent Note: Mechanical boundary and license gates with multi-OS CI over manual review

Status: implemented

## Problem

Lighthop 在同一仓内并行维护 Go 控制服务端、Go 独立中继节点、C++20 客户端核心与纯 TSX NSH 界面，且以 `MITNC-1.0` 发布。若依赖人工评审维护架构隔离（`Server` 与 `Relay` 双向隔离、`Wire` 不反向依赖业务服务、零业务 Rust）与许可证合规（自有文件统一 `LicenseRef-MITNC-1.0`、第三方依赖仅限宽松 SPDX 协议），隐藏跨包引用、未经登记依赖、copyleft 协议与跨平台编译告警会悄然进入主干。

## Decision

仓库以零外部依赖的 [verify-boundaries.mjs](../../../../scripts/governance/verify-boundaries.mjs)、配套回归测试 [verify-boundaries.test.mjs](../../../../scripts/governance/verify-boundaries.test.mjs) 以及三平台 CI [.github/workflows/ci.yml](../../../../.github/workflows/ci.yml) 执行机械门禁：

- **Go 模块与双向隔离**：强制单一根 `go.mod`（禁止嵌套 `go.mod` 与 `go.work`），用 `go list -mod=readonly -deps -test` 校验 `Server` 与 `Relay` 双向隔离、`Relay` 禁用 `database/sql` / SQL 驱动 / `argon2`，且 `internal/wire` 不依赖业务服务。
- **零业务 Rust 与 NSH 清单约束**：拦截任意 `.rs`、`Cargo.toml`、`Cargo.lock`，并扫描全仓 `nsh.json` 禁止 `rust`、`root` 与 `license` 字段。
- **自有与第三方许可证台账**：根 `LICENSE` 必须仅有一行精确的 `SPDX-License-Identifier: LicenseRef-MITNC-1.0`；非 `third_party/` 的 `package.json` 须声明该标识。所有 Go、npm、CMake（`FetchContent_Declare` / `ExternalProject_Add`）与 `third_party/<name>/` 依赖均登记于 [dependency-licenses.json](../../../../scripts/governance/dependency-licenses.json)，经严格 SPDX 表达式解析、copyleft 黑名单（`GPL`/`AGPL`/`LGPL`/`SSPL`/`MPL`）与 `allowed_spdx` 白名单校验；JS 锁文件仅接受标准 JSON `package-lock.json` 并拦截相关符号链接。
- **三平台 CI 与基线门禁**：[.github/workflows/ci.yml](../../../../.github/workflows/ci.yml) 在 `ubuntu-latest`、`macos-latest`、`windows-latest` 全量运行治理门禁、门禁自测、Go、C++20、NSH 与桌面端到端验证；基线比对（文档预算与冻结笔记）位于 [.github/workflows/governance.yml](../../../../.github/workflows/governance.yml)。

## Alternatives considered

- **仅依赖人工评审清单。** Rejected: 跨语言依赖泄漏与锁文件篡改难以肉眼发现。
- **引入重型第三方许可证扫描平台或工具链。** Rejected: 增加三平台 CI 环境复杂度与自身依赖面。
- **拆分多个子 `go.mod`。** Rejected: 多模块仓引入 `replace` / `go.work` 漂移与绕过风险。
- **零依赖手写 YAML 解析兼容 `pnpm-lock.yaml`。** Rejected: 手写 YAML 解析易留绕过面；标准 JSON `package-lock.json` 由 `JSON.parse` 无歧义解析。
- **仅在 Linux 单平台跑 CI。** Rejected: 无法发现 MSVC、Clang、多配置生成器及原生平台 API 差异。

## Consequences

- 所有治理脚本及 `verify-boundaries.test.mjs` 均已接入日常验证与三平台 CI，覆盖正向与各类绕过/误杀负向用例。
- CI 中 NSH CLI 固定为 `v0.6.1`，升级时需同步更新 `docs/development.md`、构建脚本与 `.github/workflows/ci.yml`。
- 新增外部依赖前必须先核查 SPDX 协议并登记至 [dependency-licenses.json](../../../../scripts/governance/dependency-licenses.json)。
