# AGENTS.md

**Lighthop** 是兼顾高画质与超低延迟的跨平台远程桌面与串流工具（客户端底层核心 C++、控制服务端与独立中继节点 Go、跨平台前端界面纯 TSX NSH）。改动系统边界或新增模块前先读 [docs/architecture.md](docs/architecture.md)；编写文档遵循 [docs/AGENTS.md](docs/AGENTS.md)。

## Repository layout

```text
docs/                 当前状态文档与规范（见 docs/AGENTS.md）
.agents/notes/        架构决策记录与原因（见 .agents/notes/README.md）
scripts/governance/   文档、笔记、链接、边界与许可证治理脚本
protocol/             外层线协议契约与共享测试向量
core/                 C++20 核心与纯 C ABI v1
app/                  纯 TSX NSH 桌面控制面
mobile/               iOS/Android 主控专用薄宿主
internal/ cmd/        Go 控制服务端与中继源码及入口
deploy/               Server/Relay 容器镜像与 Compose 模板
.kiln/                Kiln 治理、三端 CI、发版与自动合并配置
```

## Commands

开发环境与命令见 [docs/development.md](docs/development.md)。

## Before designing a change

- **先查决策记忆。** 动手前执行 `rg -l -i "<模块或概念>" .agents/notes/{implemented,rejected,proposed} | xargs head -n 3` 并阅读命中笔记；没有足以推翻原理由的新证据，不要重提已否决方案（[笔记规范](.agents/notes/README.md)）。
- **只 Mock 外部边界**（网络、时钟、外部服务）。通过真实入口（编译产物、服务端或 CLI）验证行为，不对着手工拼装的假对象断言。

## Conventions

- **一处事实一个归属。** 每条规则只在归属文档写一次，其他地方用相对链接引用（[分层标准](docs/AGENTS.md)）。
- **文档写现状，笔记写原因。** `docs/` 只描述系统当前运转方式；决策理由与被放弃方案写入 [Agent Notes](.agents/notes/README.md)，不写进 `docs/` 或代码注释。
- **默认不写注释。** 晦涩代码优先通过调整命名、函数或类型消除；把警告类注释编码为类型、测试或门禁；模块契约归 `docs/`，决策理由归 `.agents/notes/`。仅保留外部平台/协议怪癖、公开 API 文档注释、带说明的 linter/formatter 指令、许可证头以及指向笔记或 issue 的单行链接。
- **用工程常用术语，拒绝字面硬译。** 代码符号、命令行参数与错误码保持原文；中文叙述用工程师日常表达（如 `fixture` → 测试数据/预设环境，不译“夹具”；`artifact` → 产物，不译“工件”）。
- **回复先说结论。** 给人的答复先用 1–3 句平白的话讲清改了什么、什么条件下影响谁、下一步或待确认事项；文件路径、命令和原始输出放后面。
- **只为非平凡决策写笔记。** 新增能力、模块、依赖、公开接口、协议或持久化格式、流程规则或在真实替代方案间取舍时，在同一改动中新增或更新笔记；拼写修正与局部改动豁免（[判定阈值](.agents/notes/README.md)）。
- **控制面与盲中继解耦。** 控制服务端（`Server`）与中继节点（`Relay`）独立部署；优先 P2P 直连，中继仅盲转发端到端加密密文，不解密会话载荷（[架构笔记](.agents/notes/implemented/architecture/2026-12-23-decoupled-control-plane-and-blind-e2ee-relay.md)）。
- **变更面与评审面一致。** 搬迁、重命名和纯格式化与行为改动分提交或分 PR 落地。
- **共享状态单一归属，扩展走显式接口。** 不新增模块级全局单例或隐式“当前活跃”状态；新能力通过显式注册点或接口接入。
- **已发布协议与持久化格式只追加。** 新增版本与相邻迁移，不原地修改已发布的线协议、schema 或测试数据。
- **遵守许可证约束。** 本仓库以 `MITNC-1.0` 发布（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`，见 [LICENSE](LICENSE)）。

## Before finishing a change

- 运行覆盖本次改动回归的最窄检查，以及治理脚本（见 [docs/development.md](docs/development.md)）。
- 每条新增或修改的门禁或测试都做反向验证：先构造违规确认报错，再恢复通过。
- 行为、目录结构或架构变更时，在同一改动中同步更新 [README.md](README.md)、`docs/` 和对应 Agent Note。

## Editing these instructions

`CLAUDE.md` 通过 `@AGENTS.md` 引用本文件，修改规则统一编辑 `AGENTS.md`。每条规则控制在 1–3 行并链接归属文档；超出字数预算时先外迁细节、再精简，最后才在 PR 中附理由调整 [doc-budgets.manifest.json](scripts/governance/doc-budgets.manifest.json)。
