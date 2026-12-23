# Agent Notes

Agent Note 记录影响本代码库的工程决策：为什么这么做以及放弃了哪些方案——这是代码和 `docs/` 无法承载的部分。`docs/` 说明系统当前如何运转，笔记说明系统为什么长成这样。

## 何时写笔记

仅在代码、测试和 `docs/` 无法说明长期理由时，在同一改动中新增或更新笔记：

| 需要写笔记 | 无需写笔记 |
|---|---|
| 新增能力、模块、依赖或公开接口 | 拼写修正、纯格式化、不改行为的重命名 |
| 数据格式、线协议或持久化格式变更 | 原因从 diff 一目了然的局部修 bug |
| 在真实替代方案间取舍，或否决一个有诱惑力的提案 | 局部文案或 UI 微调、常规依赖小版本升级 |
| 新增门禁、工作流或工程流程规则 | 按已有笔记的决策执行 |

更新已归属该决策的笔记即满足要求，不要为同一决策重复建笔记。一篇笔记只记录一个决策，不充当 PR 日志或任务清单：跨多 PR 落地的大方案保留在 `proposed/` 直到验收标准完成，每个已合并切片同步更新 `docs/`，最后一片合入时将笔记迁至 `implemented/`。

## 目录即索引

路径格式：`{lifecycle}/{class}/yyyy-mm-dd-kebab-topic.md`。日期为首次提出日期，迁移生命周期时不变。**禁止建立中央 `INDEX.md`**，避免并行分支冲突。设计前先检索活跃笔记的标题和状态：

```sh
rg -l -i "<模块或概念>" .agents/notes/{implemented,rejected,proposed} | xargs head -n 3
```

标题写明选定方案与被击败的方案，便于双向检索。

- `proposed/` — 实现前评审；可使用将来时。
- `implemented/` — 已落地；使用现在时；路径、名称或默认值变动时原地同步更新。
- `rejected/` — 已否决；仅在仍有防重提价值时保留。
- `archived/` — 冻结历史；禁止修改，不再作为当前依据。

| Class | 适用范围 |
|---|---|
| `feature` | 新增面向用户或调用方的能力 |
| `bug-fix` | 缺陷修复或事故复盘暴露的缺口 |
| `simplification` | 不增能力的代码或接口收敛 |
| `architecture` | 已交付源码的结构边界与技术选型 |
| `process` | 工具、门禁、工作流与协作规则 |
| `testing` | 测试设施与验证策略 |

## 格式要求

第 1 行 `# Agent Note: <title>`，第 2 行空行，第 3 行 `Status: proposed | implemented | rejected — <one-line reason>`，正文以 `## Problem` 开头。标题层级与 `Status:` 行必须用英文以供脚本校验，正文可用中文或英文。每篇笔记都必须包含非空的 `## Alternatives considered`。

- `proposed`：`Problem`、`Proposal`、`Alternatives considered`、`Acceptance criteria`、`Risks`
- `implemented`：`Problem`、`Decision`、`Alternatives considered`、`Consequences`
- `rejected`：冻结原提案，并在 `Status:` 行写明否决原因

## 状态流转

- `proposed` → `implemented`：移动文件，改为 `Status: implemented`，将 `Proposal` 改写为现在时的 `Decision`，把 `Acceptance criteria` 与 `Risks` 归并入 `Consequences`，删除计划措辞。
- `proposed` → `rejected`：移动文件并在 `Status:` 行补充原因，其余内容冻结。
- 推翻旧决策：新建笔记并互相用相对链接引用，不把旧笔记改成相反决策。
- `implemented` → `archived`：原样移动并在第 4 行添加 `Archived: yyyy-mm-dd`，此后冻结。

格式与冻结约束由 `node scripts/governance/verify-agent-notes.mjs` 强制校验。
