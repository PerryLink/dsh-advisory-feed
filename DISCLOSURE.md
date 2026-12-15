# Disclosure & Editorial Policy — `dsh-advisory-feed`

> 本文件是 **dsh-advisory-feed 自己的编辑与披露纪律**，不是 DeepSeek Harness（DSH）官方政策，也不代表 DeepSeek / deepseek-ai 的立场。它约束本 feed 如何选择来源、如何写摘要、何时/如何公开未修复问题，以及如何更正与撤回。

## 1. 责任边界（先看这一节）

| 我们做 | 我们不做 |
|---|---|
| 汇总公开可核验的 NVD / GHSA / OSV / DSH Discussions / DSH release 与 lockfile 证据 | 不认证任何包/版本「安全」「可放心安装」；**不写「安全」结论** |
| 每条带公开 URL、发现日期、核验/披露状态、受影响/修复版本、严重度/CVSS（来自来源） | 不伪造/不编造漏洞、CVE/GHSA/OSV 编号、日期、CVSS、CWE、修复版本或作者回应 |
| 给出 `recall_advice`、`replacement`、`yank_available`（仅建议，不执行） | 不执行 yank、下架、删除、推送，也不冒充官方公告/扫描器/安全认证 |
| 记录发布复核（release notes / repository advisories / lockfile / runtime）与变更 diff | 不发布未修复 exploit 代码、PoC 步骤、复现脚本或可直接执行的 payload |
| 保留作者回应窗口与 90 天协调披露纪律 | 不把「未发现公告」写成「没有漏洞」或「已修复」 |

**核心口径：** 缺省条目、`not-matched`、`fixed_version: null`、`pass` 的检查、`0 plugin-specific CVE`、`release notes 未提到安全修复`——**都不是安全结论**。它们只描述「在本次公开来源快照中未观察到什么」。

## 2. 来源与收录规则

1. **只收有公开来源、可核验的条目。** 每条至少 1 个公开 `https://` URL；`build.mjs` 与测试会回查 `raw/` 或规范 URL。
2. **权威来源优先：** NVD、GitHub-reviewed GHSA、OSV、DSH 官方 release/tag（`deepseek-ai/deepseek-harness`）。公开 DSH Discussions 只作为社区报告来源，核验级别用 `community-*` 标注，不冒充权威公告。
3. **不伪造、不编造：** 没有 CVE/GHSA/OSV 就不写编号；来源没给 fixed 就写 `null`；来源没给 CVSS 就写 `unscored` / `cvss: null`；不把「未匹配」推成「已修复」。
4. **范围诚实：** `scope` 区分 `plugin` / `plugin_runtime` / `plugin_ecosystem` / `bundled_package` / `host` / `dependency` / `runtime_dependency`；只有前三者 `plugin_level: true`。相邻的 host、bundled、dependency、runtime 数据一律 `plugin_level: false`，不包装成「插件 CVE」。
5. **不收录传闻/未公开数据：** 不访问私有仓库、私有 Discussions、凭据、用户会话；不做 0-day 追踪；不把私信内容写入 feed。
6. **最小化敏感内容：** `raw/discussions.json` 只保存元数据（标题、URL、时间、分类、作者、评论数/最后评论时间），**不落盘正文**；`raw/nvd.json`、`raw/ghsa.json`、`raw/osv.json` 只保存公开 advisory 记录；`raw/releases.json` 只保存公开 release 元数据、tag lockfile 摘要与公开 Electron release 元数据。部分公开 NVD/GHSA 记录本身可能引用 PoC；feed 的 `sources`、摘要与报告不展示/不复制/不链接这些材料。

## 3. 90 天协调披露 + 作者回应窗口（本 feed 对新增未修复问题的政策）

| 阶段 | 时限 | 动作 |
|---|---|---|
| **T0 私密通知** | 第 0 天 | 通过作者/维护者的公开联系渠道或私密渠道（若存在）提交最小化报告；**不**公开 exploit、PoC 或可复现步骤；不写入 feed 公共字段。 |
| **作者回应窗口** | **7 天** | 等待作者/维护者确认收到并给出初步计划；第 7 天若无回应，做一次礼貌跟进并记录；仍无回应则评估风险并升级（通知目录/分发方/维护者）。 |
| **协调期 / 修复期** | 最长 **90 天**（自 T0 起） | 与作者协调修复与公告；期间不公开未修复 exploit 细节；本 feed 只在公开来源已存在，或协调期结束/修复发布后写入条目。 |
| **90 天到期** | 第 90 天 | 若已修复或已有公开公告：录入并引用来源；若仍未修复：**只**公开最小化的「受影响/风险/缓解」公告，**继续不公开 exploit/PoC/步骤**，直到修复或双方同意更晚披露。 |
| **提前披露** | — | 若作者主动公开/发布修复，或公开来源已存在（如 NVD/GHSA/Discussions 已被公开），可按公开来源复核后录入；仍不复制 exploit 细节。 |

**当前现实约束（2026-12-15 实测）：** `deepseek-ai/deepseek-harness` 无 `SECURITY.md`、GitHub private vulnerability reporting 关闭；公开 Discussions 是已观察到的上报渠道。本 feed 对「新增未修复问题」尚无上游私密渠道；在建立私密入口前，**不鼓励公开贴出未修复 exploit 细节**。对已在 NVD/GHSA/Discussions 公开的条目（如本快照的 36 条），本 feed 视为已进入公开域，只做汇总与去 exploit 化摘要，不重新计时 90 天，也不复制 PoC。

**作者回应权：** 涉及未修复/争议问题的条目，发布时保留作者/维护者回应（若有）与时间线；`vendor_response` 枚举区分 `fix-referenced` / `no-response-reported` / `no-response-recorded` / `contacted-response-unknown` / `unknown`。若作者提供更正证据，按 §5 处理。

## 4. 不发布未修复 exploit（硬规则）

- **不写、不链接、不转述：** PoC 代码、可直接执行的 payload、逐步利用步骤、复现脚本、PoC 仓库/gist、绕过/提权操作序列。
- **只写：** 影响面、受影响版本/区间、修复版本/缓解建议、核验状态、公开来源。`recall_advice` 只给防御性建议（升级前确认上游修复、隔离、最小权限、避免不可信输入、禁用危险调试开关等）。
- **raw 快照：** Discussions 只存元数据；NVD/GHSA/OSV 为公开 advisory 记录；不额外抓取或保存 exploit 材料。
- **测试检查：** `tests/schema.test.mjs` 检查 advisory 文本不含代码块/危险片段/安全结论；`sources` 不含 PoC/exploit 链接；`tests/fetch-safety.test.mjs` 检查 raw Discussions 无正文、无 token。

## 5. 更正、撤回与作者回应

1. **触发：** GHSA withdrawn/修订、NVD 状态或 CVSS 变化、OSV 更新、Discussion 被编辑/删除、作者/维护者公开更正、lockfile/runtime 复核发现错误。
2. **流程：** 重跑 `node scripts/fetch.mjs` → `node scripts/build.mjs`（`--check` 会暴露差异）→ 人工复核 `data/curation.mjs` → 更正 `sources`/字段/`notes` → `node scripts/diff.mjs` 生成变更报告 → 更新 README/报告/测试 → 下一快照注明更正。
3. **优先删改：** 过度披露、错误归因或含 PoC 的内容优先删除/脱敏，而不是保留；必要时从 `advisories` 移除并在下一快照说明。
4. **不静默改史：** 历史报告与 git 历史保留；当前快照通过 `notes`、`verification_notes`、`disclosure_notes` 与 `reports/changes-*.md` 记录变化。
5. **作者回应：** 作者/维护者可通过公开 issue/PR 或 §6 渠道指出错误；本 feed 在 **7 天作者回应窗口**内确认，必要时在 90 天协调期内完成更正。

## 6. 发布复核（DSH releases / advisories / lockfile / runtime）

- 每次刷新会检查 `deepseek-ai/deepseek-harness` 的近期 Releases、仓库 published security advisories、指定 release tag 的 `package.json` 与 `pnpm-lock.yaml`，并把 Electron 版本映射到公开 Electron release 元数据（含内置 Node 版本）。
- `release_review` 记录：release notes 是否提及 CVE/GHSA/漏洞修复、仓库 advisories 是否非空、tag lockfile 解析到的 tracked 依赖版本、与已收录 advisory 区间的匹配、OSV 结果、runtime matrix 与 caveats。
- **限制：** 只覆盖声明的 tracked 包与已收录 advisory；不逐 commit 审计；不检查实际发布的 Desktop 二进制；缺失/失败会记录在 raw 与 limitations 中。**release notes 未提修复、仓库 advisories 为空、lockfile 未匹配某 advisory，均不构成安全结论。**
- 若仓库新发布 advisory 或出现未 triage 的 NVD DSH CVE，`build.mjs` 会**直接失败**，要求人工 triage 后再生成 feed。

## 7. 召回与替代（advisory-only）

- 在已复核的公开来源中未发现插件级自动 yank/召回机制；全部条目 `yank_available: false`。本 feed **不执行** yank、下架、删除或推送。
- `recall_advice` 是建议：升级到来源给出的修复版本（若给出）、在修复未明确时先确认上游修复、禁用/移除风险组件、避免把不可信插件/配置当可信代码等。
- `replacement` 仅在公开来源明确推荐替代包/实现时填写；没有就 `null`，不臆造。
- 官方可见的仅有 `RETIRED_BUNDLES` 与公开研究记录；DSH-DISC-14203 的 `submit → review → publish → recall` 提案指出 recall 目前是手动的。

## 8. 报告本仓库问题 / 联系

- 本仓库自身的问题（脚本、工作流、数据错误、敏感内容）请按 [`SECURITY.md`](SECURITY.md) 报告：优先 GitHub Private vulnerability reporting（若启用），否则开不含 exploit 细节的最小 issue 请求私密渠道。
- 作者回应窗口 **7 天**；协调披露 **90 天**；不要求、也不接受任何 token/凭据。
- 本 feed 不是漏洞上报渠道；涉及 DSH/插件的新问题请走各自作者/维护者渠道（若公开渠道缺失，见 SECURITY.md 的现实约束）。

---

*Effective: 2026-12-15 (snapshot 2026-12-15). 本政策为编辑纪律；变更记录见 git 历史。*
