# DSH Plugin-Level CVE / Advisory / Recall Feed — v0.1 种子版

> **发布状态（2026-12-15）**：GitHub https://github.com/PerryLink/dsh-advisory-feed 已发布（tag v0.1.0）；npm https://www.npmjs.com/package/dsh-advisory-feed 尚未发布（首版 bootstrap 需要有效 npm token 或网页手动发布；OIDC 需包已存在）。本文中“未发布/未 push”是 MVP 定稿时的历史表述。


> **快照日期：2026-12-14**（UTC；抓取时间 `2026-12-14T15:15:50.829Z`）
> **定位：** DeepSeek Harness（DSH）**插件级** CVE / 安全公告 / 召回（recall）feed 的首版种子。
> **不是**官方 DSH 公告，**不是**安全认证，**不是**扫描器，**不是**目录，**不执行**任何 yank/删除动作。

本目录是「DSH 插件级 CVE/公告/召回 feed」的真实 MVP：带可复跑的抓取脚本、按公开来源核验的 `advisories.json`、查询 CLI、Markdown 报告、schema、测试与明确的方法学/披露纪律。

---

## 0. 一句话结论（必须如实说明的空白）

**截至 2026-12-14，在 NVD、GitHub Security Advisories、OSV 与 DSH Discussions 的公开来源中，没有找到任何第三方 DSH 插件专属的 CVE / GHSA / OSV 公告。** 因此：

- 本 feed 共 **33 条**已复核条目，全部带显式 `scope` 与 `plugin_level` 标记；
- **插件专属 CVE 数：0**；
- **插件机制级（plugin-level）条目：2 条**，均为 DSH Discussions 公开报告，无 CVE、无已公布修复版本：
  - `DSH-DISC-587`（插件信任边界：第三方 bundle 在 boot 期进入核心进程执行、安装无签名/来源校验）；
  - `DSH-DISC-9977`（cordis 动态插件 `node:vm` 沙箱逃逸，报告于 v0.2.1-alpha.5；报告人自述为已声明的设计限制）；
- 其余 31 条是**非插件级**（`plugin_level: false`）的相邻种子数据，均明确标注，防止把它们误读为「DSH 插件 CVE」：
  - **NVD 来源（15 条）**：14 条 DSH CVE（其中 `CVE-2026-82533` 归 `bundled_package`，其余 13 条归 `host`；`CVE-2026-82533` 另有 GitHub-reviewed 的官方包 GHSA `GHSA-8m2g-8cgm-3vcp`，`@deepseek-ai/dsh-client-connection` < 0.1.2-alpha.1）+ 1 条运行时 CVE `CVE-2026-111497`（Node.js/Brotli；DSH Desktop 0.2.1-rc.2 报告内嵌 Node 24.21.0，见 #10625）；
  - **DSH Discussions 来源的非插件级条目（3 条）**：`DSH-DISC-6004`（`bundled_package`，`@deepseek-ai/dsh-storage-json` 路径遍历）、`DSH-DISC-12376`（`bundled_package`，`@deepseek-ai/dsh-attachment-local` 精确锁 sharp 的供应链/可安装性问题）、`DSH-DISC-14801`（`host`，hardlink 沙箱逃逸）；
  - **依赖公告（13 条，OSV/GHSA）**：来自 DSH Discussions #10847、#15548、#12376 所报告的 pinned 依赖（undici 3 条、zod 1 条、`@modelcontextprotocol/client` 1 条、fflate 1 条、`@modelcontextprotocol/server` 3 条、tar 2 条、sharp 2 条）。

> **「未找到」不等于「不存在」**：OSV 只抽样了 23 个社区插件/生态包与 9 个官方包；GHSA 只做了 advisory-database 代码搜索与 28 条记录拉取；Discussions 只复核了 18 个线程的元数据。本 feed 是种子，不是完备数据库。

### 覆盖数字（2026-12-14 快照）

| 维度 | 数字 |
|---|---|
| 条目总数 | 33 |
| `plugin`（具体第三方插件） | 0 |
| `plugin_runtime` / `plugin_ecosystem`（插件机制级） | 1 / 1 |
| `bundled_package`（官方 `@deepseek-ai/*` 包） | 3 |
| `host`（DSH 宿主/运行时） | 14（13 条 NVD + `DSH-DISC-14801`） |
| `dependency`（第三方依赖） | 13 |
| `runtime_dependency`（内嵌运行时） | 1 |
| 严重度（critical / high / medium / low / unscored） | 3 / 12 / 13 / 2 / 3 |
| NVD 检索到的 DSH CVE 数 / 已收录 | 14 / 14 |
| OSV 社区包抽样：检查数 / 有公告数 | 23 / 0 |
| OSV 官方包抽样：检查数 / 有公告数 | 9 / 1（`GHSA-8m2g-8cgm-3vcp`） |
| GitHub-reviewed 的 DSH 包级 GHSA | 1（`GHSA-8m2g-8cgm-3vcp`） |
| 本轮复核的 Discussions 线程元数据 | 18 |
| 仓库 `SECURITY.md` / GitHub 私密漏洞报告（2026-12-14 实测） | **缺失** / **未启用** |

完整机器可读覆盖与发现口径在 `advisories.json` 的 `coverage`、`key_findings`、`disclosure_process`、`methodology` 字段中；可读版本见 [`reports/advisories-2026-12-14.md`](reports/advisories-2026-12-14.md)。

---

## 1. 这是什么、不是什么

**是：**

- 一个**可复跑**的公开来源抓取 + 人工复核 + 确定性构建流水线；
- 一个**逐条可核验**的 advisory 数据集：每条都带公开来源 URL、发现日期、核验状态、披露状态、受影响/修复版本、严重度/CVSS、召回/替代建议；
- 一个**按名字/版本查询**的 CLI（`query.mjs`）与可复现的 Markdown 报告；
- 一套公开写明的**方法学、90 天披露、作者回应窗口、不写未修复 exploit、不写「安全」结论**的编辑纪律；
- 一个**诚实的空白报告**：明确指出「无第三方插件 CVE」这一事实，并把非插件级数据逐条标注为 `plugin_level: false`。

**不是：**

- 不是官方 DSH 安全公告渠道，也不代表 DeepSeek / deepseek-ai 的立场；
- 不是安全认证、审计结论或「可安全安装」背书；
- 不是扫描器、不是目录/市场 UI、不是企业控制面、不是自动 yank/召回执行器；
- 不包含未修复 exploit 代码、PoC 步骤或复现脚本；
- 不保证覆盖完备，也不保证未来仍准确（快照会过期；需重跑抓取与复核）。

---

## 2. 数据源与发现方法（2026-12-14）

| 来源 | 端点 / 定位 | 本轮实际做了什么 | 原始快照 |
|---|---|---|---|
| **NVD API 2.0** | `https://services.nvd.nist.gov/rest/json/cves/2.0` | 3 个关键词查询（`deepseek-harness` 7 条、`deepseek harness` 7 条、宽泛 `deepseek` 36 条并过滤出 14 条 DSH CVE）+ 直查 `CVE-2026-111497` | `raw/nvd.json` |
| **GitHub Security Advisories** | `https://api.github.com/advisories/{ghsa_id}` + `github/advisory-database` 代码搜索 | 拉取 28 条 GHSA 记录（15 条 DSH/runtime 映射 + 13 条依赖）；3 个 advisory-database 搜索查询发现 10 个唯一路径、其中 1 个 github-reviewed（`GHSA-8m2g-8cgm-3vcp`） | `raw/ghsa.json` |
| **OSV API** | `https://api.osv.dev/v1/query` | 9 个 pinned 依赖版本查询（验证 DSH 暴露）+ 23 个社区插件/生态包与 9 个官方包的包名抽样 | `raw/osv.json`、`raw/osv-coverage.json` |
| **DSH Discussions** | `https://api.github.com/graphql`（`deepseek-ai/deepseek-harness`） | 安全关键词搜索（返回 3,977 条 Discussions，抽样 50 条元数据）；按编号拉取 18 个安全/流程相关线程的**元数据**（标题、URL、时间、分类、作者、评论数/最后评论时间）；**不落盘正文** | `raw/discussions.json` |
| **仓库安全渠道检查** | GitHub REST：`contents/SECURITY.md`（仓库与 org `.github`）、`private-vulnerability-reporting` | 2026-12-14 实测：两个 `SECURITY.md` 均 404（absent）；private vulnerability reporting 返回 `enabled: false` | `raw/discussions.json` → `repo_state` |

### 2.1 关键发现与空白（逐条可核验）

1. **NVD：** 宽泛 `deepseek` 查询共 36 条；过滤 DSH 相关后 14 条（另有 1 条 Node/Brotli `CVE-2026-111497` 通过 #10625 关联）。14 条 DSH CVE 在 NVD 中全部为 `Deferred`（VulDB / VulnCheck 记录；`CVE-2026-111497` 为 `Analyzed`）；只有 `CVE-2026-82533` 有 package 级 GHSA 版本区间，且仅在官方包 `@deepseek-ai/dsh-client-connection` 上（`< 0.1.2-alpha.1`）。
2. **GHSA：** `github/advisory-database` 中 DSH 相关记录 = 1 条 reviewed（`GHSA-8m2g-8cgm-3vcp`）+ 14 条 unreviewed（镜像 NVD，其中 `GHSA-9v8h-qqgm-4m35` 是 Node/Brotli）。未发现第三方插件的 GHSA。
3. **OSV：** 社区包抽样 23 个，全部 0 条公告；官方包抽样 9 个，只有 `@deepseek-ai/dsh-client-connection` 返回 `GHSA-8m2g-8cgm-3vcp`。pinned 依赖的公告数与 DSH Discussions #10847/#15548 的公开报告一致（undici@8.11.2 当前 OSV 返回 8 条，本 feed 收录 #10847 引用的 3 条；tar@7.5.24 返回 22 条，本 feed 收录 #15548 引用的 2 条；其余为透明抽样）。
4. **Discussions：** 安全相关讨论很多，但绝大多数是 host/sandbox/web 安全报告、漏洞披露渠道请求或功能建议；真正属于「插件机制级」的核心是 #587（信任边界）与 #9977（动态插件 vm 沙箱）。#6004（`dsh-storage-json` 路径遍历）与 #12376（`dsh-attachment-local` 锁 sharp）属于官方 bundled 包。#14801（hardlink 沙箱逃逸）属于 host。
5. **披露渠道：** 仓库根目录与 `deepseek-ai/.github` 的 `SECURITY.md` 均不存在；GitHub private vulnerability reporting 关闭。多个公开 Discussions（#1932、#4661、#5001、#6471、#8645、#12690）请求私密上报渠道或 SECURITY.md。#14203 提出插件 `submit → review → publish → recall` 流程，并指出 recall 目前是手动的。
6. **召回机制：** 在本次复核的公开来源与官方 CLI 文档中，**未找到插件级 yank / recall 机制**；本仓库的 `research` 报告（`01-research/dsh-linux-seeds-2026-12-14/OVERLAP/04-market-trust.md`）记录 `dsh plugin yank` 搜索 0 命中、退出仅见官方 `RETIRED_BUNDLES`。因此 `yank_available` 全为 `false`，`recall_advice` 只是建议，不执行任何删除/yank。

### 2.2 筛选与收录规则

**只收有公开来源、可核验的条目；无来源不写。** 具体规则：

- 每条必须有 ≥1 个公开 URL（NVD/GHSA/OSV/DSH Discussions/厂商 release 等），且 URL 必须能在本轮 raw 快照或规范来源中找到依据（测试会逐 URL 校验）。
- 不编造 CVE/GHSA/OSV 编号、链接、日期、CVSS、CWE、修复版本或作者回应。
- 公开来源未给出修复版本时，`fixed_version: null`，并在 `recall_advice`/`notes` 中说明「未给出」，不推断。
- 公开来源未给出 CVSS 时，`severity: "unscored"`、`cvss: null`，不自行打分；社区报告自评 CVSS 会明确标注 `source: "reporter self-assessed ..."`。
- 公开来源描述与设计声明冲突（如 #101102、#9977 的「不是安全边界」）时，在 `verification_notes`/`notes` 保留该限制，不夸大。
- 不把依赖公告/宿主 CVE 包装成「插件 CVE」；`scope` 与 `plugin_level` 必须如实标注。
- `raw/` 里的 NVD/GHSA 公开记录本身可能引用 PoC/利用说明链接（例如 NVD 对 `CVE-2026-95182/95183` 的引用）；本 feed 与报告**不展示、不复制、不链接**这些 PoC/利用材料（测试会检查 `sources` 不含 PoC/exploit 链接）。

---

## 3. 目录结构

```
cve-feed/
├── README.md                         # 本文件：方法学、披露纪律、schema、用法
├── advisories.json                   # 主产物：33 条种子 + 覆盖/方法学/披露流程元数据
├── query.mjs                         # CLI：list / query / check / report / stats
├── package.json                      # npm scripts（无第三方依赖，Node 内置模块）
├── lib/
│   ├── semver.mjs                    # SemVer 比较、预发布排序、范围解析与匹配
│   ├── feed.mjs                      # 查询、check 逻辑、Markdown 报告渲染
│   └── validate.mjs                  # feed 规则校验（build 与测试共用）
├── scripts/
│   ├── fetch.mjs                     # 抓取 NVD/GHSA/OSV/Discussions → raw/*.json（可复跑）
│   └── build.mjs                     # raw + data/curation.mjs → advisories.json（确定性）
├── data/
│   ├── sources.mjs                   # 查询清单、GHSA/Discussion 编号、抽样包清单
│   └── curation.mjs                  # 人工复核层：摘要、scope、范围解释、召回建议、核验/披露说明
├── raw/                              # 2026-12-14 原始证据快照（无 token；无 Discussion 正文）
│   ├── nvd.json                      # 15 条 CVE（14 DSH + CVE-2026-111497）
│   ├── ghsa.json                     # 28 条 GHSA 记录 + advisory-database 发现结果
│   ├── osv.json                      # 9 个 pinned 依赖查询结果
│   ├── osv-coverage.json             # 23 社区包 + 9 官方包抽样结果
│   ├── discussions.json              # 18 线程元数据 + 仓库安全渠道检查
│   └── metadata.json                 # 抓取时间、来源、认证模式（无凭据值）
├── schema/
│   └── advisory-feed.schema.json     # JSON Schema（draft 2020-12）0.1.0
├── reports/
│   └── advisories-2026-12-14.md      # 由 query.mjs report 生成的完整 Markdown 报告
└── tests/                            # node --test；44 个测试
    ├── schema.test.mjs               # schema/枚举/计数/负向校验
    ├── raw-consistency.test.mjs      # 逐条回查 raw（NVD/GHSA/OSV/Discussions/URL）
    ├── semver.test.mjs               # 预发布与边界
    ├── build-repro.test.mjs          # 确定性构建、--check、排序
    ├── query.test.mjs                # CLI 各命令与边界（含报告与退出码）
    ├── fetch-safety.test.mjs         # token 不落盘/不回显、dry-run 离线
    ├── docs.test.mjs                 # README 纪律与交付文件完整性
    └── helpers.mjs
```

---

## 4. 快速开始与复跑

环境：Node.js ≥ 20（本快照实测 v24.22.3）；无 npm 依赖；默认使用 Node 内置 `fetch`。

```sh
# 1) 刷新 raw/（访问 NVD、OSV、GitHub API；约 30–60 秒；NVD 无 key 时限速）
node scripts/fetch.mjs
# 可选：仅看计划，不联网、不加载凭据
node scripts/fetch.mjs --dry-run
node scripts/fetch.mjs --help

# 2) 从 raw + curation 确定性重建 advisories.json
node scripts/build.mjs
# 或校验当前 advisories.json 是否与 raw + curation 一致
node scripts/build.mjs --check

# 3) 查询与报告
node query.mjs list --scope plugin_runtime
node query.mjs list --plugin-level
node query.mjs query sharp
node query.mjs query CVE-2026-82533
node query.mjs check @deepseek-ai/dsh@0.3.0-rc.1
node query.mjs check @deepseek-ai/dsh@0.1.1-rc.2
node query.mjs check zod@4.4.3
node query.mjs check zod@4.6.6
node query.mjs check node@24.21.0
node query.mjs report --out reports/advisories-2026-12-14.md
node query.mjs stats

# 4) 测试（44 个）
node --test tests/*.test.mjs
npm test
```

### 4.1 CLI 说明

| 命令 | 作用 | 关键选项 |
|---|---|---|
| `list` | 列出 feed 条目（可按 scope/severity/plugin-level 过滤） | `--scope`、`--severity`、`--plugin-level`、`--json` |
| `query <term>` | 按包名/插件名、CVE/GHSA/ID、标题、关键词搜索 | 同上 |
| `check <pkg>[@<ver>]` | 按名字/版本核对：`AFFECTED` / `not-matched` / `UNDECIDABLE`；对 `@deepseek-ai/dsh` 额外列出「公开报告点名该精确 DSH 版本」的依赖/运行时暴露 | `--json`、`--fail-on-affected` |
| `report` | 生成完整 Markdown 报告（默认 stdout；`--out` 落盘） | `--out <file>` |
| `stats` | 输出覆盖、严重度、来源抽样与 key findings 的 JSON | `--feed <path>`（全局） |

**退出码：** `0` 成功；`1` 仅在使用 `--fail-on-affected` 且版本命中 `AFFECTED` 或依赖暴露时；`2` 用法/参数/失败。

**`check` 的语义（重要）：**

- `AFFECTED`：版本落在公开的 SemVer 受影响区间内；
- `not-matched`：版本不在已发布的区间内，**不等于已修复或安全**（来源可能未给出 fixed 版本，或区间不完整）；
- `UNDECIDABLE`：来源只有 commit 锚点（`CVE-2026-95182/95183`）或报告非版本绑定（#587/#9977/#12376），无法由版本号判定；
- 对 `@deepseek-ai/dsh` 的依赖暴露仅覆盖「公开报告明确点名该精确 DSH 版本」的种子条目（如 0.2.1-rc.2、0.3.0-alpha.1、0.3.0-rc.1）；**不是依赖树审计**，请对真实安装树跑 `npm audit`/OSV。

**版本匹配边界（已测试）：**

- `0.1.2-alpha.1` 修复 `CVE-2026-82533`（`< 0.1.2-alpha.1`）；`0.1.2-alpha.2` 修复 `CVE-2026-82033`；
- `0.2.3-alpha.3` 仍在 `CVE-2026-142226` 影响范围；`0.2.3-alpha.4` 起不在；
- `0.2.3-alpha.4` 在 `CVE-2026-150619` 影响范围；`0.2.3-alpha.5` 起不在；
- 依赖边界：`undici 8.11.2` 受影响、`8.12.2` 不在；`zod 4.4.3` 受影响、`4.6.6` 不在；`tar 7.5.24/8.0.1` 受影响、`8.0.2` 不在；`sharp 0.35.3` 受影响、`0.35.5` 不在；`node 24.21.0` 受影响、`24.22.1` 不在。

### 4.2 凭据与安全规则

- **只从文件/环境读，不依赖 `gh auth` 存储态**：`scripts/fetch.mjs` 依次尝试 `GH_TOKEN`、`GITHUB_TOKEN`，否则运行时动态导入 `00-live/_key.mjs`（工作区凭据加载器）读取最新 PAT。
- **绝不回显、绝不落盘**：token 值不打印、不写入 `raw/`、`advisories.json`、报告、测试或日志；只记录认证模式与来源（`authenticated` / `anonymous`；`environment:GH_TOKEN` / `workspace:00-live/_key.mjs` 等），不记录值或长度。
- 可选 `NVD_API_KEY` 仅作为请求头发送；同样不落盘、不回显。
- `raw/` 不保存 Discussions 正文（部分安全线程含 PoC/exploit 材料），只保存元数据；NVD/GHSA/OSV 为公开 advisory 记录。
- 测试 `fetch-safety.test.mjs` 会扫描本目录所有文件，断言不存在 token 形态字符串；`--dry-run` 断言离线且不改 `raw/`。
- 本任务未修改上游 DSH checkout、未触碰真实用户 `~/.dsh`、未 push/发布；临时目录通过 `mkdtemp` 创建并清理。

---

## 5. `advisories.json` Schema（schema 0.1.0）

机器可读 JSON Schema：[`schema/advisory-feed.schema.json`](schema/advisory-feed.schema.json)；规则校验器：[`lib/validate.mjs`](lib/validate.mjs)。构建时先校验、后写盘；测试再次校验并回查 `raw/`。

### 5.1 顶层字段

| 字段 | 说明 |
|---|---|
| `schema_version` | `"0.1.0"` |
| `feed_id` / `feed_version` / `title` | feed 标识与标题 |
| `snapshot_date` / `generated_at` | 快照日期（UTC，`2026-12-14`）/ 抓取时间戳（来自 `raw/metadata.json`，非构建时钟） |
| `license` | 数据 CC-BY-4.0；构建/查询代码 MIT |
| `disclaimer` | 非安全认证、不写「安全」结论、不写未修复 exploit、召回仅建议 |
| `scope_note` | 解释「无插件专属 CVE，相邻非插件级条目已标注」 |
| `coverage` | 总数、按 scope/kind/severity、plugin_level/plugin_specific 数、NVD/OSV/GHSA/Discussions 覆盖统计 |
| `key_findings` | 7 条核心结论（含「未找到插件级 CVE」的诚实表述） |
| `disclosure_process` | 本 feed 编辑政策（90 天 / 7 天 / 不写 exploit / 无安全结论 / 仅建议召回）+ 仓库安全渠道观测（SECURITY.md、private reporting、公开请求线程） |
| `methodology` | scope 分类、`plugin_level` 定义、`discovered_date` 语义、核验级别、无 exploit/无安全结论/召回语义、复现方式 |
| `limitations` | 9 条限制 |
| `sources_used` | 4 个来源的端点、访问时间、说明 |
| `advisories` | 33 条 advisory 数组（排序：scope 优先 → 发现日期倒序 → id） |

### 5.2 每条 advisory 的字段（任务要求逐项对应）

| 要求 | 字段 | 说明 |
|---|---|---|
| id | `id` | 主 ID：`CVE-*` / `GHSA-*` / `DSH-DISC-*`；`aliases` 列 GHSA 或 CVE 别名 |
| package/plugin | `package`、`target_plugin`、`scope`、`plugin_level` | `package = {name, ecosystem, component?, published_packages?, other_affected_packages?, note?}`；`target_plugin` 仅 `scope: plugin` 时为插件名（本快照均为 `null`） |
| 受影响版本 | `affected_versions`（人类可读）、`affected_ranges`（机器可读）、`version_matching` | `affected_ranges`：`{introduced?, fixed?}`（`fixed` 为不含的上界）或 `{introduced?, last_affected?}`（`last_affected` 为含的上界）；`introduced: "0"` 表示所有版本。`commit-only` / `not-version-bound` 条目为空数组 |
| 修复版本 | `fixed_version`（主修复版本，`null` 表示来源未给出）、`fixed_versions`（全部分支） | 例如 `CVE-2026-82533` → `0.1.2-alpha.1`；`CVE-2026-150619` → `null`（NVD 只说 up to 0.2.3-alpha.4，未给 fixed） |
| 严重度/CVSS | `severity`、`cvss`、`cwe` | `severity ∈ {critical,high,medium,low,unscored}`；`cvss = {version, score, vector, source, v4?}` 或 `null`；NVD 取 v3.1（同时记录 v4）；GHSA 分数来自 GitHub API，缺失时用 OSV 向量且 `score: null`；社区自评标注来源 |
| 来源 URL | `sources`（`[{type,label?,url}]`） | 至少 1 条，全部 `https://`；NVD/GHSA/OSV/Discussions/厂商 release/commit；不链接 PoC 仓库/gist；测试逐 URL 回查 raw 或规范 URL |
| 发现日期 | `discovered_date` | 最早公开来源发布日期（NVD `published` / GHSA `published_at` / Discussion `created_at` 的日期部分）；**不是**私有发现日 |
| 核验状态 | `verification_status`、`verification_notes` | 见 §6.1 |
| 披露状态 | `disclosure_status`、`disclosure_notes`、`vendor_response` | 见 §6.2 |
| 召回/替代建议 | `recall_advice`、`replacement`、`yank_available` | 所有条目 `yank_available: false`；`replacement` 本快照全为 `null`（未发现可推荐的替代包）；`recall_advice` 给出升级/缓解/人工移除建议 |
| 其他 | `title`、`summary`、`kind`、`notes`、`dsh_exposure`、`related_ids`、`provenance` | `summary` 为安全摘要（不含 PoC/步骤）；`dsh_exposure` 用于依赖/运行时条目记录 pinned 版本、被公开报告点名的 DSH 版本与状态；`provenance` 记录 raw 来源键 |

### 5.3 枚举

- **`scope`**：`plugin`（具体第三方插件）｜`plugin_runtime`（动态插件执行机制）｜`plugin_ecosystem`（插件安装/信任模型）｜`bundled_package`（官方 `@deepseek-ai/*` 包，非第三方插件）｜`host`（宿主/运行时核心）｜`dependency`（DSH 固定的第三方依赖）｜`runtime_dependency`（内嵌运行时，如 Node.js）。
- **`plugin_level`**：仅当 `scope ∈ {plugin, plugin_runtime, plugin_ecosystem}` 时为 `true`；其余一律 `false`。本快照 `plugin` 条目数为 0，`plugin_level: true` 的 2 条均为机制级 Discussions 报告。
- **`kind`**：`cve`｜`ghsa`｜`dependency-advisory`｜`runtime-advisory`｜`community-report`｜`supply-chain-advisory`｜`design-advisory`。
- **`severity`**：`critical`｜`high`｜`medium`｜`low`｜`unscored`（来源未给严重度/CVSS；此时 `cvss: null`）。
- **`verification_status`**：`authoritative-nvd`｜`authoritative-ghsa`｜`community-reproduced`｜`community-source-reviewed`｜`community-reported`。
- **`disclosure_status`**：`public-cve`｜`public-ghsa`｜`public-discussion-no-advisory`｜`public-design-advisory`｜`public-supply-chain-advisory`。
- **`vendor_response`**：`fix-referenced`｜`no-response-reported`｜`no-response-recorded`｜`contacted-response-unknown`｜`unknown`。
- **`version_matching`**：`semver`｜`commit-only`｜`not-version-bound`。

> 字段命名以本 schema 为准：`package` 同时承载 npm 包与 `@deepseek-ai/dsh` 宿主包；`target_plugin` 专门留给未来 `scope: "plugin"` 的第三方插件条目。这样既满足「package/plugin」要求，也不会把宿主 CVE 伪装成插件 CVE。

---

## 6. 核验状态、披露状态与证据口径

### 6.1 `verification_status`

| 值 | 含义 | 本快照例子 |
|---|---|---|
| `authoritative-nvd` | 有公开 NVD CVE 记录；`verification_notes` 记录 NVD 状态（`Deferred`/`Analyzed`）与 CVSS 来源；同时列出镜像 GHSA | 14 条 DSH CVE + `CVE-2026-111497` |
| `authoritative-ghsa` | 有公开 GHSA / OSV 记录；范围、修复版本、严重度取自 GitHub Advisory API / OSV | 13 条依赖公告；`GHSA-8m2g-8cgm-3vcp` 为 github-reviewed |
| `community-reproduced` | DSH Discussions 公开报告，报告人（或评论者）给出复现/验证细节；除非 `verification_notes` 说明，否则未独立确认 | #587（有独立复现评论 + 0.2.2-rc.1 复测）、#9977、#14801、#12376 |
| `community-source-reviewed` | 公开报告 + 至少一条独立源码级复核评论；无权威公告 | #6004（评论者对 master 5dda764 逐行复核） |
| `community-reported` | 公开报告，无记录的独立验证 | （枚举保留；本快照未使用） |

### 6.2 `disclosure_status` 与 `vendor_response`

- `public-cve`：公开 CVE；`vendor_response: fix-referenced` 表示来源引用修复 commit/release（`CVE-2026-82533`、`CVE-2026-82033`、`CVE-2026-111497`）；`no-response-reported` 表示 NVD 描述明确写「vendor was contacted early … did not respond」（VulDB 系列）；`contacted-response-unknown` 表示 NVD 只说联系过、未写结果（`CVE-2026-150619`）；`unknown` 表示来源未说明（`CVE-2026-95182/95183`、`CVE-2026-142226`）。
- `public-ghsa`：公开 GHSA/OSV；修复版本已在公告中给出 → `fix-referenced`。
- `public-discussion-no-advisory`：公开 Discussions 报告，未找到 CVE/GHSA/OSV；`no-response-recorded` 表示线程元数据中未见维护者回应（注意：只依据元数据与复核记录，不代表官方从未处理）。
- `public-design-advisory`：插件生态/机制的设计性公告（#587）。
- `public-supply-chain-advisory`：供应链/可安装性公告（#12376）。

### 6.3 不把「未匹配」说成「安全」

- `check` 的 `not-matched` 措辞明确说明：只表示不在已发布受影响区间内，**不证明已修复或安全**。
- `fixed_version: null` 表示「公开来源未给出修复版本」，**不等于**「上游未修复」，也不等于「当前最新版仍受影响」；`recall_advice` 明确要求「升级前先确认上游修复」。
- 本 feed 不提供任何「可安全安装/已通过认证」徽章或结论；测试禁止 advisory 文本出现 `is safe`/`is secure` 结论句。

---

## 7. 方法学：编辑纪律（编辑政策，非官方 DSH 政策）

本节是本 feed 自己的编辑纪律。它不声称代表 DeepSeek / deepseek-ai，也不与官方流程冲突。

### 7.1 研究/披露流程

1. **来源核验**：只接受公开可核验来源（NVD、GitHub-reviewed GHSA、OSV、公开 DSH Discussions、厂商 release/commit、公开安全报告）；无来源或无法核验的传闻不收录。
2. **不写未修复 exploit**：不收录 PoC 代码、利用步骤、复现脚本或可直接执行的 payload；不链接 PoC 仓库/gist（即使 NVD/讨论中引用了它们）。摘要只写影响面、受影响版本、修复/缓解与验证状态。对尚未修复的问题，`recall_advice` 只提供防御性建议（升级前确认、隔离、最小权限、避免不可信输入），不提供绕过/利用方法。
3. **不写「安全」结论**：不使用「安全」「verified safe」「可放心安装」等话术；不给安全评分/认证；不把「未发现公告」表述为「没有漏洞」。`severity`/`cvss` 是对公开来源的转述，不是本 feed 的背书。
4. **可核验**：每条 advisory 的 `sources` 与 `provenance` 可回查 `raw/`；`build.mjs` 对未复核的新 NVD DSH CVE **直接失败**（避免静默漏收）；测试逐 URL 检查来源；`advisories.json` 可由 `raw/` + `data/curation.mjs` 逐字节复现。
5. **最小化敏感内容**：`raw/discussions.json` 只保留 Discussions 元数据，不落盘正文；`raw/nvd.json`、`raw/ghsa.json`、`raw/osv.json` 只保留公开 advisory 记录；不保存任何凭据、token 或私有数据。部分公开 NVD/GHSA 记录本身可能引用 PoC 仓库/gist；feed 的 `sources` 与报告不展示、不复制、不链接这些内容（`tests/schema.test.mjs` 会检查 `sources` 不含 PoC/exploit 链接）。
6. **更正与撤回**：若上游修订/撤回公告（例如 GHSA withdrawn、NVD 状态变化、Discussion 被编辑/删除），重跑 `fetch.mjs` 后如 `raw` 变化，`build.mjs --check`/测试会暴露差异；人工复核后在 `data/curation.mjs` 与 `sources` 中更正，并在下一快照的 `notes`/报告中说明；过度披露或内容有误时优先删改条目而不是保留。
7. **作者回应权**：涉及未修复问题的条目，如在公开报告/上游修复前发现新增证据，优先等待作者/维护者回应；发布时保留作者/维护者回应（若有）与时间线。

### 7.2 90 天协调披露 + 作者回应窗口（本 feed 对新增条目的政策）

本 feed **不是**漏洞上报渠道，也不代替上游的安全流程；以下是本 feed 对**自己**新增/披露未修复问题时的编辑政策：

| 阶段 | 时限 | 动作 |
|---|---|---|
| **T0 私密通知** | 第 0 天 | 通过作者/维护者公开的联系方式或私密渠道（若存在）提交最小化报告；**不**公开 exploit、PoC 或可复现步骤；不写入本 feed 公共字段 |
| **作者回应窗口** | **7 天** | 等待作者/维护者确认收到并给出初步计划；第 7 天若无回应，做一次礼貌跟进并记录；仍无回应则升级（通知目录/分发方/维护者；评估风险） |
| **协调期 / 修复期** | 最长 **90 天**（自 T0 起） | 与作者协调修复与公告；期间不公开未修复 exploit 细节；本 feed 只在公开来源已存在或协调期结束/修复发布后写入条目 |
| **90 天到期** | 第 90 天 | 若已修复或已有公开公告：录入并引用来源；若仍未修复：仅公开最小化的「受影响/风险/缓解」公告，**继续不公开 exploit/PoC/步骤**，直到修复或双方同意更晚披露 |
| **提前披露** | — | 若作者主动公开/发布修复，或公开来源已存在（如 NVD/GHSA/Discussions 已被公开），可按公开来源复核后录入；但仍不复制 exploit 细节 |

- **当前现实约束（2026-12-14 实测）：** `deepseek-ai/deepseek-harness` 无 `SECURITY.md`、GitHub private vulnerability reporting 关闭；公开 Discussions 是已观察到的上报渠道。本 feed 对「新增未修复问题」尚无可用私密渠道，因此在建立私密入口前，**不鼓励公开贴出未修复 exploit 细节**；本 feed 的公开条目只汇总已公开来源。
- **对已公开来源的处理：** 如果一个问题已经在 NVD/GHSA/Discussions 公开（如本快照的 33 条），本 feed 视为「已进入公开域」，仅做汇总与去 exploit 化摘要，不重新计时 90 天，也不复制 PoC。
- **时间线记录：** 每条条目的 `discovered_date`、`verification_notes`、`disclosure_notes`、`vendor_response` 组成可审计时间线；`disclosure_process.policy` 在 `advisories.json` 中机器可读。

### 7.3 召回 / 替代（recall / replacement）

- 不在本 feed 中发现任何插件级自动 yank/召回机制；`yank_available` 对全部条目为 `false`。本 feed **不执行** yank、下架、删除或推送。
- `recall_advice` 是建议：升级到修复版本（已给出的）、在修复未明确时先确认上游修复、禁用/移除有风险的组件或依赖、避免把不可信插件/配置当可信代码、`npm overrides` 仅作脆弱临时手段等。
- `replacement`：仅在公开来源明确推荐替代包/替代实现时填写；本快照没有此类推荐，故全为 `null`，不臆造替代品。
- 目前没有官方插件「召回/退役」feed；官方可见的仅 `RETIRED_BUNDLES` 与公开研究记录（`01-research/dsh-linux-seeds-2026-12-14/OVERLAP/04-market-trust.md`）。#14203 的 `submit → review → publish → recall` 提案指出 recall 目前是手动的，可作为未来接入方向。

---

## 8. 本快照的覆盖边界与限制

- **公开来源限定**：0-day、私报、未索引 issue 不在其中；未访问非公开数据。
- **快照时效**：2026-12-14；NVD 新 CVE、GHSA 新 review、OSV 新公告、Discussions 新帖都会使结论变化。`build.mjs` 会对新增 DSH CVE 报错，需人工复核。
- **NVD 状态**：14 条 DSH CVE 全部为 `Deferred`（VulDB/VulnCheck CNA/次级源），NVD 未独立分析；部分条目无 fixed 版本；部分描述称「已联系厂商但无回应」；CVSS 主要来自 CNA/次级源，可能被争议。
- **设计限制 vs 漏洞**：`CVE-2026-101102`（code-mode worker）与 `DSH-DISC-9977`（动态插件 vm）在来源中被描述为「已声明非安全边界/设计限制」，本 feed 保留这一限定，不夸大。
- **社区报告**：#587、#9977、#6004、#12376、#14801 没有 CVE/GHSA/OSV；有些只有单一报告人或自评 CVSS；验证级别已在字段中区分，不当作权威结论。
- **依赖暴露**：pinned 版本与 DSH 版本映射来自公开 Discussions（#10847、#15548、#12376）与 OSV 查询；**未**由本 feed 独立验证在 DSH 运行路径中的可利用性/可达性；`check` 的依赖暴露只覆盖报告中明确点名的精确 DSH 版本。
- **OSV/GHSA 抽样**：社区 23 个 + 官方 9 个包名查询；未覆盖全部 DSH 生态，未逐一检查每个版本的完整依赖树；「0 条公告」不是安全证明。
- **GHSA 发现**：`github/advisory-database` 代码搜索 3 个查询（`"@deepseek-ai"` 1、`"deepseek-harness"` 10、`"dsh-"` 4 条路径；10 个唯一路径，1 个 reviewed）；搜索可能受索引/限流影响。
- **Discussions**：只保存元数据；安全相关搜索命中 3,977 条，人工只复核 18 个线程；未穷举全部安全讨论。
- **测试与快照耦合**：测试断言 2026-12-14 快照的关键数字/日期/版本（如 33 条、0 插件 CVE、`0.3.0-rc.1` 的 5 条依赖暴露）；重跑抓取后需按新快照人工复核并更新 curation、报告与这些断言，而不是机械改数。

---

## 9. 如何新增 / 更新一条 advisory（维护者流程）

1. **已有权威公告（新 NVD CVE / GHSA）：**
   - `node scripts/fetch.mjs` 刷新 raw（NVD 新 DSH CVE 若未在 `data/curation.mjs` 中复核，`build.mjs` 会失败并报出 ID，这是故意的安全闸）。
   - 在 `data/curation.mjs` 的 `NVD_CURATION` 或 `GHSA_CURATION` 中添加复核字段：安全摘要（不含 PoC）、scope、受影响范围解释、fixed（来源未给就 null）、核验/披露说明、`vendor_response`、`recall_advice`、来源补充。
   - 需要时在 `data/sources.mjs` 加入 GHSA ID / Discussion 编号 / OSV pinned 查询。
   - `node scripts/build.mjs` → `node --test tests/*.test.mjs` → `node query.mjs report --out reports/advisories-2026-12-14.md`。
2. **只有公开 Discussion 报告（无 CVE/GHSA）：**
   - 确认报告是安全相关、有可核验 URL 与元数据；不要把 PoC 正文复制进 curation/feed。
   - 在 `DISCUSSION_CURATION` 添加条目；在 `sources.mjs` 的 `DISCUSSION_NUMBERS` 加编号并重跑 fetch。
   - `verification_status` 用 `community-*`，`disclosure_status` 用 `public-discussion-no-advisory` 或设计/供应链枚举。
3. **禁止事项：**
   - 不手工编辑 `raw/`；不编造/改写 ID、日期、CVSS、链接；不把 PoC/exploit 写入摘要或报告；不把未修复问题升级成「安全」结论或未经验证的 fixed 版本。
   - 不把依赖公告写成 `scope: "plugin"`；`plugin_level` 必须与 scope 一致（validator 会拒绝）。

---

## 10. 验收对照

| 任务要求 | 本实现 | 证据 |
|---|---|---|
| 数据源：NVD（deepseek harness/DSH） | 3 个 NVD 查询 + 直查 `CVE-2026-111497`；收录 14 条 DSH CVE + 1 条 runtime CVE | `raw/nvd.json`、`advisories.json`、`tests/raw-consistency.test.mjs` |
| 数据源：GitHub Security Advisories（token 经 `00-live/_key.mjs`，不回显） | 28 条 GHSA（15 条 DSH/runtime + 13 条依赖）；1 条 github-reviewed（`GHSA-8m2g-8cgm-3vcp`）；token 运行时读取 | `raw/ghsa.json`、`scripts/fetch.mjs`、`tests/fetch-safety.test.mjs` |
| 数据源：DSH Discussions 安全相关 | 3,977 条搜索命中；18 个线程元数据；5 条 Discussion-derived 条目 + 6 条披露渠道证据 + #14203 recall 流程 | `raw/discussions.json`、`advisories.json` |
| 数据源：npm/OSV（如相关） | 9 个 pinned 依赖查询 + 23 社区/9 官方包抽样；13 条依赖公告 | `raw/osv.json`、`raw/osv-coverage.json` |
| 只收有公开来源/可核验的条目 | 每条 ≥1 公开 URL；测试逐 URL 回查 raw/规范来源；无来源不写 | `tests/raw-consistency.test.mjs`、`lib/validate.mjs` |
| `advisories.json` schema（要求字段） | id / package+plugin / 受影响 / 修复 / 严重度+CVSS / 来源 / 发现日期 / 核验 / 披露 / 召回+替代 全部具备；见 §5.2；JSON Schema 文件 | `advisories.json`、`schema/advisory-feed.schema.json` |
| 至少 5–10 条真实种子；不足时收 NVD 并明确非插件级 | 33 条真实条目；**0 条插件专属 CVE**；NVD 14 条 host CVE、bundled/dependency/runtime 全部 `plugin_level: false`；2 条插件机制级报告明确标注 | `advisories.json` `coverage`/`key_findings`；`tests/schema.test.mjs` |
| `query.mjs` CLI（按名字/版本查询 + Markdown 报告） | `list`/`query`/`check`/`report`/`stats`；版本 SemVer 匹配（含预发布）；`report --out` 生成 Markdown | `query.mjs`、`lib/feed.mjs`、`reports/advisories-2026-12-14.md`、`tests/query.test.mjs` |
| `README.md`（方法学、90 天披露、作者回应窗口、不写未修复 exploit、不写「安全」结论） | 见 §7（90 天 + 7 天窗口 + 不写 exploit + 不写安全结论 + 召回）；§6、§8 | 本文件、`advisories.json` `disclosure_process`、`tests/docs.test.mjs` |
| 真实数据带 fetch 脚本，可复跑；不编造 CVE/链接 | `scripts/fetch.mjs`（NVD/GHSA/OSV/Discussions/仓库检查）+ `scripts/build.mjs` 确定性构建；`--dry-run`；来源逐条回查 | `raw/`、`scripts/`、`tests/build-repro.test.mjs`、`tests/raw-consistency.test.mjs` |
| 不发布/push；不改宿主/真实 `.dsh`；临时目录用 mktemp；token 不落盘不回显 | 仅在本目录写入；未 push/发布；临时目录用 `mkdtemp`；token 不落盘不回显 | `tests/fetch-safety.test.mjs`；本任务操作记录 |
| 验收：schema + ≥5 真实条目 + query CLI + 测试 | 44 个测试全通过（`node --test tests/*.test.mjs`） | 测试输出 |

### 本次复核未能做到 / 值得下一步

- 仍**没有**真实第三方插件 CVE：这是公开生态的事实，不是本 feed 的遗漏；要得到第一条真正 `scope: "plugin"` 条目，需要社区/目录/作者提交真实事件，或由独立研究者公开可核验报告。
- 尚未接入 200 个高下载插件的逐包 OSV/GHSA 扫描（当前为 23 社区 + 9 官方抽样）；下一步可扩展到完整插件清单与 per-version 检查。
- 尚未建立公开 feed 仓库/私密上报入口；本目录是本地种子，不涉及发布。
- 未实现自动化 GHSA advisory-database 全量抓取/定时刷新；当前靠 `fetch.mjs` 的查询/编号清单与人工复核。

---

## 11. 许可与引用

- 数据：CC-BY-4.0（保留对 NVD、GitHub Security Advisories、OSV、DSH Discussions 及其作者/维护者的署名；各来源本身仍受其各自条款约束）。
- 构建/查询代码：MIT。
- 引用建议：`dsh-advisory-feed v0.1-seed (snapshot 2026-12-14)`，并同时引用具体条目的公开来源 URL；不要将本 feed 表述为官方公告或安全认证。
