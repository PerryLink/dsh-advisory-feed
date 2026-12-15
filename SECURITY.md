# Security Policy — `dsh-advisory-feed`

**适用范围：** 本文件适用于本仓库（`PerryLink/dsh-advisory-feed`）自身的 feed 数据、抓取/构建/查询脚本、GitHub Actions 工作流与文档。它**不**适用于 DeepSeek Harness（DSH）上游或第三方插件；本仓库不是 DSH 官方公告渠道，也不代表 DeepSeek / deepseek-ai 的立场。

> 本仓库的编辑与披露纪律详见 [`DISCLOSURE.md`](DISCLOSURE.md)；feed 口径与限制见 [`README.md`](README.md)。

## 1. 报告本仓库的问题

如果你发现本仓库的以下问题，请报告：

- 构建/查询脚本、schema、工作流中的安全缺陷（例如凭据回显、路径注入、不安全反序列化、权限过宽）；
- feed 数据中的错误、不可核验条目、不应公开的 exploit/PoC 内容、泄露的敏感信息；
- 我们误把「未修复问题」写成「安全」，或误把相邻条目写成插件级 CVE。

**报告方式（按优先级）：**

1. 若本仓库 GitHub 的 **Private vulnerability reporting** 已启用：通过仓库 Security 页面的 “Report a vulnerability” 私密提交。
2. 若未启用（**2026-12-15 实测为 `enabled: false`**）：请先开一个**不含任何 exploit 细节**的最小 issue，标题写 “Request private channel for security report”，说明需要私密渠道，等待维护者开启/回应后再提供细节。
3. 不要在公开 issue、PR、Discussion 中粘贴未修复 exploit 代码、可直接执行的 payload、PoC 仓库链接、密钥或 token。

**报告时请包含：** 受影响文件/命令/版本、最小复现条件（防御性描述，不含 payload）、影响说明、你希望的处理方式（更正/撤回/私下沟通）。请**不要**发送凭据或真实用户数据。

## 2. 响应与作者回应窗口

| 阶段 | 时限 | 动作 |
|---|---|---|
| 确认收到 | **7 天内**（作者回应窗口） | 维护者确认收到并给出初步判断/需要补充的信息；这是本 feed 的**作者回应窗口**。 |
| 修复/协调 | 最长 **90 天**（自首次通知起） | 在 90 天协调披露期内处理；期间不公开未修复 exploit 细节。 |
| 跟进 | 第 7 天无回应时 | 做一次礼貌跟进并记录；仍无回应则按风险决定是否限制/撤回条目并说明。 |
| 到期 | 第 90 天 | 若已修复/公开：记录来源与处理结果；若仍未修复：只发布最小化的受影响/风险/缓解信息，**继续不发布 exploit/PoC/步骤**。 |

- 本仓库自身问题的修复/更正，优先保证 **不继续扩大错误数据或敏感内容暴露**；必要时先删除/撤回错误条目，再在下一快照说明。
- 我们对上游 DSH 或第三方插件的问题**没有**私密上报通道；如报告涉及上游，请遵守上游公开渠道与法律要求，并参考 [`DISCLOSURE.md`](DISCLOSURE.md) 的 90 天协调期 + 7 天作者回应窗口。

## 3. 我们不做什么（责任边界）

- **不伪造漏洞**：不编造 CVE/GHSA/OSV 编号、日期、CVSS、CWE、修复版本、作者回应或来源 URL；无公开来源不写。
- **不发布未修复 exploit**：不收录 PoC 代码、利用步骤、复现脚本或可直接执行的 payload；不链接 PoC 仓库/gist。
- **不写「安全」结论**：不认证任何包/版本「安全」「可放心安装」；`not-matched` 与「未发现公告」均不等于安全。
- **不执行 yank/删除/召回**：feed 仅提供建议（`recall_advice`、`replacement`），不执行任何下架、删除或推送；`yank_available` 均为 `false`。
- **不收集秘密**：抓取脚本只在运行时读取只读 GitHub token（CI 使用只读 `GITHUB_TOKEN`）与可选 `NVD_API_KEY`；token 不回显、不落盘、不写入 raw/feed/日志。CI 工作流只有 `contents: read` 与 `discussions: read`（均只读）。

## 4. 上游披露渠道现状（快照观测，非官方声明）

截至 **2026-12-15** 的公开观测：

- `deepseek-ai/deepseek-harness` 仓库根目录与 `deepseek-ai/.github` 均无 `SECURITY.md`；
- GitHub private vulnerability reporting 为 `enabled: false`；
- 多个公开 Discussions 请求私密渠道（#1932、#4661、#5001、#6471、#8645、#12690）；公开 Discussions 是已观察到的上报渠道；
- 本 feed 的 `disclosure_process.observed_repo_state` 记录了 API 检查证据；这些状态可能变化。

本仓库的 `SECURITY.md` **只**为本仓库建立渠道与纪律，不代表上游已建立安全渠道。

## 5. 版本与支持

- 本仓库以滚动快照方式维护；当前快照见 `advisories.json` 的 `snapshot_date` 与 `generated_at`。
- 不提供安全 SLA、认证或兼容性保证；数据与代码按 `LICENSE` 与 README 的许可/免责声明提供。
- 更正/撤回会在下一快照的 `notes`/报告与变更 diff 中说明；历史快照可回查 git 历史与 `reports/`。
