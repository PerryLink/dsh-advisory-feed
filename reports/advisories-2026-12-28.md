# DSH Plugin-Level CVE / Advisory / Recall Feed — Seed Report

> **Snapshot:** 2026-12-28 · **Generated:** 2026-12-28T17:04:17.786Z · **Feed:** `dsh-advisory-feed` v0.1-seed · **Schema:** 0.1.0
>
> **Not a security certification.** Public-source seed feed for DSH plugins and adjacent DSH components. It is not a security certification and makes no safe/secure conclusion: absence of an entry is not evidence that a package or version is safe. Summaries omit PoC code and unfixed exploit steps. Severity/CVSS are reproduced from public sources (NVD, GHSA, OSV, or reporter self-assessment as noted); community reports are not independently confirmed unless stated. Recall advice is advisory only; this feed performs no yanks or removals.

## 1. Executive summary

This report describes the refreshed seed snapshot of a **DSH plugin-level CVE / advisory / recall feed**. It contains **37 reviewed entries** built from public NVD, GitHub Security Advisory, OSV, DSH Discussions and DSH release/runtime sources, with a deterministic build, release review and a query CLI.

**Headline findings**

- No public plugin-specific CVE, GHSA, or OSV advisory was found for any third-party DSH plugin in the 23-package community sample as of 2026-12-28. The feed therefore marks every entry with an explicit scope; none is a third-party plugin CVE.
- 15 NVD CVEs match DeepSeek Harness (host/bundled-level, none third-party-plugin-specific). One of them, CVE-2026-82533, is also backed by the GitHub-reviewed package advisory GHSA-8m2g-8cgm-3vcp for official package @deepseek-ai/dsh-client-connection. Two additional NVD runtime CVEs are tracked: CVE-2026-111497 (embedded Node/Brotli) and CVE-2026-115570 (embedded Electron eMudhra certificates).
- 2 plugin-level entries are public DSH Discussions reports about the plugin mechanism (DSH-DISC-587 trust boundary; DSH-DISC-9977 dynamic-plugin node:vm escape). Neither has a CVE or a stated fixed version as of the snapshot.
- 14 dependency advisories were seeded from OSV/GHSA for packages DSH pinned or declared in DSH Discussions #10847, #15548 and #12376, alongside 2 NVD runtime advisories (Node/Brotli; Electron eMudhra certificates).
- OSV returned 0 advisories for 23 community DSH plugin/ecosystem packages sampled; 1 of 9 official @deepseek-ai/dsh-* packages sampled had an advisory (GHSA-8m2g-8cgm-3vcp, which maps to CVE-2026-82533). This sample is not exhaustive.
- DSH v0.3.0-rc.3 (released 2026-12-16) was reviewed: the repository security-advisories list is empty and the release notes name no CVE/GHSA/vulnerability fix. The tag lockfile still resolves affected versions for 8 of 14 seeded dependency advisories (MCP client 2.2.0, MCP server 2.2.0, MCP SDK 1.31.0, tar 7.5.22, fflate 0.8.2 via libreoffice-kit 0.2.5; the lockfile also resolves fflate 0.8.3, but the nested 0.8.2 copy keeps GHSA-px8p-9vwx-vf98 exposed) and resolves Electron 44.11.5 (fixed for CVE-2026-115570; bundles Node 24.22.3, fixed for CVE-2026-111497); 6 seeded dependency advisories are not matched by the resolved versions. No advisory was added in this refresh. No new plugin-specific CVE was found.
- Runtime verification across 44 DSH Desktop release tags: 31 tags (0.1.5-alpha.1 through 0.2.3-alpha.1) declare/lock Electron 44.0.0/44.7.0 and are affected by CVE-2026-115570; they embed Node 24.18.1/24.21.0, inside the CVE-2026-111497 affected range. 13 tags (0.2.3-alpha.2 onward, including 0.3.0-rc.3) resolve Electron 44.11.5 and Node 24.22.3 (fixed for both). Derived from release-tag package.json/pnpm-lock.yaml and Electron release metadata; shipped binaries were not inspected.
- As observed on 2026-12-28, deepseek-ai/deepseek-harness has no SECURITY.md (repository root and org .github) and GitHub private vulnerability reporting is disabled; multiple public Discussions request a private channel (#1932, #4661, #5001, #6471, #8645, #12690).
- No documented plugin-level yank/recall mechanism was found; every entry has yank_available: false and recall_advice is advisory-only. DSH-DISC-14203 proposes a submit → review → publish → recall flow, and notes recall is manual today.

**Coverage at a glance**

| Dimension | Counts |
|---|---|
| Total entries | 37 |
| By scope | `plugin_runtime`: 1; `plugin_ecosystem`: 1; `bundled_package`: 3; `host`: 16; `dependency`: 14; `runtime_dependency`: 2 |
| By severity | `critical`: 3; `high`: 14; `medium`: 13; `low`: 3; `unscored`: 4 |
| Plugin-level entries | 2 (plugin-specific: 0) |
| NVD DSH CVEs observed / in feed | 15 / 15 |
| Dependency advisories | 14 |
| Discussion-derived entries | 6 |

**Honest gap statement:** no public plugin-specific CVE, GHSA, or OSV advisory was found for third-party DSH plugins in this snapshot. The feed therefore includes adjacent NVD host CVEs, official bundled-package/GHSA findings, dependency advisories pinned by DSH, and plugin-mechanism reports from DSH Discussions — each explicitly marked with its scope and `plugin_level`.

## 2. Coverage, sources and discovery

**NVD**

- keywordSearch `deepseek-harness`: totalResults 8, DSH-matched 8
- keywordSearch `deepseek harness`: totalResults 7, DSH-matched 7
- keywordSearch `deepseek`: totalResults 42, DSH-matched 15
- Direct runtime CVE lookup: CVE-2026-111497, CVE-2026-115570
- DSH CVEs in NVD: 15; all are covered in the feed.

**OSV package coverage (plugin-level sample)**

- Community DSH plugin/ecosystem packages checked: 23; with advisories: 0
- Official `@deepseek-ai/dsh-*` packages checked: 9; with advisories: 1
  - `@deepseek-ai/dsh-client-connection`: GHSA-8m2g-8cgm-3vcp
- Pinned dependency versions queried: 12 (see raw/osv.json). This is a sample, not an exhaustive audit.

**GitHub Security Advisories**

- GHSA records fetched: 31
- github/advisory-database code-search: 13 unique paths; reviewed paths: 1
- GitHub-reviewed GHSA observed for a DSH package: GHSA-8m2g-8cgm-3vcp

**DSH Discussions**

- Search query: `repo:deepseek-ai/deepseek-harness security OR vulnerability OR CVE OR 漏洞 OR 安全` → 4283 matching discussions; 50 sampled in metadata discovery.
- Curated threads reviewed (metadata only; bodies not persisted): 19

### 2.1 Release review and runtime verification

Reviewed at 2026-12-28T17:04:17.786Z. Reviews DSH release notes, published repository security advisories, release-tag lockfiles and runtime pins. It does not conclude that a release is safe; absence of an advisory is not evidence of security.

**dsh-v0.3.0-rc.3 — v0.3.0-rc.3** (2026-12-16T08:22:41Z)

- Release: [dsh-v0.3.0-rc.3](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.3); commit: [181d6850adc0](https://github.com/deepseek-ai/deepseek-harness/commit/181d6850adc0aee018af2e4d66def7f42f23e3be)
- Repository security advisories: status 200, published count 0
- Release notes review: Release notes (published 2026-12-16T08:22:41Z) cover enabling the Computer Use (CUA) plugin by default with improved agent/user guidance and reminders, a CUA screen-cast preview with a virtual pointer showing movement and click positions, and fixes for chat mode bringing in unexpected extra tools when plugins are enabled, macOS CUA captures selecting the virtual pointer/glow panel, Windows CUA releasing pressed keys and mouse buttons after failure/cancel, and Windows CUA misclassifying transient UWP windows or reporting scaled-capture size failures. No CVE, GHSA, vulnerability fix or exploit detail is named.
- Scope note: Release body only; the full compare link (dsh-v0.3.0-rc.2...dsh-v0.3.0-rc.3) was not audited commit-by-commit in this refresh.
- Lockfile: [pnpm-lock.yaml](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (sha256 e2566702685d96e8…, 1493529 bytes)
- Tracked packages: `undici@6.29.1/7.30.2/8.12.4`, `zod@4.6.6`, `tar@7.5.22`, `sharp@0.35.5`, `fflate@0.8.2/0.8.3`, `@modelcontextprotocol/client@2.2.0`, `@modelcontextprotocol/server@2.2.0`, `@modelcontextprotocol/sdk@1.31.0`
- Seeded dependency advisories exposed in lockfile (8): GHSA-22jm-h49p-29qw [@modelcontextprotocol/sdk@1.31.0]; GHSA-46jr-4wx8-v453 [@modelcontextprotocol/sdk@1.31.0, @modelcontextprotocol/server@2.2.0]; GHSA-6prh-2h8m-c8cw [@modelcontextprotocol/sdk@1.31.0, @modelcontextprotocol/client@2.2.0]; GHSA-7c32-79xj-j3jp [tar@7.5.22]; GHSA-jm63-cq47-j5jp [@modelcontextprotocol/server@2.2.0]; GHSA-mhqm-9wj8-w7r4 [tar@7.5.22]; GHSA-px8p-9vwx-vf98 [fflate@0.8.2]; GHSA-rvq5-wwqv-78pq [@modelcontextprotocol/sdk@1.31.0, @modelcontextprotocol/server@2.2.0]
- Seeded dependency advisories not matched in lockfile (6): GHSA-4qv8-2p9j-2685, GHSA-f72v-6w45-q472, GHSA-mrhx-c7xc-m3w5, GHSA-rgj7-g3m4-5g8c, GHSA-wq5f-xc86-pv6w, GHSA-xjj6-f33q-929c
- OSV results for tracked versions: @modelcontextprotocol/client@2.2.0=1; @modelcontextprotocol/sdk@1.31.0=4; @modelcontextprotocol/server@2.2.0=3; fflate@0.8.2=1; fflate@0.8.3=0; sharp@0.35.5=0; tar@7.5.22=23; undici@6.29.1=0; undici@7.30.2=0; undici@8.12.4=0; zod@4.6.6=0
- Runtime verification: CVE-2026-115570: affected 31 tags (0.1.5-alpha.1…0.2.3-alpha.1), fixed 13 tags (0.2.3-alpha.2 onward); CVE-2026-111497: affected 31 tags (0.1.5-alpha.1…0.2.3-alpha.1), fixed 13 tags (0.2.3-alpha.2 onward)
- Conclusion: No new plugin-specific or host CVE/GHSA/OSV advisory was found for DSH v0.3.0-rc.3: the repository security-advisories list is empty and the release notes name no advisory. The plugin-specific CVE count remains 0. The release tag lockfile still resolves affected versions for 8 of 14 seeded dependency advisories (MCP client 2.2.0, MCP server 2.2.0, MCP SDK 1.31.0, tar 7.5.22, fflate 0.8.2 via libreoffice-kit 0.2.5) and resolves Electron 44.11.5 (fixed for CVE-2026-115570; bundles Node 24.22.3, fixed for CVE-2026-111497). The lockfile now also resolves fflate 0.8.3 (fixed for GHSA-px8p-9vwx-vf98) for one importer, but the nested fflate 0.8.2 copy keeps that advisory exposed. No advisory was added in this refresh; GHSA-22jm-h49p-29qw (CVE-2026-111767) was already added during the 2026-12-15 rc.2 review.
  - Caveat: The repository security-advisories endpoint lists published advisories only; GitHub-reviewed entries in github/advisory-database are checked separately via GHSA discovery.
  - Caveat: The lockfile check covers the declared tracked packages and seeded advisories; other OSV advisories may exist (for example tar@7.5.22 returns 23 OSV advisories, of which the feed seeds 2; MCP SDK 1.31.0 returns 4, all now seeded).
  - Caveat: The embedded Node version is inferred from the Electron version via public Electron release metadata; shipped DSH Desktop binaries were not inspected.
  - Caveat: The full commit range dsh-v0.3.0-rc.2...dsh-v0.3.0-rc.3 was not audited commit-by-commit.

Runtime matrix: 44 DSH Desktop release tags checked; Electron release metadata [releases.json](https://releases.electronjs.org/releases.json) maps 44.11.5→Node 24.22.3, 44.7.0→Node 24.21.0, 44.0.0→Node 24.18.1.

- electron_version comes from the release-tag pnpm-lock.yaml for key tags and otherwise from the declared apps/desktop/package.json specifier; node_version is looked up in public Electron release metadata. Shipped DSH Desktop binaries were not inspected.

## 3. All advisories — summary table

| ID | Scope | `plugin_level` | Severity | Package | Fixed | Title |
|---|---|---|---|---|---|---|
| DSH-DISC-587 | `plugin_ecosystem` | true | unscored | @deepseek-ai/dsh | — | Third-party plugin trust boundary: in-process boot execution and no install verification |
| DSH-DISC-9977 | `plugin_runtime` | true | unscored | @deepseek-ai/dsh | — | Dynamic plugin node:vm sandbox escape in cordis-host-runner (reported on v0.2.1-alpha.5) |
| DSH-DISC-12376 | `bundled_package` | false | unscored | @deepseek-ai/dsh-attachment-local | — | dsh-attachment-local exact-pins sharp, blocking deduplication and security updates downstream |
| DSH-DISC-6004 | `bundled_package` | false | medium | @deepseek-ai/dsh-storage-json | — | Path traversal in @deepseek-ai/dsh-storage-json 0.1.5-alpha.1 legacy bootstrap |
| CVE-2026-82533 | `bundled_package` | false | critical | @deepseek-ai/dsh | 0.1.2-alpha.1 | DeepSeek Harness local control-plane authentication bypass (Host header) |
| CVE-2026-155214 | `host` | false | low | @deepseek-ai/dsh | — | DSH sandbox-local profile link following (up to 0.3.0-rc.3) |
| CVE-2026-150619 | `host` | false | medium | @deepseek-ai/dsh | — | DSH macOS Seatbelt profile information disclosure (up to 0.2.3-alpha.4) |
| DSH-DISC-15079 | `host` | false | unscored | @deepseek-ai/dsh | — | dsh web: sandboxed agent can reach the in-memory launch token via SIGUSR1 inspector (reported on 0.2.2-rc.5) |
| DSH-DISC-14801 | `host` | false | medium | @deepseek-ai/dsh | — | workspace-write sandbox escape via hardlink aliasing (reported 0.2.2-rc.5 / 0.2.3-alpha.3) |
| CVE-2026-142226 | `host` | false | high | @deepseek-ai/dsh | — | DSH experimental inspector RCE via unauthenticated CDP WebSocket (through 0.2.3-alpha.3) |
| CVE-2026-82033 | `host` | false | high | @deepseek-ai/dsh | 0.1.2-alpha.2 | DSH web profile HTTP/WebSocket RPC missing authentication |
| CVE-2026-116367 | `host` | false | medium | @deepseek-ai/dsh | — | DSH cordis-host-runner sandbox createContext issue (up to 0.1.0-rc.5) |
| CVE-2026-116368 | `host` | false | high | @deepseek-ai/dsh | — | DSH browser-auth improper authorization (up to 0.2.0-rc.2) |
| CVE-2026-95182 | `host` | false | critical | @deepseek-ai/dsh | — | DSH untrusted search path at commit c291e796 |
| CVE-2026-95183 | `host` | false | high | @deepseek-ai/dsh | — | DSH context-compaction prompt injection at commit c291e796 |
| CVE-2026-108788 | `host` | false | medium | @deepseek-ai/dsh | — | DSH sandbox spawn profile issue (up to 0.1.1-rc.2) |
| CVE-2026-108789 | `host` | false | medium | @deepseek-ai/dsh | — | DSH workflow worker behavioral-workflow enforcement issue (up to 0.1.1-rc.2) |
| CVE-2026-101078 | `host` | false | medium | @deepseek-ai/dsh | — | DSH Landlock sandbox backend isolation weakness (up to 0.1.7-rc.2) |
| CVE-2026-101102 | `host` | false | medium | @deepseek-ai/dsh | — | DSH code-mode run_code sandbox issue (up to 0.1.0-rc.7) |
| CVE-2026-101131 | `host` | false | low | @deepseek-ai/dsh | — | DSH E2B integration untrusted input in security decision (up to 0.1.5-rc.3) |
| CVE-2026-101132 | `host` | false | low | @deepseek-ai/dsh | — | DSH bundle patch path traversal in loadProfile (up to 0.1.7-rc.2) |
| GHSA-7c32-79xj-j3jp | `dependency` | false | high | tar | 8.0.2 | node-tar: A small archive exhausts memory or CPU through path-reservation bookkeeping |
| GHSA-mhqm-9wj8-w7r4 | `dependency` | false | high | tar | 8.0.0 | node-tar: Symlink containment bypass via nested symlink + '..' (lexical linkpath check) |
| GHSA-4qv8-2p9j-2685 | `dependency` | false | medium | undici | 8.12.2 | undici vulnerable to Denial of Service via unbounded memory in the EventSource parser |
| GHSA-f72v-6w45-q472 | `dependency` | false | medium | undici | 8.12.2 | undici vulnerable to Subresource Integrity bypass via non-lowercase algorithm tokens |
| GHSA-xjj6-f33q-929c | `dependency` | false | high | undici | 8.12.2 | undici vulnerable to Denial of Service via unhandled error on excessive content-encodings |
| GHSA-22jm-h49p-29qw | `dependency` | false | high | @modelcontextprotocol/sdk | 1.32.0 | MCP TypeScript SDK: Experimental tasks were not tied to the session that created them |
| GHSA-46jr-4wx8-v453 | `dependency` | false | high | @modelcontextprotocol/server | 2.3.0 | MCP TypeScript SDK: One HTTP request within the default size limit could exhaust server memory during validation |
| GHSA-6prh-2h8m-c8cw | `dependency` | false | medium | @modelcontextprotocol/client | 2.3.0 | MCP TypeScript client SDK: HTTP client transports and OAuth requests followed cross-origin redirects and re-sent custom headers and request bodies |
| GHSA-jm63-cq47-j5jp | `dependency` | false | high | @modelcontextprotocol/server | 2.3.0 | MCP TypeScript server SDK: Shared transport or server instances delivered one HTTP client's messages to another |
| GHSA-rvq5-wwqv-78pq | `dependency` | false | medium | @modelcontextprotocol/server | 2.3.0 | MCP TypeScript SDK: Server bearer authentication accepted tokens issued for another service |
| GHSA-wq5f-xc86-pv6w | `dependency` | false | high | sharp | 0.35.5 | sharp : Vulnerability in librsvg dependency CVE-2026-96889 |
| GHSA-mrhx-c7xc-m3w5 | `dependency` | false | high | zod | 4.6.6 | Zod can exhaust memory while validating oversized constrained collections |
| GHSA-rgj7-g3m4-5g8c | `dependency` | false | high | sharp | 0.35.4 | sharp: Vulnerabilities in libheif: GHSA-g89c-p67h-r497 and GHSA-2jg2-4ch7-h545 |
| GHSA-px8p-9vwx-vf98 | `dependency` | false | medium | fflate | 0.8.3 | fflate unzipSync can enter an infinite loop when parsing malformed ZIP64 archives |
| CVE-2026-115570 | `runtime_dependency` | false | high | electron | 44.9.1 | Electron eMudhra intermediate certificate bypass (embedded DSH Desktop runtime) |
| CVE-2026-111497 | `runtime_dependency` | false | critical | node | 24.22.1 | Node.js / Brotli decoder out-of-bounds write (embedded DSH runtime) |

## 4. Plugin-level advisories (mechanism / ecosystem)

These entries concern DSH’s plugin mechanism. None is a third-party-plugin-specific CVE; both are public Discussions reports with no CVE/GHSA and no stated fixed version at snapshot time.

### DSH-DISC-587 — Third-party plugin trust boundary: in-process boot execution and no install verification

- **Scope / plugin-level:** `plugin_ecosystem` — plugin_level: `true` (plugin-mechanism advisory; not a third-party plugin CVE unless stated)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: plugin install and boot trust boundary
- **Kind:** `design-advisory`
- **Affected versions:** All tested releases from 0.1.0-rc.6 through 0.2.2-rc.1; not version-bounded (report comments say the trust model is unchanged)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** unscored (no severity or CVSS assigned by public source)
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-08-14
- **Verification:** `community-reproduced` — Public source analysis by the reporter plus an independent reproduction comment (local, harmless PoC) and a recheck comment on 0.2.2-rc.1. No NVD CVE, GHSA, or OSV advisory was found for this report as of 2026-12-14.
- **Disclosure:** `public-design-advisory` (vendor response: `no-response-recorded`) — Posted publicly in DSH Discussions because the repository has no documented private reporting channel; no maintainer response is recorded in the thread metadata. No embargo was requested in the post.
- **Recall / replacement advice:** Treat third-party DSH plugins/bundles as trusted in-process code: install only reviewed, pinned packages and review their patch/config layers before boot. There is no plugin signature/source verification in the tested releases and no plugin-level recall/yank mechanism; removal/replacement is manual (remove the package from the profile). This is a structural finding; upgrading within the tested 0.2.x line is not documented as a fix.
- **Replacement:** none specified
- **Yank available:** no
- **Related IDs:** DSH-DISC-9977, DSH-DISC-14203
- **Notes:** Plugin-level (ecosystem) entry, not a specific plugin CVE. The full report contains reproduction details; this feed summarizes impact without exploit steps. Related recall/review-flow proposal: DSH-DISC-14203.
- **Sources (2):**
  - [DSH Discussions #587 — [security\] Third-party plugins get full config-tree write access at boot, before any runtime guard — and `dsh plugin add` does no signing/source check](https://github.com/deepseek-ai/deepseek-harness/discussions/587) (discussion)
  - [DSH Discussions #14203 — Proposal: an auditable submit → review → publish flow for DSH plugins](https://github.com/deepseek-ai/deepseek-harness/discussions/14203) (discussion)

### DSH-DISC-9977 — Dynamic plugin node:vm sandbox escape in cordis-host-runner (reported on v0.2.1-alpha.5)

- **Scope / plugin-level:** `plugin_runtime` — plugin_level: `true` (plugin-mechanism advisory; not a third-party plugin CVE unless stated)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/extensions/cordis-host-runner (dynamic plugin vm sandbox)
- **Kind:** `community-report`
- **Affected versions:** Reported on master @ 1517a4d (described as v0.2.1-alpha.5); not version-bounded; no fixed version stated
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** unscored (no severity or CVSS assigned by public source)
- **CWE:** CWE-94
- **Discovered (first public source):** 2026-10-17
- **Verification:** `community-reproduced` — Reporter states the escape was reproduced on the reported revision and links an attachment in the thread. Only one reporter is recorded; no independent confirmation or maintainer response is recorded in the thread metadata. Reporter explicitly characterizes the vm sandbox as a documented design limitation rather than a hidden defect. No CVE assigned in the thread; CVE-2026-116367 is a separate NVD record against an earlier version.
- **Disclosure:** `public-discussion-no-advisory` (vendor response: `no-response-recorded`) — Public DSH Discussion; no CVE/GHSA/OSV advisory found for this report as of 2026-12-14. CVE-2026-116367 is related in file area but differs in reported version and CWE; not merged.
- **Recall / replacement advice:** Treat the dynamic-plugin host vm path as untrusted code execution, not a containment boundary: do not give DSH host credentials or sensitive host access when dynamic plugins are enabled, and run in a disposable environment. No fixed version is stated; upgrade only after confirming an upstream fix. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Related IDs:** CVE-2026-116367, DSH-DISC-587
- **Notes:** Plugin-level (runtime) entry. The report includes a PoC; this feed summarizes impact and does not reproduce any exploit code or steps. CVE-2026-116367 is listed separately as a host-level NVD record (affected up to 0.1.0-rc.5).
- **Sources (1):**
  - [DSH Discussions #9977 — DeepSeek Harness：cordis 动态插件 node:vm 沙箱逃逸导致宿主机任意代码执行](https://github.com/deepseek-ai/deepseek-harness/discussions/9977) (discussion)

## 5. Bundled official package advisories (non-plugin-level)

### DSH-DISC-12376 — dsh-attachment-local exact-pins sharp, blocking deduplication and security updates downstream

- **Scope / plugin-level:** `bundled_package` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh-attachment-local (npm); component: published npm package (sharp dependency pin)
- **Kind:** `supply-chain-advisory`
- **Affected versions:** Reported for @deepseek-ai/dsh-attachment-local 0.2.2-rc.1; affects downstream hosts that also depend on sharp != 0.35.5
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** unscored (no severity or CVSS assigned by public source)
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-11-06
- **Verification:** `community-reproduced` — Reporter provides npm-only reproduction steps (lockfile shows two sharp copies) and a registry-policy failure scenario. No independent confirmation or NVD/GHSA advisory for the pin itself; sharp advisories are tracked separately as GHSA-wq5f-xc86-pv6w and GHSA-rgj7-g3m4-5g8c.
- **Disclosure:** `public-supply-chain-advisory` (vendor response: `no-response-recorded`) — Public DSH Discussion / bug report; no CVE/GHSA for the pin issue. No maintainer response recorded in thread metadata.
- **Recall / replacement advice:** Align the host and DSH copies of sharp to >= 0.35.5 (or use a package-manager override) to avoid two native modules and security-gateway failures. Upstream request: relax the exact pin to a range or peer dependency. Do not recall @deepseek-ai/dsh-attachment-local 0.2.2-rc.1 for this issue; its pinned sharp 0.35.5 is fixed. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Related IDs:** GHSA-wq5f-xc86-pv6w, GHSA-rgj7-g3m4-5g8c, CVE-2026-96889
- **Notes:** Non-plugin-level: bundled official package supply-chain advisory. Included because it affects downstream plugin/host installability and recall/replacement decisions.
- **Sources (2):**
  - [DSH Discussions #12376 — [Bug\] dsh-attachment-local 把 sharp 精确锁定，下游宿主无法去重：安装期即出现两份原生模块，且会被安全网关 403 阻断](https://github.com/deepseek-ai/deepseek-harness/discussions/12376) (discussion)
  - [sharp advisory GHSA-wq5f-xc86-pv6w (librsvg CVE-2026-96889)](https://github.com/advisories/GHSA-wq5f-xc86-pv6w) (ghsa)

### DSH-DISC-6004 — Path traversal in @deepseek-ai/dsh-storage-json 0.1.5-alpha.1 legacy bootstrap

- **Scope / plugin-level:** `bundled_package` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh-storage-json (npm); component: packages/storage/storage-json (bootstrapLegacyUnit)
- **Kind:** `community-report`
- **Affected versions:** 0.1.5-alpha.1 and possibly earlier (reporter; no fixed version stated as of report date)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** medium — CVSS 3.1 base score 5.5 (CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N); source: reporter self-assessed in DSH Discussions #6004; CVSS 4.0 5.1 (CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N)
- **CWE:** CWE-22, CWE-73
- **Discovered (first public source):** 2026-09-09
- **Verification:** `community-source-reviewed` — Reporter analysis plus an independent commenter claiming a line-by-line source review at master 5dda764 / 0.1.5-alpha.1 and confirming the vulnerability. No NVD CVE, GHSA, or OSV advisory was found for this report as of 2026-12-14; no vendor fix is recorded in the thread metadata.
- **Disclosure:** `public-discussion-no-advisory` (vendor response: `no-response-recorded`) — Public DSH Discussion; no CVE/GHSA/OSV advisory found as of 2026-12-14. No maintainer response is recorded in the thread metadata.
- **Recall / replacement advice:** No fixed version is stated as of the report. Upgrade @deepseek-ai/dsh-storage-json beyond 0.1.5-alpha.1 only after confirming an upstream fix; avoid migrating legacy per-record storage from untrusted sources. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level: bundled official package. No CVE/GHSA/OSV record found; listed as a public-source community report.
- **Sources (1):**
  - [DSH Discussions #6004 — [Security\]Path traversal / arbitrary file write in `@deepseek-ai/dsh-storage-json` 0.1.5-alpha.1 legacy bootstrap (unvalidated record key)](https://github.com/deepseek-ai/deepseek-harness/discussions/6004) (discussion)

### CVE-2026-82533 — DeepSeek Harness local control-plane authentication bypass (Host header)

- **Scope / plugin-level:** `bundled_package` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/client/connection; published packages: @deepseek-ai/dsh-client-connection
- **Kind:** `cve`
- **Affected versions:** < 0.1.2-alpha.1 (all releases before 0.1.2-alpha.1)
- **Fixed version:** 0.1.2-alpha.1
- **Severity / CVSS:** critical — CVSS 3.1 base score 9.6 (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H); source: disclosure@vulncheck.com (secondary); CVSS 4.0 9.4 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-807
- **Discovered (first public source):** 2026-09-08
- **Verification:** `authoritative-nvd` — NVD record published 2026-09-08 (status: Deferred); corroborated by GitHub-reviewed GHSA-8m2g-8cgm-3vcp with an npm package range and by OSV. Primary CVSS is NVD v3.1 (9.6, secondary source disclosure@vulncheck.com); NVD v4.0 (9.4) is also recorded.
- **Disclosure:** `public-cve` (vendor response: `fix-referenced`) — Public CVE and GitHub-reviewed GHSA; NVD references the fix commit 3e24087 and the dsh-v0.1.2-alpha.1 release.
- **Recall / replacement advice:** Upgrade @deepseek-ai/dsh (and @deepseek-ai/dsh-client-connection) to >= 0.1.2-alpha.1. Do not expose the local control-plane port through tunnels, SSH forwards, or reverse proxies. Advisory-only: no plugin-level yank/recall mechanism is available.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level: bundled official DSH package / host control plane. This is the only NVD DSH CVE with a package-version range in a GitHub-reviewed GHSA.
- **Sources (5):**
  - [NVD — CVE-2026-82533](https://nvd.nist.gov/vuln/detail/CVE-2026-82533) (nvd)
  - [GitHub Advisory — GHSA-8m2g-8cgm-3vcp](https://github.com/advisories/GHSA-8m2g-8cgm-3vcp) (ghsa)
  - [OSV — GHSA-8m2g-8cgm-3vcp](https://osv.dev/vulnerability/GHSA-8m2g-8cgm-3vcp) (osv)
  - [DSH release dsh-v0.1.2-alpha.1](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.1.2-alpha.1) (vendor-release)
  - [Vendor fix commit 3e24087](https://github.com/deepseek-ai/deepseek-harness/commit/3e24087bfaeabe40b58ba2f7b936895b8f93fe27) (vendor-commit)

## 6. Host / runtime advisories (non-plugin-level)

### CVE-2026-155214 — DSH sandbox-local profile link following (up to 0.3.0-rc.3)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/sandbox/sandbox-local/src/profiles.ts
- **Kind:** `cve`
- **Affected versions:** <= 0.3.0-rc.3 (NVD: up to 0.3.0-rc.3; OSV lists 0.3.0-rc.1/rc.2/rc.3)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** low — CVSS 3.1 base score 3.3 (CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N); source: cna@vuldb.com (secondary); CVSS 4.0 1.9 (CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-59
- **Discovered (first public source):** 2026-12-18
- **Verification:** `authoritative-nvd` — NVD record published 2026-12-18 (status: Deferred); GHSA-2cr2-mhc2-cvqc mirrors the record (unreviewed). Primary CVSS is v3.1 (3.3, low, VulDB secondary); NVD v4.0 (1.9, low) is also recorded. OSV lists Git ranges covering 0.3.0-rc.1 through 0.3.0-rc.3 and cites a public proof of concept.
- **Disclosure:** `public-cve` (vendor response: `unknown`) — Public CVE via VulDB and NVD; GHSA-2cr2-mhc2-cvqc is an unreviewed mirror. The record references a public proof-of-concept repository; this feed intentionally does not link or reproduce it.
- **Recall / replacement advice:** No fixed version is stated. Upgrade to a release newer than 0.3.0-rc.3 only after confirming an upstream fix; do not rely on the local sandbox profile boundary for untrusted local code. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host sandbox-local profile handling).
- **Sources (2):**
  - [NVD — CVE-2026-155214](https://nvd.nist.gov/vuln/detail/CVE-2026-155214) (nvd)
  - [GitHub Advisory — GHSA-2cr2-mhc2-cvqc](https://github.com/advisories/GHSA-2cr2-mhc2-cvqc) (ghsa)

### CVE-2026-150619 — DSH macOS Seatbelt profile information disclosure (up to 0.2.3-alpha.4)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/sandbox/sandbox-local/src/profiles.ts
- **Kind:** `cve`
- **Affected versions:** <= 0.2.3-alpha.4 (NVD: up to 0.2.3-alpha.4)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** medium — CVSS 3.1 base score 4.3 (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N); source: cna@vuldb.com (secondary); CVSS 4.0 2.1 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-200, CWE-284
- **Discovered (first public source):** 2026-12-13
- **Verification:** `authoritative-nvd` — NVD record published 2026-12-13 (status: Deferred); GHSA-pcwh-62r9-5qxh mirrors the record. Primary CVSS is v3.1 (4.3, medium, VulDB primary); NVD v4.0 (2.1, low) is also recorded. NVD references DSH Discussions #13799 and says the vendor was contacted early (no outcome stated).
- **Disclosure:** `public-cve` (vendor response: `contacted-response-unknown`) — Public CVE and public DSH Discussion #13799; NVD status Deferred.
- **Recall / replacement advice:** No fixed version is stated. Upgrade after confirming an upstream fix; on macOS do not rely on workspace-write to protect parent-process environment secrets. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host sandbox on macOS).
- **Sources (3):**
  - [NVD — CVE-2026-150619](https://nvd.nist.gov/vuln/detail/CVE-2026-150619) (nvd)
  - [GitHub Advisory — GHSA-pcwh-62r9-5qxh](https://github.com/advisories/GHSA-pcwh-62r9-5qxh) (ghsa)
  - [DSH Discussions #13799 — [Security\] Sandboxed tool process can read the dsh parent environment (provider keys), bypassing env scrubbing](https://github.com/deepseek-ai/deepseek-harness/discussions/13799) (discussion)

### DSH-DISC-15079 — dsh web: sandboxed agent can reach the in-memory launch token via SIGUSR1 inspector (reported on 0.2.2-rc.5)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: dsh web host / browser launch token / sandbox process boundary
- **Kind:** `community-report`
- **Affected versions:** Reported on @deepseek-ai/dsh 0.2.2-rc.5 (Linux, Landlock runner); bwrap deployments with --unshare-pid are not affected by this path; Landlock/Seatbelt do not isolate process visibility. Not version-bounded; no fixed version stated.
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** unscored (no severity or CVSS assigned by public source)
- **CWE:** CWE-269, CWE-863, CWE-522
- **Discovered (first public source):** 2026-12-07
- **Verification:** `community-reproduced` — Public report with high-level reproduction (no payload) and observed 401 vs 303 auth responses; the reporter states the full approval bypass was not tested and that other control-plane consequences were recorded in earlier reports. No comments or independent confirmation; no maintainer response recorded. No NVD CVE, GHSA or OSV advisory found for this report; 0.3.0-rc.2 and 0.3.0-rc.3 release notes name no fix.
- **Disclosure:** `public-discussion-no-advisory` (vendor response: `no-response-recorded`) — Public DSH Discussion #15079; no CVE/GHSA/OSV advisory found as of the snapshot. Published because the repository has no SECURITY.md and private vulnerability reporting is disabled (see disclosure_process). No maintainer response recorded in thread metadata.
- **Recall / replacement advice:** No fixed version is stated. For dsh web on Linux Landlock or macOS Seatbelt deployments, disable SIGUSR1 inspector activation on the main process (for example NODE_OPTIONS=--disable-sigusr1) and prefer a sandbox backend with a private PID namespace (bwrap --unshare-pid) where available. Do not rely on the agent sandbox as a boundary against owner-control-plane escalation. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level host report; does not change the third-party plugin-specific CVE count (0). The report references prior disclosures (#14253, #8887/#8678, #15025) that are not separately curated in this seed. Summary omits reproduction steps and payload.
- **Sources (1):**
  - [DSH Discussions #15079 — [安全\] dsh web：agent 通过 SIGUSR1/Node inspector 获取 launch token，越权成为 owner 审批者](https://github.com/deepseek-ai/deepseek-harness/discussions/15079) (discussion)

### DSH-DISC-14801 — workspace-write sandbox escape via hardlink aliasing (reported 0.2.2-rc.5 / 0.2.3-alpha.3)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/sandbox/sandbox-local
- **Kind:** `community-report`
- **Affected versions:** Reported tested on 0.2.2-rc.5 and 0.2.3-alpha.3; reporter assumes earlier 0.2.x affected. No fixed version stated.
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** medium — CVSS 3.1 base score 5.9 (CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:C/C:N/I:H/A:N); source: reporter self-assessed in DSH Discussions #14801
- **CWE:** CWE-59, CWE-693
- **Discovered (first public source):** 2026-12-03
- **Verification:** `community-reproduced` — Reporter provides reproduction details and request logs; no independent confirmation or maintainer response recorded in thread metadata. No NVD CVE, GHSA, or OSV advisory found for this report as of 2026-12-14.
- **Disclosure:** `public-discussion-no-advisory` (vendor response: `no-response-recorded`) — Public DSH Discussion; no CVE/GHSA/OSV advisory found as of 2026-12-14. No maintainer response recorded.
- **Recall / replacement advice:** No fixed version is stated. Upgrade to a release newer than 0.2.3-alpha.3 only after confirming an upstream fix; avoid untrusted hardlinks in workspaces and do not treat workspace-write as a hard boundary against hardlink aliasing. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level host sandbox report. The report links a PoC repository; this feed does not link or reproduce it. Range start 0.2.0-0 reflects the reporter’s statement that earlier 0.2.x is assumed affected; only 0.2.2-rc.5 and 0.2.3-alpha.3 were tested.
- **Sources (1):**
  - [DSH Discussions #14801 — Security report: workspace-write sandbox escape via hardlink aliasing (0.2.3-alpha.3)](https://github.com/deepseek-ai/deepseek-harness/discussions/14801) (discussion)

### CVE-2026-142226 — DSH experimental inspector RCE via unauthenticated CDP WebSocket (through 0.2.3-alpha.3)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/experimental/inspector
- **Kind:** `cve`
- **Affected versions:** <= 0.2.3-alpha.3 (NVD: through 0.2.3-alpha.3)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** high — CVSS 3.1 base score 7.5 (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H); source: disclosure@vulncheck.com (secondary); CVSS 4.0 7.7 (CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-1385
- **Discovered (first public source):** 2026-12-02
- **Verification:** `authoritative-nvd` — NVD record published 2026-12-02 (status: Deferred); GHSA-57f4-hq9x-xg3f mirrors the record. Primary CVSS is v3.1 (7.5, high, NVD secondary source disclosure@vulncheck.com); NVD v4.0 (7.7, high) is also recorded. No fixed version is named in the sources.
- **Disclosure:** `public-cve` (vendor response: `unknown`) — Public CVE (VulnCheck); NVD status Deferred; no fixed version named. No vendor-response outcome is stated in NVD.
- **Recall / replacement advice:** Avoid exposing the experimental inspector; upgrade to a release newer than 0.2.3-alpha.3 only after confirming the fix (no fixed version is named). Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (experimental host inspector).
- **Sources (2):**
  - [NVD — CVE-2026-142226](https://nvd.nist.gov/vuln/detail/CVE-2026-142226) (nvd)
  - [GitHub Advisory — GHSA-57f4-hq9x-xg3f](https://github.com/advisories/GHSA-57f4-hq9x-xg3f) (ghsa)

### CVE-2026-82033 — DSH web profile HTTP/WebSocket RPC missing authentication

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: web profile HTTP/WebSocket RPC control plane
- **Kind:** `cve`
- **Affected versions:** < 0.1.2-alpha.2 (prior to 0.1.2-alpha.2)
- **Fixed version:** 0.1.2-alpha.2
- **Severity / CVSS:** high — CVSS 3.1 base score 8.4 (CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); source: disclosure@vulncheck.com (secondary); CVSS 4.0 8.6 (CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-306
- **Discovered (first public source):** 2026-11-04
- **Verification:** `authoritative-nvd` — NVD record published 2026-11-04 (status: Deferred); NVD references the fix commit 3e24087 and the dsh-v0.1.2-alpha.2 release. GHSA-h3m7-c9pq-7995 mirrors the record. Primary CVSS is NVD v3.1 (8.4, secondary source disclosure@vulncheck.com); NVD v4.0 (8.6) is also recorded.
- **Disclosure:** `public-cve` (vendor response: `fix-referenced`) — Public CVE; NVD references the vendor fix commit and release. No SECURITY.md or private reporting channel was available (see disclosure_process).
- **Recall / replacement advice:** Upgrade to >= 0.1.2-alpha.2. Treat the local RPC control plane as sensitive and do not rely on loopback binding as authentication. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host RPC control plane).
- **Sources (4):**
  - [NVD — CVE-2026-82033](https://nvd.nist.gov/vuln/detail/CVE-2026-82033) (nvd)
  - [GitHub Advisory — GHSA-h3m7-c9pq-7995](https://github.com/advisories/GHSA-h3m7-c9pq-7995) (ghsa)
  - [DSH release dsh-v0.1.2-alpha.2](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.1.2-alpha.2) (vendor-release)
  - [Vendor fix commit 3e24087](https://github.com/deepseek-ai/deepseek-harness/commit/3e24087bfaeabe40b58ba2f7b936895b8f93fe27) (vendor-commit)

### CVE-2026-116367 — DSH cordis-host-runner sandbox createContext issue (up to 0.1.0-rc.5)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/extensions/cordis-host-runner/src/sandbox.ts
- **Kind:** `cve`
- **Affected versions:** <= 0.1.0-rc.5 (NVD: up to 0.1.0-rc.5)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** medium — CVSS 3.1 base score 6.3 (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L); source: cna@vuldb.com (secondary); CVSS 4.0 5.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-264, CWE-265
- **Discovered (first public source):** 2026-10-26
- **Verification:** `authoritative-nvd` — NVD record published 2026-10-26 (status: Deferred); GHSA-87qr-qp63-3pcq mirrors the record. Primary CVSS is v3.1 (6.3, medium, VulDB secondary); NVD v4.0 (5.3, medium) is also recorded. NVD description states the vendor did not respond.
- **Disclosure:** `public-cve` (vendor response: `no-response-reported`) — Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.
- **Recall / replacement advice:** No fixed version is stated. Upgrade after confirming an upstream fix; do not treat the dynamic plugin vm sandbox as a containment boundary (see DSH-DISC-9977). Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Related IDs:** DSH-DISC-9977
- **Notes:** Non-plugin-level CVE record. Related to plugin runtime, but reported against a different version/CWE than DSH-DISC-9977; not merged.
- **Sources (2):**
  - [NVD — CVE-2026-116367](https://nvd.nist.gov/vuln/detail/CVE-2026-116367) (nvd)
  - [GitHub Advisory — GHSA-87qr-qp63-3pcq](https://github.com/advisories/GHSA-87qr-qp63-3pcq) (ghsa)

### CVE-2026-116368 — DSH browser-auth improper authorization (up to 0.2.0-rc.2)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/client/connection (browser-auth)
- **Kind:** `cve`
- **Affected versions:** <= 0.2.0-rc.2 (NVD: up to 0.2.0-rc.2)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** high — CVSS 3.1 base score 7.3 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L); source: cna@vuldb.com (secondary); CVSS 4.0 6.9 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-266, CWE-285
- **Discovered (first public source):** 2026-10-26
- **Verification:** `authoritative-nvd` — NVD record published 2026-10-26 (status: Deferred); GHSA-4m7q-ghvx-6vx5 mirrors the record. Primary CVSS is v3.1 (7.3, high, VulDB secondary); NVD v4.0 (6.9, medium) is also recorded. NVD description states the vendor did not respond.
- **Disclosure:** `public-cve` (vendor response: `no-response-reported`) — Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.
- **Recall / replacement advice:** No fixed version is stated. Upgrade after confirming an upstream fix; restrict exposure of browser-auth endpoints. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host browser auth).
- **Sources (2):**
  - [NVD — CVE-2026-116368](https://nvd.nist.gov/vuln/detail/CVE-2026-116368) (nvd)
  - [GitHub Advisory — GHSA-4m7q-ghvx-6vx5](https://github.com/advisories/GHSA-4m7q-ghvx-6vx5) (ghsa)

### CVE-2026-95182 — DSH untrusted search path at commit c291e796

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: host runtime (commit c291e796)
- **Kind:** `cve`
- **Affected versions:** commit c291e796 (no release range stated in NVD/GHSA)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** critical — CVSS 3.1 base score 10 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H); source: 134c704f-9b21-4f2e-91b3-4a467353bcc0 (secondary)
- **CWE:** CWE-426
- **Discovered (first public source):** 2026-10-16
- **Verification:** `authoritative-nvd` — NVD record published 2026-10-16 (status: Deferred); CVSS v3.1 (10.0, critical) from NVD secondary source. GHSA-g5wx-c65h-w9px mirrors the record. No vendor release is named in the sources.
- **Disclosure:** `public-cve` (vendor response: `unknown`) — Public CVE; NVD status Deferred. NVD references public PoC artifacts; this feed intentionally does not link or reproduce them.
- **Recall / replacement advice:** No fixed release is named in the public record. Track upstream and verify a fix before relying on a newer release; avoid opening untrusted executable files in affected builds. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level. The record targets a development commit (c291e796); this feed does not map it to a release range.
- **Sources (2):**
  - [NVD — CVE-2026-95182](https://nvd.nist.gov/vuln/detail/CVE-2026-95182) (nvd)
  - [GitHub Advisory — GHSA-g5wx-c65h-w9px](https://github.com/advisories/GHSA-g5wx-c65h-w9px) (ghsa)

### CVE-2026-95183 — DSH context-compaction prompt injection at commit c291e796

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: context compaction (commit c291e796)
- **Kind:** `cve`
- **Affected versions:** commit c291e796 (no release range stated in NVD/GHSA)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** high — CVSS 3.1 base score 8.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H); source: 134c704f-9b21-4f2e-91b3-4a467353bcc0 (secondary)
- **CWE:** CWE-94
- **Discovered (first public source):** 2026-10-16
- **Verification:** `authoritative-nvd` — NVD record published 2026-10-16 (status: Deferred); CVSS v3.1 (8.8, high) from NVD secondary source. GHSA-8rmg-g7v9-j8x6 mirrors the record. No vendor release is named.
- **Disclosure:** `public-cve` (vendor response: `unknown`) — Public CVE; NVD status Deferred. NVD references a public gist; this feed intentionally does not link or reproduce it.
- **Recall / replacement advice:** No fixed release is named in the public record. Treat external content as untrusted input; verify upstream fix status before relying on a newer release. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level; commit-pinned record.
- **Sources (2):**
  - [NVD — CVE-2026-95183](https://nvd.nist.gov/vuln/detail/CVE-2026-95183) (nvd)
  - [GitHub Advisory — GHSA-8rmg-g7v9-j8x6](https://github.com/advisories/GHSA-8rmg-g7v9-j8x6) (ghsa)

### CVE-2026-108788 — DSH sandbox spawn profile issue (up to 0.1.1-rc.2)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: sandbox spawn (profile handling)
- **Kind:** `cve`
- **Affected versions:** <= 0.1.1-rc.2 (NVD: up to 0.1.1-rc.2)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** medium — CVSS 3.1 base score 5.3 (CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L); source: cna@vuldb.com (secondary); CVSS 4.0 1.9 (CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-264, CWE-265
- **Discovered (first public source):** 2026-10-12
- **Verification:** `authoritative-nvd` — NVD record published 2026-10-12 (status: Deferred); GHSA-5mvr-2xwh-9v9q mirrors the record. Primary CVSS is v3.1 (5.3, medium, VulDB secondary); NVD v4.0 (1.9, low) is also recorded. NVD description states the vendor did not respond.
- **Disclosure:** `public-cve` (vendor response: `no-response-reported`) — Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.
- **Recall / replacement advice:** No fixed version is stated. Upgrade after confirming an upstream fix; review profile handling before running untrusted profiles. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host sandbox).
- **Sources (2):**
  - [NVD — CVE-2026-108788](https://nvd.nist.gov/vuln/detail/CVE-2026-108788) (nvd)
  - [GitHub Advisory — GHSA-5mvr-2xwh-9v9q](https://github.com/advisories/GHSA-5mvr-2xwh-9v9q) (ghsa)

### CVE-2026-108789 — DSH workflow worker behavioral-workflow enforcement issue (up to 0.1.1-rc.2)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: dsh-workflow-worker-thread
- **Kind:** `cve`
- **Affected versions:** <= 0.1.1-rc.2 (NVD: up to 0.1.1-rc.2)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** medium — CVSS 3.1 base score 5.5 (CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:L); source: cna@vuldb.com (secondary); CVSS 4.0 2 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-840, CWE-841
- **Discovered (first public source):** 2026-10-12
- **Verification:** `authoritative-nvd` — NVD record published 2026-10-12 (status: Deferred); GHSA-wc99-rg5g-w3c8 mirrors the record. Primary CVSS is v3.1 (5.5, medium, VulDB secondary); NVD v4.0 (2.0, low) is also recorded. NVD references DSH Discussions #243 and states the vendor did not respond.
- **Disclosure:** `public-cve` (vendor response: `no-response-reported`) — Public CVE via VulDB and public DSH Discussion #243; NVD status Deferred; vendor non-response stated.
- **Recall / replacement advice:** No fixed version is stated. Upgrade after confirming an upstream fix; do not treat workflow worker threads as a sandbox boundary. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host workflow worker).
- **Sources (3):**
  - [NVD — CVE-2026-108789](https://nvd.nist.gov/vuln/detail/CVE-2026-108789) (nvd)
  - [GitHub Advisory — GHSA-wc99-rg5g-w3c8](https://github.com/advisories/GHSA-wc99-rg5g-w3c8) (ghsa)
  - [DSH Discussions #243 — Security: workflow tool vm escape via injected host-realm functions (user-privilege file/network access, sandbox bypass)](https://github.com/deepseek-ai/deepseek-harness/discussions/243) (discussion)

### CVE-2026-101078 — DSH Landlock sandbox backend isolation weakness (up to 0.1.7-rc.2)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/sandbox/sandbox-local (Landlock backend)
- **Kind:** `cve`
- **Affected versions:** <= 0.1.7-rc.2 (NVD: up to 0.1.7-rc.2)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** medium — CVSS 3.1 base score 6.3 (CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:L); source: cna@vuldb.com (secondary); CVSS 4.0 1.9 (CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-653
- **Discovered (first public source):** 2026-09-28
- **Verification:** `authoritative-nvd` — NVD record published 2026-09-28 (status: Deferred); GHSA-23q9-h232-4q79 mirrors the record. Primary CVSS is v3.1 (6.3, medium, VulDB secondary); NVD v4.0 (1.9, low) is also recorded. NVD description states the vendor was contacted and did not respond.
- **Disclosure:** `public-cve` (vendor response: `no-response-reported`) — Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.
- **Recall / replacement advice:** No fixed version is stated. Upgrade to a release newer than 0.1.7-rc.2 only after confirming the fix; do not treat the Landlock backend as a hard boundary for untrusted local code. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host sandbox backend).
- **Sources (2):**
  - [NVD — CVE-2026-101078](https://nvd.nist.gov/vuln/detail/CVE-2026-101078) (nvd)
  - [GitHub Advisory — GHSA-23q9-h232-4q79](https://github.com/advisories/GHSA-23q9-h232-4q79) (ghsa)

### CVE-2026-101102 — DSH code-mode run_code sandbox issue (up to 0.1.0-rc.7)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: code-mode sandbox (run_code)
- **Kind:** `cve`
- **Affected versions:** <= 0.1.0-rc.7 (NVD: up to 0.1.0-rc.7)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** medium — CVSS 3.1 base score 6.3 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L); source: cna@vuldb.com (secondary); CVSS 4.0 5.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-264, CWE-265
- **Discovered (first public source):** 2026-09-28
- **Verification:** `authoritative-nvd` — NVD record published 2026-09-28 (status: Deferred); GHSA-m9ww-cpfc-8cf2 mirrors the record. Primary CVSS is v3.1 (6.3, medium, VulDB secondary); NVD v4.0 (5.3, medium) is also recorded. NVD description states the vendor did not respond and cites DSH design notes saying the worker is not a security boundary.
- **Disclosure:** `public-cve` (vendor response: `no-response-reported`) — Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.
- **Recall / replacement advice:** No fixed version is stated. Upgrade after confirming an upstream fix; do not run code-mode with host credentials or rely on the worker as an isolation boundary. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host code-mode worker).
- **Sources (2):**
  - [NVD — CVE-2026-101102](https://nvd.nist.gov/vuln/detail/CVE-2026-101102) (nvd)
  - [GitHub Advisory — GHSA-m9ww-cpfc-8cf2](https://github.com/advisories/GHSA-m9ww-cpfc-8cf2) (ghsa)

### CVE-2026-101131 — DSH E2B integration untrusted input in security decision (up to 0.1.5-rc.3)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/e2b/e2b
- **Kind:** `cve`
- **Affected versions:** <= 0.1.5-rc.3 (NVD: up to 0.1.5-rc.3)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** low — CVSS 3.1 base score 3.3 (CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N); source: cna@vuldb.com (primary); CVSS 4.0 1.9 (CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-20, CWE-807
- **Discovered (first public source):** 2026-09-28
- **Verification:** `authoritative-nvd` — NVD record published 2026-09-28 (status: Deferred); GHSA-vcc3-4jvw-qx89 mirrors the record. Primary CVSS is v3.1 (3.3, low, VulDB primary); NVD v4.0 (1.9, low) is also recorded. NVD description states the vendor did not respond.
- **Disclosure:** `public-cve` (vendor response: `no-response-reported`) — Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.
- **Recall / replacement advice:** Low severity; no fixed version is stated. Upgrade after confirming an upstream fix; avoid exposing E2B credentials to untrusted local environments. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level (host E2B integration).
- **Sources (2):**
  - [NVD — CVE-2026-101131](https://nvd.nist.gov/vuln/detail/CVE-2026-101131) (nvd)
  - [GitHub Advisory — GHSA-vcc3-4jvw-qx89](https://github.com/advisories/GHSA-vcc3-4jvw-qx89) (ghsa)

### CVE-2026-101132 — DSH bundle patch path traversal in loadProfile (up to 0.1.7-rc.2)

- **Scope / plugin-level:** `host` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @deepseek-ai/dsh (npm); component: packages/boot/app-boot (bundle patch handler)
- **Kind:** `cve`
- **Affected versions:** <= 0.1.7-rc.2 (NVD: up to 0.1.7-rc.2)
- **Fixed version:** none stated in public source (see recall advice / notes)
- **Severity / CVSS:** low — CVSS 3.1 base score 3.1 (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N); source: cna@vuldb.com (secondary); CVSS 4.0 1.3 (CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-22
- **Discovered (first public source):** 2026-09-28
- **Verification:** `authoritative-nvd` — NVD record published 2026-09-28 (status: Deferred); GHSA-rh7q-h525-wx9f mirrors the record. Primary CVSS is v3.1 (3.1, low, VulDB secondary); NVD v4.0 (1.3, low) is also recorded. NVD references DSH Discussions #3354 as the public report and states the vendor did not respond.
- **Disclosure:** `public-cve` (vendor response: `no-response-reported`) — Public CVE via VulDB and public DSH Discussion #3354; NVD status Deferred; vendor non-response stated.
- **Recall / replacement advice:** No fixed version is stated. Upgrade after upstream confirmation; do not install untrusted bundles or rely on bundle patch paths being confined. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **Notes:** Non-plugin-level, but directly relevant to how plugins/bundles are installed.
- **Sources (3):**
  - [NVD — CVE-2026-101132](https://nvd.nist.gov/vuln/detail/CVE-2026-101132) (nvd)
  - [GitHub Advisory — GHSA-rh7q-h525-wx9f](https://github.com/advisories/GHSA-rh7q-h525-wx9f) (ghsa)
  - [DSH Discussions #3354 — [Security\]DeepSeek Harness `dsh.bundle.patch` 清单字段路径遍历，可读取 bundle 包目录之外的任意 YAML/JSON 文件](https://github.com/deepseek-ai/deepseek-harness/discussions/3354) (discussion)

### CVE-2026-115570 — Electron eMudhra intermediate certificate bypass (embedded DSH Desktop runtime)

- **Scope / plugin-level:** `runtime_dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** electron (npm); component: embedded Electron runtime (DSH Desktop)
- **Kind:** `runtime-advisory`
- **Affected versions:** Electron < 42.11.16; >= 43.0.0-alpha.1 < 43.8.1; >= 44.0.0-alpha.1 < 44.9.1; >= 45.0.0-alpha.1 < 45.0.0-beta.6. DSH Desktop 0.1.5-alpha.1–0.2.3-alpha.1 resolve Electron 44.0.0/44.7.0; DSH 0.2.3-alpha.2 onward resolves 44.11.5.
- **Fixed version:** 44.9.1 (all fixed branches in source: 42.11.16, 43.8.1, 44.9.1, 45.0.0-beta.6)
- **Severity / CVSS:** high — CVSS 3.1 base score 7.4 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N); source: security-advisories@github.com (secondary)
- **CWE:** CWE-299
- **Discovered (first public source):** 2026-10-23
- **Verification:** `authoritative-nvd` — NVD record published 2026-10-23 (status: Awaiting Analysis); GHSA-jr5w-w6x2-84p9 (high, CVSS 7.4 from GitHub) publishes the npm electron ranges and fixed versions; OSV returns GHSA-jr5w-w6x2-84p9 for electron@44.7.0 and no advisory for electron@44.11.5. DSH release-tag matrix: 0.1.5-alpha.1–0.2.3-alpha.1 declare/lock Electron 44.0.0 or 44.7.0; 0.2.3-alpha.2 onward (including 0.3.0-rc.3) locks Electron 44.11.5.
- **Disclosure:** `public-cve` (vendor response: `fix-referenced`) — Public CVE, GitHub advisory GHSA-jr5w-w6x2-84p9, and upstream Electron releases (42.11.16, 43.8.1, 44.9.1, 45.0.0-beta.6). DSH fixed its bundled Electron in 0.2.3-alpha.2 (44.11.5). No DSH SECURITY.md or private reporting channel was available (see disclosure_process).
- **Recall / replacement advice:** Use DSH Desktop releases from 0.2.3-alpha.2 onward (Electron 44.11.5) or later; older DSH Desktop builds 0.1.5-alpha.1–0.2.3-alpha.1 resolve Electron 44.0.0/44.7.0 and are affected. Verify the actual bundled Electron version; do not rely on TLS interception being blocked. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** DSH Desktop 0.1.5-alpha.1–0.2.3-alpha.1 declare/lock Electron 44.0.0/44.7.0 (< 44.9.1, affected); 0.2.3-alpha.2 onward (including 0.3.0-rc.3) resolve Electron 44.11.5 (fixed). DSH Discussion #13537 is titled CVE-2026-115570 but has no technical content.
  - Pinned/reported version: `44.7.0`
  - Release-verified affected DSH versions (31): 0.1.5-alpha.1, 0.1.5-alpha.2, 0.1.5-rc.1, 0.1.5-rc.2, 0.1.5-rc.3, 0.1.6-alpha.1, 0.1.6-alpha.2, 0.1.7-alpha.1, 0.1.7-alpha.2, 0.1.7-rc.1, 0.1.7-rc.2, 0.2.0-rc.1, 0.2.0-rc.2, 0.2.1-alpha.1, 0.2.1-alpha.2, 0.2.1-alpha.3, 0.2.1-alpha.4, 0.2.1-alpha.5, 0.2.1-rc.1, 0.2.1-rc.2, 0.2.1-rc.3, 0.2.1-rc.4, 0.2.1-rc.5, 0.2.2-alpha.2, 0.2.2-alpha.3, 0.2.2-rc.1, 0.2.2-rc.2, 0.2.2-rc.3, 0.2.2-rc.4, 0.2.2-rc.5, 0.2.3-alpha.1
  - Release-verified fixed / not-matched DSH versions (13): 0.2.3-alpha.2, 0.2.3-alpha.3, 0.2.3-alpha.4, 0.3.0-alpha.1, 0.3.0-rc.1, 0.3.0-rc.2, 0.3.0-rc.3, 0.3.0-rc.4, 0.3.0-rc.5, 0.4.0-alpha.1, 0.4.0-alpha.2, 0.4.0-alpha.3, 0.4.0-rc.1
- **Notes:** Non-plugin-level runtime dependency. Electron 44.7.0 bundles Node 24.21.0 and Electron 44.11.5 bundles Node 24.22.3; the DSH upgrade therefore also moves the embedded Node runtime above the CVE-2026-111497 fix line (24.22.1). NVD has not independently analyzed the record (status Awaiting Analysis); CVSS is from GitHub. DSH release-tag evidence is in raw/releases.json.
- **Sources (8):**
  - [NVD — CVE-2026-115570](https://nvd.nist.gov/vuln/detail/CVE-2026-115570) (nvd)
  - [GitHub Advisory — GHSA-jr5w-w6x2-84p9](https://github.com/advisories/GHSA-jr5w-w6x2-84p9) (ghsa)
  - [OSV — GHSA-jr5w-w6x2-84p9](https://osv.dev/vulnerability/GHSA-jr5w-w6x2-84p9) (osv)
  - [Electron release metadata (bundled Node versions)](https://releases.electronjs.org/releases.json) (runtime-metadata)
  - [DSH release dsh-v0.2.2-rc.5 (electron ^44.7.0)](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.2.2-rc.5) (vendor-release)
  - [DSH release dsh-v0.2.3-alpha.2 (electron ^44.11.5)](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.2.3-alpha.2) (vendor-release)
  - [DSH v0.2.2-rc.5 pnpm-lock.yaml (electron 44.7.0)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.2.2-rc.5/pnpm-lock.yaml) (release-lockfile)
  - [DSH v0.3.0-rc.3 pnpm-lock.yaml (electron 44.11.5)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### CVE-2026-111497 — Node.js / Brotli decoder out-of-bounds write (embedded DSH runtime)

- **Scope / plugin-level:** `runtime_dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** node (runtime); component: embedded Node.js runtime (Desktop/Electron)
- **Kind:** `runtime-advisory`
- **Affected versions:** Node.js < 22.23.4; >= 23.0.0 < 24.22.1; >= 25.0.0 < 26.12.1 (Node CPE ranges in NVD; Brotli 1.0.3–1.2.0). DSH Desktop 0.2.1-rc.2 reported Node 24.21.0.
- **Fixed version:** 24.22.1 (all fixed branches in source: 22.23.4, 24.22.1, 26.12.1)
- **Severity / CVSS:** critical — CVSS 3.1 base score 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); source: nvd@nist.gov (primary); CVSS 4.0 9.2 (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X)
- **CWE:** CWE-252, CWE-787
- **Discovered (first public source):** 2026-10-22
- **Verification:** `authoritative-nvd` — NVD record published 2026-10-22, status: Analyzed. Primary CVSS is NVD v3.1 (9.8, critical); NVD v4.0 (9.2, critical) is also recorded. GHSA-9v8h-qqgm-4m35 covers the same issue. Node CPE ranges and fixed versions are taken from NVD configurations; the DSH embedded version is from DSH Discussions #10625. Release-tag runtime matrix (Electron release metadata): Electron 44.0.0 → Node 24.18.1 and Electron 44.7.0 → Node 24.21.0 are inside the affected 24.x range; Electron 44.11.5 → Node 24.22.3 is fixed. DSH 0.2.3-alpha.2 onward (including 0.3.0-rc.3) resolves Electron 44.11.5.
- **Disclosure:** `public-cve` (vendor response: `fix-referenced`) — Public CVE and GHSA; Node security releases are referenced by NVD; DSH exposure was raised publicly in DSH Discussions #10625. DSH resolves the affected Electron/Node pairing from 0.2.3-alpha.2 onward; 0.3.0-rc.3 is verified through its release-tag lockfile.
- **Recall / replacement advice:** Upgrade the embedded runtime to Node >= 24.22.1 (or >= 22.23.4 on the 22.x line / >= 26.12.1 on the 26.x line). Check process.versions.node in the DSH Desktop build; do not rely on a DSH version string alone. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** DSH Desktop 0.2.1-rc.2 reported embedded Node 24.21.0 (DSH Discussions #10625). Release-tag verification maps Electron 44.0.0/44.7.0 (DSH 0.1.5-alpha.1–0.2.3-alpha.1) to Node 24.18.1/24.21.0 (affected) and Electron 44.11.5 (DSH 0.2.3-alpha.2 onward, including 0.3.0-rc.3) to Node 24.22.3 (fixed).
  - Pinned/reported version: `24.21.0`; reported DSH versions: 0.2.1-rc.2
  - Release-verified affected DSH versions (31): 0.1.5-alpha.1, 0.1.5-alpha.2, 0.1.5-rc.1, 0.1.5-rc.2, 0.1.5-rc.3, 0.1.6-alpha.1, 0.1.6-alpha.2, 0.1.7-alpha.1, 0.1.7-alpha.2, 0.1.7-rc.1, 0.1.7-rc.2, 0.2.0-rc.1, 0.2.0-rc.2, 0.2.1-alpha.1, 0.2.1-alpha.2, 0.2.1-alpha.3, 0.2.1-alpha.4, 0.2.1-alpha.5, 0.2.1-rc.1, 0.2.1-rc.2, 0.2.1-rc.3, 0.2.1-rc.4, 0.2.1-rc.5, 0.2.2-alpha.2, 0.2.2-alpha.3, 0.2.2-rc.1, 0.2.2-rc.2, 0.2.2-rc.3, 0.2.2-rc.4, 0.2.2-rc.5, 0.2.3-alpha.1
  - Release-verified fixed / not-matched DSH versions (13): 0.2.3-alpha.2, 0.2.3-alpha.3, 0.2.3-alpha.4, 0.3.0-alpha.1, 0.3.0-rc.1, 0.3.0-rc.2, 0.3.0-rc.3, 0.3.0-rc.4, 0.3.0-rc.5, 0.4.0-alpha.1, 0.4.0-alpha.2, 0.4.0-alpha.3, 0.4.0-rc.1
- **Notes:** Non-plugin-level runtime dependency. NVD record also lists non-Node Brotli CPEs; this entry only maps the Node.js runtime range relevant to DSH. The 0.3.0-rc.3 embedded Node version is verified indirectly via its Electron 44.11.5 pin and public Electron release metadata (Node 24.22.3); shipped binaries were not inspected. See raw/releases.json runtime matrix.
- **Sources (7):**
  - [NVD — CVE-2026-111497](https://nvd.nist.gov/vuln/detail/CVE-2026-111497) (nvd)
  - [GitHub Advisory — GHSA-9v8h-qqgm-4m35](https://github.com/advisories/GHSA-9v8h-qqgm-4m35) (ghsa)
  - [Node.js October 2026 security releases](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases) (vendor-advisory)
  - [Electron release metadata (bundled Node versions)](https://releases.electronjs.org/releases.json) (runtime-metadata)
  - [DSH release dsh-v0.2.2-rc.5 (Electron 44.7.0 / Node 24.21.0)](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.2.2-rc.5) (vendor-release)
  - [DSH v0.3.0-rc.3 release lockfile (Electron 44.11.5)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)
  - [DSH Discussions #10625 — 建议升级内嵌 Node：24.21.0 受 CVE-2026-111497（Brotli 越界写）等影响，修复版 24.22.1](https://github.com/deepseek-ai/deepseek-harness/discussions/10625) (discussion)

## 7. Dependency advisories (non-plugin-level)

These are advisories in third-party packages pinned/declared by DSH, seeded from DSH Discussions #10847, #15548 and #12376 and verified against OSV. They are not plugin-level CVEs; the DSH exposure field records the reported pinned versions and status.

### GHSA-7c32-79xj-j3jp — node-tar: A small archive exhausts memory or CPU through path-reservation bookkeeping

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** tar (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** < 8.0.2
- **Fixed version:** 8.0.2
- **Severity / CVSS:** high — CVSS 4.0 base score not provided by source (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N); source: OSV/GHSA vector (GHSA API did not provide a base score)
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-12-02
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-7c32-79xj-j3jp (published 2026-12-02, severity high), CVE CVE-2026-140240. Ranges/fixed versions come from the GHSA API; OSV query for tar@7.5.24 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Resolved tar 7.5.24 reported in DSH 0.3.0-alpha.1 (#10847); DSH 0.3.0-rc.1 still declares tar ranges such as ^7.5.22 and a packaged tree reported tar <= 8.0.1 (#15548). Fixing requires a major-range review (tar >= 8.0.2). (DSH-DISC-10847, DSH-DISC-15548)
- **Recall / replacement advice:** Upgrade tar to >= 8.0.2. For DSH, a direct major-version range update and compatibility review is required (lockfile-only fixes are insufficient); verify the packaged tree. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Resolved tar 7.5.24 reported in DSH 0.3.0-alpha.1 (#10847); DSH 0.3.0-rc.1 still declares tar ranges such as ^7.5.22 and a packaged tree reported tar <= 8.0.1 (#15548). Fixing requires a major-range review (tar >= 8.0.2). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile matches this advisory's seeded ranges: tar@7.5.22.
  - Pinned/reported version: `7.5.24`; reported DSH versions: 0.3.0-alpha.1, 0.3.0-rc.1
  - Release-verified affected DSH versions (1): 0.3.0-rc.3
- **Notes:** OSV query for tar@7.5.24 returned 22 advisories on 2026-12-14; this feed seeds the 2 cited in #15548. Use npm audit/OSV for the full set.
- **Sources (6):**
  - [GitHub Advisory — GHSA-7c32-79xj-j3jp](https://github.com/advisories/GHSA-7c32-79xj-j3jp) (ghsa)
  - [OSV — GHSA-7c32-79xj-j3jp](https://osv.dev/vulnerability/GHSA-7c32-79xj-j3jp) (osv)
  - [NVD — CVE-2026-140240](https://nvd.nist.gov/vuln/detail/CVE-2026-140240) (nvd)
  - [DSH Discussions #15548 — Security: update @modelcontextprotocol/server and tar dependencies](https://github.com/deepseek-ai/deepseek-harness/discussions/15548) (discussion)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-mhqm-9wj8-w7r4 — node-tar: Symlink containment bypass via nested symlink + '..' (lexical linkpath check)

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** tar (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** < 8.0.0
- **Fixed version:** 8.0.0
- **Severity / CVSS:** high — CVSS 4.0 base score not provided by source (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:H/VA:L/SC:N/SI:N/SA:N); source: OSV/GHSA vector (GHSA API did not provide a base score)
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-12-02
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-mhqm-9wj8-w7r4 (published 2026-12-02, severity high), CVE CVE-2026-140244. Ranges/fixed versions come from the GHSA API; OSV query for tar@7.5.24 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Resolved tar 7.5.24 reported in DSH 0.3.0-alpha.1 (#10847); DSH 0.3.0-rc.1 packaged tree reported tar <= 8.0.1 (#15548). Fixing requires tar >= 8.0.0 (recommend >= 8.0.2 to also clear GHSA-7c32-79xj-j3jp). (DSH-DISC-10847, DSH-DISC-15548)
- **Recall / replacement advice:** Upgrade tar to >= 8.0.0; prefer >= 8.0.2 to clear both seeded tar advisories. For DSH, a direct major-version range update and compatibility review is required; verify the packaged tree. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Resolved tar 7.5.24 reported in DSH 0.3.0-alpha.1 (#10847); DSH 0.3.0-rc.1 packaged tree reported tar <= 8.0.1 (#15548). Fixing requires tar >= 8.0.0 (recommend >= 8.0.2 to also clear GHSA-7c32-79xj-j3jp). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile matches this advisory's seeded ranges: tar@7.5.22.
  - Pinned/reported version: `7.5.24`; reported DSH versions: 0.3.0-alpha.1, 0.3.0-rc.1
  - Release-verified affected DSH versions (1): 0.3.0-rc.3
- **Related IDs:** GHSA-7c32-79xj-j3jp
- **Notes:** OSV query for tar@7.5.24 returned 22 advisories on 2026-12-14; this feed seeds the 2 cited in #15548. #15548 recommends tar >= 8.0.2 to clear reported ranges.
- **Sources (6):**
  - [GitHub Advisory — GHSA-mhqm-9wj8-w7r4](https://github.com/advisories/GHSA-mhqm-9wj8-w7r4) (ghsa)
  - [OSV — GHSA-mhqm-9wj8-w7r4](https://osv.dev/vulnerability/GHSA-mhqm-9wj8-w7r4) (osv)
  - [NVD — CVE-2026-140244](https://nvd.nist.gov/vuln/detail/CVE-2026-140244) (nvd)
  - [DSH Discussions #15548 — Security: update @modelcontextprotocol/server and tar dependencies](https://github.com/deepseek-ai/deepseek-harness/discussions/15548) (discussion)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-4qv8-2p9j-2685 — undici vulnerable to Denial of Service via unbounded memory in the EventSource parser

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** undici (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 6.5.0, < 6.29.1; >= 7.0.0, < 7.30.1; >= 8.0.0, < 8.12.2
- **Fixed version:** 8.12.2 (all fixed branches in source: 6.29.1, 7.30.1, 8.12.2)
- **Severity / CVSS:** medium — CVSS 3.1 base score 5.9 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-23
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-4qv8-2p9j-2685 (published 2026-10-23, severity medium), CVE CVE-2026-109924. Ranges/fixed versions come from the GHSA API; OSV query for undici@8.11.2 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved). (DSH-DISC-10847)
- **Recall / replacement advice:** Upgrade undici to >= 8.12.2 for the 8.x line (or 6.29.1 / 7.30.1 for older lines). For DSH, use a release resolving undici >= 8.12.2; verify the resolved tree. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile resolves undici@6.29.1/7.30.2/8.12.4 (not matched by this advisory's seeded ranges).
  - Pinned/reported version: `8.11.2`; reported DSH versions: 0.2.1-rc.2, 0.2.1-rc.3
  - Release-verified fixed / not-matched DSH versions (1): 0.3.0-rc.3
- **Notes:** OSV query for undici@8.11.2 returned 8 advisories on 2026-12-14; this feed seeds the 3 cited in DSH Discussions #10847.
- **Sources (5):**
  - [GitHub Advisory — GHSA-4qv8-2p9j-2685](https://github.com/advisories/GHSA-4qv8-2p9j-2685) (ghsa)
  - [OSV — GHSA-4qv8-2p9j-2685](https://osv.dev/vulnerability/GHSA-4qv8-2p9j-2685) (osv)
  - [NVD — CVE-2026-109924](https://nvd.nist.gov/vuln/detail/CVE-2026-109924) (nvd)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-f72v-6w45-q472 — undici vulnerable to Subresource Integrity bypass via non-lowercase algorithm tokens

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** undici (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 7.15.0, < 7.30.1; >= 8.0.0, < 8.12.2
- **Fixed version:** 8.12.2 (all fixed branches in source: 7.30.1, 8.12.2)
- **Severity / CVSS:** medium — CVSS 3.1 base score 5.9 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-23
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-f72v-6w45-q472 (published 2026-10-23, severity medium), CVE CVE-2026-109841. Ranges/fixed versions come from the GHSA API; OSV query for undici@8.11.2 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved). (DSH-DISC-10847)
- **Recall / replacement advice:** Upgrade undici to >= 8.12.2 for the 8.x line (or 7.30.1 for 7.x). For DSH, use a release resolving undici >= 8.12.2; verify the resolved tree. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile resolves undici@6.29.1/7.30.2/8.12.4 (not matched by this advisory's seeded ranges).
  - Pinned/reported version: `8.11.2`; reported DSH versions: 0.2.1-rc.2, 0.2.1-rc.3
  - Release-verified fixed / not-matched DSH versions (1): 0.3.0-rc.3
- **Notes:** OSV query for undici@8.11.2 returned 8 advisories on 2026-12-14; this feed seeds the 3 cited in DSH Discussions #10847.
- **Sources (5):**
  - [GitHub Advisory — GHSA-f72v-6w45-q472](https://github.com/advisories/GHSA-f72v-6w45-q472) (ghsa)
  - [OSV — GHSA-f72v-6w45-q472](https://osv.dev/vulnerability/GHSA-f72v-6w45-q472) (osv)
  - [NVD — CVE-2026-109841](https://nvd.nist.gov/vuln/detail/CVE-2026-109841) (nvd)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-xjj6-f33q-929c — undici vulnerable to Denial of Service via unhandled error on excessive content-encodings

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** undici (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 6.23.0, < 6.29.1; >= 7.18.0, < 7.30.1; >= 8.0.0, < 8.12.2
- **Fixed version:** 8.12.2 (all fixed branches in source: 6.29.1, 7.30.1, 8.12.2)
- **Severity / CVSS:** high — CVSS 3.1 base score 7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-23
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-xjj6-f33q-929c (published 2026-10-23, severity high), CVE CVE-2026-109869. Ranges/fixed versions come from the GHSA API; OSV query for undici@8.11.2 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved). (DSH-DISC-10847)
- **Recall / replacement advice:** Upgrade undici to >= 8.12.2 for the 8.x line (or 6.29.1 / 7.30.1 for older lines). For DSH, use a release resolving undici >= 8.12.2; npm overrides are a fragile workaround. Verify the actual resolved tree with npm audit/OSV. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile resolves undici@6.29.1/7.30.2/8.12.4 (not matched by this advisory's seeded ranges).
  - Pinned/reported version: `8.11.2`; reported DSH versions: 0.2.1-rc.2, 0.2.1-rc.3
  - Release-verified fixed / not-matched DSH versions (1): 0.3.0-rc.3
- **Notes:** OSV query for undici@8.11.2 returned 8 advisories on 2026-12-14; this feed seeds the 3 cited in DSH Discussions #10847.
- **Sources (5):**
  - [GitHub Advisory — GHSA-xjj6-f33q-929c](https://github.com/advisories/GHSA-xjj6-f33q-929c) (ghsa)
  - [OSV — GHSA-xjj6-f33q-929c](https://osv.dev/vulnerability/GHSA-xjj6-f33q-929c) (osv)
  - [NVD — CVE-2026-109869](https://nvd.nist.gov/vuln/detail/CVE-2026-109869) (nvd)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-22jm-h49p-29qw — MCP TypeScript SDK: Experimental tasks were not tied to the session that created them

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @modelcontextprotocol/sdk (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 1.24.0, < 1.32.0
- **Fixed version:** 1.32.0
- **Severity / CVSS:** high — CVSS 3.1 base score 8.6 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-20
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-22jm-h49p-29qw (published 2026-10-20, severity high), CVE CVE-2026-111767. Ranges/fixed versions come from the GHSA API; OSV query for @modelcontextprotocol/sdk@1.31.0 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Found during the 2026-12-15 DSH v0.3.0-rc.2 review and still present in the 2026-12-17 v0.3.0-rc.3 review: the release-tag lockfile resolves @modelcontextprotocol/sdk@1.31.0, which is inside the affected range >= 1.24.0, < 1.32.0. Earlier DSH versions were not mapped for this advisory in this snapshot; #10847/#15548 reported the MCP client/server advisories, not this SDK-only advisory. (DSH release dsh-v0.3.0-rc.3 lockfile)
- **Recall / replacement advice:** Upgrade @modelcontextprotocol/sdk to >= 1.32.0 (or @modelcontextprotocol/client and @modelcontextprotocol/server to >= 2.3.0, whose 1.32.0 SDK dependency clears this range). For DSH, use a release resolving SDK >= 1.32.0; verify the installed tree with npm audit/OSV. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Found during the 2026-12-15 DSH v0.3.0-rc.2 review and still present in the 2026-12-17 v0.3.0-rc.3 review: the release-tag lockfile resolves @modelcontextprotocol/sdk@1.31.0, which is inside the affected range >= 1.24.0, < 1.32.0. Earlier DSH versions were not mapped for this advisory in this snapshot; #10847/#15548 reported the MCP client/server advisories, not this SDK-only advisory. Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile matches this advisory's seeded ranges: @modelcontextprotocol/sdk@1.31.0.
  - Pinned/reported version: `1.31.0`
  - Release-verified affected DSH versions (1): 0.3.0-rc.3
- **Related IDs:** GHSA-6prh-2h8m-c8cw, GHSA-46jr-4wx8-v453, GHSA-rvq5-wwqv-78pq
- **Notes:** New dependency advisory added during the 2026-12-15 refresh after the 0.3.0-rc.2 lockfile exposed @modelcontextprotocol/sdk@1.31.0; still resolved at 1.31.0 in the 0.3.0-rc.3 lockfile. OSV query for @modelcontextprotocol/sdk@1.31.0 returned 4 advisories: this SDK-only advisory plus the three MCP client/server advisories already seeded. Not a plugin-level CVE.
- **Sources (3):**
  - [GitHub Advisory — GHSA-22jm-h49p-29qw](https://github.com/advisories/GHSA-22jm-h49p-29qw) (ghsa)
  - [OSV — GHSA-22jm-h49p-29qw](https://osv.dev/vulnerability/GHSA-22jm-h49p-29qw) (osv)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-46jr-4wx8-v453 — MCP TypeScript SDK: One HTTP request within the default size limit could exhaust server memory during validation

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @modelcontextprotocol/server (npm); other affected packages: @modelcontextprotocol/sdk
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 2.0.0, < 2.3.0
- **Fixed version:** 2.3.0
- **Severity / CVSS:** high — CVSS 3.1 base score 7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-20
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-46jr-4wx8-v453 (published 2026-10-20, severity high), CVE CVE-2026-111768. Ranges/fixed versions come from the GHSA API; OSV query for @modelcontextprotocol/server@2.2.0, @modelcontextprotocol/sdk@1.31.0 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548). (DSH-DISC-10847, DSH-DISC-15548)
- **Recall / replacement advice:** Upgrade @modelcontextprotocol/server to >= 2.3.0 (or @modelcontextprotocol/sdk to >= 1.32.0). For DSH, use a release that updates cua-mcp/mcp-client pins; verify the packaged tree. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile matches this advisory's seeded ranges: @modelcontextprotocol/sdk@1.31.0, @modelcontextprotocol/server@2.2.0.
  - Pinned/reported version: `2.2.0`; reported DSH versions: 0.3.0-alpha.1, 0.3.0-rc.1
  - Release-verified affected DSH versions (1): 0.3.0-rc.3
- **Notes:** One of 3 advisories OSV returned for @modelcontextprotocol/server@2.2.0 on 2026-12-14.
- **Sources (5):**
  - [GitHub Advisory — GHSA-46jr-4wx8-v453](https://github.com/advisories/GHSA-46jr-4wx8-v453) (ghsa)
  - [OSV — GHSA-46jr-4wx8-v453](https://osv.dev/vulnerability/GHSA-46jr-4wx8-v453) (osv)
  - [DSH Discussions #15548 — Security: update @modelcontextprotocol/server and tar dependencies](https://github.com/deepseek-ai/deepseek-harness/discussions/15548) (discussion)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-6prh-2h8m-c8cw — MCP TypeScript client SDK: HTTP client transports and OAuth requests followed cross-origin redirects and re-sent custom headers and request bodies

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @modelcontextprotocol/client (npm); other affected packages: @modelcontextprotocol/sdk
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 2.0.0, < 2.3.0
- **Fixed version:** 2.3.0
- **Severity / CVSS:** medium — CVSS 3.1 base score 6.5 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-20
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-6prh-2h8m-c8cw (published 2026-10-20, severity medium), CVE CVE-2026-111769. Ranges/fixed versions come from the GHSA API; OSV query for @modelcontextprotocol/client@2.2.0, @modelcontextprotocol/sdk@1.31.0 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says @deepseek-ai/dsh-mcp-client still pins @modelcontextprotocol/client@2.2.0 in 0.3.0-alpha.1 (still affected). (DSH-DISC-10847)
- **Recall / replacement advice:** Upgrade @modelcontextprotocol/client to >= 2.3.0 (or @modelcontextprotocol/sdk to >= 1.32.0). For DSH, use a release that updates dsh-mcp-client beyond 2.2.0; npm overrides are a fragile workaround. Verify the resolved tree. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says @deepseek-ai/dsh-mcp-client still pins @modelcontextprotocol/client@2.2.0 in 0.3.0-alpha.1 (still affected). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile matches this advisory's seeded ranges: @modelcontextprotocol/sdk@1.31.0, @modelcontextprotocol/client@2.2.0.
  - Pinned/reported version: `2.2.0`; reported DSH versions: 0.2.1-rc.2, 0.2.1-rc.3, 0.3.0-alpha.1
  - Release-verified affected DSH versions (1): 0.3.0-rc.3
- **Notes:** GHSA affects both @modelcontextprotocol/client and @modelcontextprotocol/sdk; this entry is keyed to the package DSH pins and lists the SDK as another affected package.
- **Sources (4):**
  - [GitHub Advisory — GHSA-6prh-2h8m-c8cw](https://github.com/advisories/GHSA-6prh-2h8m-c8cw) (ghsa)
  - [OSV — GHSA-6prh-2h8m-c8cw](https://osv.dev/vulnerability/GHSA-6prh-2h8m-c8cw) (osv)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-jm63-cq47-j5jp — MCP TypeScript server SDK: Shared transport or server instances delivered one HTTP client's messages to another

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @modelcontextprotocol/server (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 2.0.0, < 2.3.0
- **Fixed version:** 2.3.0
- **Severity / CVSS:** high — CVSS 3.1 base score 7.7 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:H); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-20
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-jm63-cq47-j5jp (published 2026-10-20, severity high), CVE CVE-2026-111770. Ranges/fixed versions come from the GHSA API; OSV query for @modelcontextprotocol/server@2.2.0 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548). (DSH-DISC-10847, DSH-DISC-15548)
- **Recall / replacement advice:** Upgrade @modelcontextprotocol/server to >= 2.3.0. For DSH, use a release that updates cua-mcp/mcp-client pins; verify the packaged tree. Avoid sharing one stateless transport or server instance across clients in the meantime. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile matches this advisory's seeded ranges: @modelcontextprotocol/server@2.2.0.
  - Pinned/reported version: `2.2.0`; reported DSH versions: 0.3.0-alpha.1, 0.3.0-rc.1
  - Release-verified affected DSH versions (1): 0.3.0-rc.3
- **Notes:** One of 3 advisories OSV returned for @modelcontextprotocol/server@2.2.0 on 2026-12-14.
- **Sources (5):**
  - [GitHub Advisory — GHSA-jm63-cq47-j5jp](https://github.com/advisories/GHSA-jm63-cq47-j5jp) (ghsa)
  - [OSV — GHSA-jm63-cq47-j5jp](https://osv.dev/vulnerability/GHSA-jm63-cq47-j5jp) (osv)
  - [DSH Discussions #15548 — Security: update @modelcontextprotocol/server and tar dependencies](https://github.com/deepseek-ai/deepseek-harness/discussions/15548) (discussion)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-rvq5-wwqv-78pq — MCP TypeScript SDK: Server bearer authentication accepted tokens issued for another service

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** @modelcontextprotocol/server (npm); other affected packages: @modelcontextprotocol/express, @modelcontextprotocol/sdk, @modelcontextprotocol/server-legacy
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 2.0.0, < 2.3.0
- **Fixed version:** 2.3.0
- **Severity / CVSS:** medium — CVSS 3.1 base score 6.8 (CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-20
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-rvq5-wwqv-78pq (published 2026-10-20, severity medium), CVE CVE-2026-111771. Ranges/fixed versions come from the GHSA API; OSV query for @modelcontextprotocol/server@2.2.0, @modelcontextprotocol/sdk@1.31.0 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548). (DSH-DISC-10847, DSH-DISC-15548)
- **Recall / replacement advice:** Upgrade @modelcontextprotocol/server to >= 2.3.0. For DSH, use a release that updates cua-mcp/mcp-client pins; verify the packaged tree. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile matches this advisory's seeded ranges: @modelcontextprotocol/sdk@1.31.0, @modelcontextprotocol/server@2.2.0.
  - Pinned/reported version: `2.2.0`; reported DSH versions: 0.3.0-alpha.1, 0.3.0-rc.1
  - Release-verified affected DSH versions (1): 0.3.0-rc.3
- **Notes:** Third advisory OSV returned for @modelcontextprotocol/server@2.2.0; #15548 cited two server advisories, this feed seeds all three returned by OSV.
- **Sources (5):**
  - [GitHub Advisory — GHSA-rvq5-wwqv-78pq](https://github.com/advisories/GHSA-rvq5-wwqv-78pq) (ghsa)
  - [OSV — GHSA-rvq5-wwqv-78pq](https://osv.dev/vulnerability/GHSA-rvq5-wwqv-78pq) (osv)
  - [DSH Discussions #15548 — Security: update @modelcontextprotocol/server and tar dependencies](https://github.com/deepseek-ai/deepseek-harness/discussions/15548) (discussion)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-wq5f-xc86-pv6w — sharp : Vulnerability in librsvg dependency CVE-2026-96889

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** sharp (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** < 0.35.5
- **Fixed version:** 0.35.5
- **Severity / CVSS:** high — CVSS 4.0 base score not provided by source (CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H); source: OSV/GHSA vector (GHSA API did not provide a base score)
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-06
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-wq5f-xc86-pv6w (published 2026-10-06, severity high). Ranges/fixed versions come from the GHSA API; OSV query for sharp@0.35.3 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: DSH 0.2.2-rc.1 pins sharp 0.35.5 (fixed). Downstream hosts that also depend on sharp < 0.35.5 can end up with two copies of sharp; #12376 reports an enterprise registry blocking sharp 0.35.3. (DSH-DISC-12376)
- **Recall / replacement advice:** Use sharp >= 0.35.5 and align the host and DSH copies to one version. DSH 0.2.2-rc.1 already pins 0.35.5; the actionable issue is the exact pin preventing deduplication, tracked as DSH-DISC-12376. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** DSH 0.2.2-rc.1 pins sharp 0.35.5 (fixed). Downstream hosts that also depend on sharp < 0.35.5 can end up with two copies of sharp; #12376 reports an enterprise registry blocking sharp 0.35.3. Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile resolves sharp@0.35.5 (not matched by this advisory's seeded ranges).
  - Pinned/reported version: `0.35.5`
  - Release-verified fixed / not-matched DSH versions (1): 0.3.0-rc.3
- **Related IDs:** DSH-DISC-12376
- **Notes:** GHSA reference also cites upstream librsvg CVE-2026-96889 (not the same as the npm package alias). The sharp vulnerability is not present in DSH’s own 0.35.5 pin.
- **Sources (4):**
  - [GitHub Advisory — GHSA-wq5f-xc86-pv6w](https://github.com/advisories/GHSA-wq5f-xc86-pv6w) (ghsa)
  - [OSV — GHSA-wq5f-xc86-pv6w](https://osv.dev/vulnerability/GHSA-wq5f-xc86-pv6w) (osv)
  - [DSH Discussions #12376 — [Bug\] dsh-attachment-local 把 sharp 精确锁定，下游宿主无法去重：安装期即出现两份原生模块，且会被安全网关 403 阻断](https://github.com/deepseek-ai/deepseek-harness/discussions/12376) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-mrhx-c7xc-m3w5 — Zod can exhaust memory while validating oversized constrained collections

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** zod (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** < 4.6.6
- **Fixed version:** 4.6.6
- **Severity / CVSS:** high — CVSS 3.1 base score 7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-10-01
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-mrhx-c7xc-m3w5 (published 2026-10-01, severity high), CVE CVE-2023-54404. Ranges/fixed versions come from the GHSA API; OSV query for zod@4.4.3 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up comment says six official packages still pinned zod 4.4.3 in 0.2.2-alpha.3; DSH 0.3.0-alpha.1 resolves zod 4.6.6 (resolved). (DSH-DISC-10847)
- **Recall / replacement advice:** Upgrade zod to >= 4.6.6. For DSH, prefer a release that resolves zod >= 4.6.6 (reported resolved in 0.3.0-alpha.1); npm overrides work only if all pins are overridden. Verify the published tree with npm audit/OSV. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up comment says six official packages still pinned zod 4.4.3 in 0.2.2-alpha.3; DSH 0.3.0-alpha.1 resolves zod 4.6.6 (resolved). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile resolves zod@4.6.6 (not matched by this advisory's seeded ranges).
  - Pinned/reported version: `4.4.3`; reported DSH versions: 0.2.1-rc.2, 0.2.1-rc.3, 0.2.2-alpha.3
  - Release-verified fixed / not-matched DSH versions (1): 0.3.0-rc.3
- **Notes:** The GHSA/OSV alias is CVE-2023-54404; the 2026 GHSA publication date reflects advisory publication, not the original discovery date.
- **Sources (5):**
  - [GitHub Advisory — GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5) (ghsa)
  - [OSV — GHSA-mrhx-c7xc-m3w5](https://osv.dev/vulnerability/GHSA-mrhx-c7xc-m3w5) (osv)
  - [NVD — CVE-2023-54404](https://nvd.nist.gov/vuln/detail/CVE-2023-54404) (nvd)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-rgj7-g3m4-5g8c — sharp: Vulnerabilities in libheif: GHSA-g89c-p67h-r497 and GHSA-2jg2-4ch7-h545

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** sharp (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** < 0.35.4
- **Fixed version:** 0.35.4
- **Severity / CVSS:** high — CVSS 4.0 base score not provided by source (CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H); source: OSV/GHSA vector (GHSA API did not provide a base score)
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-09-08
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-rgj7-g3m4-5g8c (published 2026-09-08, severity high). Ranges/fixed versions come from the GHSA API; OSV query for sharp@0.35.3 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: DSH 0.2.2-rc.1 pins sharp 0.35.5 (fixed). Downstream hosts that also depend on sharp < 0.35.4 are exposed; #12376 describes how an older host copy (0.35.3) was blocked by a registry policy. (DSH-DISC-12376)
- **Recall / replacement advice:** Use sharp >= 0.35.5 (which clears both seeded sharp advisories) and align host/DSH copies. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** DSH 0.2.2-rc.1 pins sharp 0.35.5 (fixed). Downstream hosts that also depend on sharp < 0.35.4 are exposed; #12376 describes how an older host copy (0.35.3) was blocked by a registry policy. Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile resolves sharp@0.35.5 (not matched by this advisory's seeded ranges).
  - Pinned/reported version: `0.35.5`
  - Release-verified fixed / not-matched DSH versions (1): 0.3.0-rc.3
- **Related IDs:** DSH-DISC-12376
- **Notes:** Second sharp advisory returned by OSV for sharp@0.35.3; DSH 0.2.2-rc.1 pins 0.35.5, which satisfies it.
- **Sources (4):**
  - [GitHub Advisory — GHSA-rgj7-g3m4-5g8c](https://github.com/advisories/GHSA-rgj7-g3m4-5g8c) (ghsa)
  - [OSV — GHSA-rgj7-g3m4-5g8c](https://osv.dev/vulnerability/GHSA-rgj7-g3m4-5g8c) (osv)
  - [DSH Discussions #12376 — [Bug\] dsh-attachment-local 把 sharp 精确锁定，下游宿主无法去重：安装期即出现两份原生模块，且会被安全网关 403 阻断](https://github.com/deepseek-ai/deepseek-harness/discussions/12376) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

### GHSA-px8p-9vwx-vf98 — fflate unzipSync can enter an infinite loop when parsing malformed ZIP64 archives

- **Scope / plugin-level:** `dependency` — plugin_level: `false` (non-plugin-level)
- **Package / plugin:** fflate (npm)
- **Kind:** `dependency-advisory`
- **Affected versions:** >= 0.4.5, < 0.4.9; >= 0.5.0, < 0.5.4; >= 0.6.0, < 0.6.11; >= 0.7.0, < 0.7.5; >= 0.8.0, < 0.8.3
- **Fixed version:** 0.8.3 (all fixed branches in source: 0.4.9, 0.5.4, 0.6.11, 0.7.5, 0.8.3)
- **Severity / CVSS:** medium — CVSS 3.1 base score 7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); source: GitHub Security Advisory API
- **CWE:** not assigned in source
- **Discovered (first public source):** 2026-07-22
- **Verification:** `authoritative-ghsa` — GitHub Security Advisory GHSA-px8p-9vwx-vf98 (published 2026-07-22, severity medium), CVE CVE-2026-45820. Ranges/fixed versions come from the GHSA API; OSV query for fflate@0.8.2 returned this advisory in the current OSV snapshot (see raw/osv.json).
- **Disclosure:** `public-ghsa` (vendor response: `fix-referenced`) — Public GitHub Security Advisory / OSV record. DSH exposure: Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says @deepseek-ai/libreoffice-kit@0.2.5 still pins fflate@0.8.2 as a nested dependency in 0.3.0-alpha.1 (still affected). (DSH-DISC-10847)
- **Recall / replacement advice:** Upgrade fflate to >= 0.8.3; for DSH, update @deepseek-ai/libreoffice-kit to a release that resolves fflate >= 0.8.3. A top-level fflate override may not replace the nested copy; verify the resolved tree. Advisory-only: no plugin-level yank.
- **Replacement:** none specified
- **Yank available:** no
- **DSH exposure:** Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says @deepseek-ai/libreoffice-kit@0.2.5 still pins fflate@0.8.2 as a nested dependency in 0.3.0-alpha.1 (still affected). Release-tag verification: DSH 0.3.0-rc.3 release-tag lockfile matches this advisory's seeded ranges: fflate@0.8.2.
  - Pinned/reported version: `0.8.2`; reported DSH versions: 0.2.1-rc.2, 0.2.1-rc.3, 0.3.0-alpha.1
  - Release-verified affected DSH versions (1): 0.3.0-rc.3
- **Notes:** GHSA labels this medium while its CVSS v3.1 vector scores 7.5; both are shown as published, without overriding the source severity label.
- **Sources (5):**
  - [GitHub Advisory — GHSA-px8p-9vwx-vf98](https://github.com/advisories/GHSA-px8p-9vwx-vf98) (ghsa)
  - [OSV — GHSA-px8p-9vwx-vf98](https://osv.dev/vulnerability/GHSA-px8p-9vwx-vf98) (osv)
  - [NVD — CVE-2026-45820](https://nvd.nist.gov/vuln/detail/CVE-2026-45820) (nvd)
  - [DSH Discussions #10847 — [Security\] Exact-pinned vulnerable deps in 0.2.1-rc.2 / rc.3 / master: undici 8.11.2, zod 4.4.3, @modelcontextprotocol/client 2.2.0, fflate 0.8.2](https://github.com/deepseek-ai/deepseek-harness/discussions/10847) (discussion)
  - [DSH 0.3.0-rc.3 release lockfile (pnpm-lock.yaml)](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml) (release-lockfile)

## 8. Disclosure process, author-response window and observed repo state

**This feed’s editorial policy (not an official DSH policy)**

- Coordinated disclosure: **90 days** from private/author notification before public write-up.
- Author-response window: **7 days** for maintainers/authors to acknowledge before escalation.
- No unfixed exploit details: **yes** — summaries omit PoC code and step-by-step exploit instructions.
- No safe/secure conclusion: **yes** — absence of an advisory is not evidence of security.
- Recall actions: advisory-only; this feed performs no yanks or removals.

**Observed repository security-channel state**

- Checked at: 2026-12-28T17:04:17.786Z
- `SECURITY.md` at repository root: **absent**; org `.github`: **absent**
- GitHub private vulnerability reporting enabled: **false**
- Observed public channel: GitHub Discussions (issues/PRs are not accepted as the security intake in the reports reviewed)

Public discussions requesting a private security channel / policy:

- [#1932 — 发现一些DSH的安全问题，请问该通过什么渠道进行反馈？](https://github.com/deepseek-ai/deepseek-harness/discussions/1932) (2026-08-15, Q&A; comments: 2)
- [#4661 — add a security reporting policy](https://github.com/deepseek-ai/deepseek-harness/discussions/4661) (2026-08-26, Ideas; comments: 0)
- [#5001 — 建议：添加 SECURITY.md 并启用 GitHub 私密漏洞报告功能](https://github.com/deepseek-ai/deepseek-harness/discussions/5001) (2026-08-29, Ideas; comments: 0)
- [#6471 — Requesting a private disclosure channel for a security report](https://github.com/deepseek-ai/deepseek-harness/discussions/6471) (2026-09-12, Ideas; comments: 2)
- [#8645 — Security Reporting in Deepseek Harness](https://github.com/deepseek-ai/deepseek-harness/discussions/8645) (2026-10-02, General; comments: 0)
- [#12690 — Security contact, and a few hardening suggestions for apps that embed DSH](https://github.com/deepseek-ai/deepseek-harness/discussions/12690) (2026-11-08, Ideas; comments: 0)

Recall / review-flow process proposal:

- [#14203 — Proposal: an auditable submit → review → publish flow for DSH plugins](https://github.com/deepseek-ai/deepseek-harness/discussions/14203) (2026-11-24; comments: 5)

## 9. Methodology, verification levels and scope classes

- **Plugin-level definition:** plugin_level is true only for scope plugin, plugin_runtime, or plugin_ecosystem. Every host/bundled/dependency/runtime entry is explicitly plugin_level: false and is included only as adjacent seed data because no third-party plugin CVE was found.
- **Discovered-date semantics:** discovered_date is the earliest public source publication date found in the snapshot (NVD published date for CVEs, GHSA published_at for dependency advisories, or Discussion created date for community reports). It is not the private discovery date.
- **Range handling:** affected_ranges are machine-readable SemVer ranges ({introduced, fixed} or {introduced, last_affected}); affected_versions is the human-readable form. commit-only and not-version-bound entries have empty affected_ranges and are reported as undecidable by version.
- **No exploit material:** Summaries, sources and notes omit PoC code, PoC links and step-by-step exploit instructions. Raw snapshots keep NVD/GHSA/OSV records (public advisories) and Discussion metadata only; full Discussion bodies are not persisted. Some public NVD/GHSA records themselves reference PoC artifacts; the feed and report do not surface or reproduce those references.
- **No safety conclusion:** The feed never concludes that a package or version is safe. Absence of an advisory in this seed snapshot is not evidence of security.
- **Recall semantics:** yank_available is false for all entries: no plugin-level yank/recall mechanism was found in the reviewed sources. recall_advice and replacement are recommendations only.

**Scope classes**

- `plugin`: A specific third-party DSH plugin package. (0 entries in this snapshot.)
- `plugin_runtime`: DSH’s dynamic-plugin execution mechanism (affects plugins generally).
- `plugin_ecosystem`: Plugin install/trust model affecting the ecosystem.
- `bundled_package`: An official @deepseek-ai/* package shipped with or published by DSH; not a third-party plugin.
- `host`: DSH host/runtime core.
- `dependency`: Third-party dependency pinned/declared by DSH.
- `runtime_dependency`: Embedded runtime (e.g. Node.js or Electron in DSH Desktop).

**Verification levels**

- `authoritative-nvd`: Published CVE record in NVD; verification notes record NVD status (e.g. Deferred/Analyzed) and CVSS source.
- `authoritative-ghsa`: Published GitHub Security Advisory and/or OSV record; ranges/severity from the GHSA API/OSV.
- `community-reproduced`: Public DSH Discussion report with reproduction details by the reporter (or a commenter); not independently confirmed unless verification_notes say so.
- `community-source-reviewed`: Public DSH Discussion report with at least one additional source-level review comment; no authoritative advisory.
- `community-reported`: Public DSH Discussion report without recorded independent verification.

## 10. Recall / replacement guidance

No plugin-level yank/recall mechanism was found in the reviewed sources; `yank_available` is `false` for every entry. For recall/replacement, this feed provides:

1. `recall_advice` and `fixed_version`/`fixed_versions` per entry (null fixed versions mean no fix is stated in public sources — not that the issue is unfixed upstream).
2. `replacement` (mostly null; no replacement package is recommended where none is documented).
3. A manual process: remove or pin the affected plugin/dependency; upgrade to a release that resolves the advisory; verify the actual installed tree (`npm audit`/OSV); rerun `query.mjs check`.

## 11. Limitations

- Public sources only. Zero-days, private reports, and unindexed issues are not represented.
- The snapshot is dated 2026-12-28 and will go stale; re-run fetch + build and triage new findings.
- All 14 DSH NVD entries are status "Deferred" (VulDB/VulnCheck records); CVE-2026-111497 is "Analyzed" and CVE-2026-115570 is "Awaiting Analysis" (CVSS from GitHub). NVD has not independently analyzed the DSH entries, and several do not state a fixed version.
- Some NVD records describe declared design limitations (e.g. code-mode worker; dynamic-plugin vm sandbox) and severity may be disputed.
- Community reports from DSH Discussions are not independently confirmed unless verification_notes state otherwise; they have no CVE/GHSA and may be single-reporter.
- Dependency exposure is based on public reports (#10847, #15548, #12376) and OSV queries; exploitability/reachability inside DSH was not independently tested by this feed.
- Runtime verification for Electron/Node uses DSH release-tag package.json and pnpm-lock.yaml plus public Electron release metadata; it assumes DSH Desktop binaries embed the release-tag Electron version and does not inspect shipped binaries. Future releases or non-Electron hosts are not covered.
- The v0.3.0-rc.3 review covered release notes, the published repository security-advisories list, the tag lockfile and runtime pins; it did not audit the full commit range or every OSV advisory (tar@7.5.22 returns 23 OSV advisories, of which the feed seeds 2). Absence of a finding is not a safety conclusion.
- DSH-DISC-15079 is a single-reporter community report with no comments or independent confirmation; it is included as host-level context and does not change the plugin-specific CVE count (0).
- The 50-thread Discussions discovery sample is not exhaustive; other security-related threads (for example #8678, #9680/#9678, #13810) remain uncurated in this seed.
- OSV plugin coverage samples 23 community packages and 9 official packages; absence of advisories is not evidence of safety.
- discovered_date is the earliest public source date, not the private discovery date.
- No plugin-level yank/recall mechanism exists in the reviewed sources; recall_advice is advisory only.

## 12. Sources, provenance and reproducibility

| Source | Endpoint / identifier | Accessed | Notes |
|---|---|---|---|
| NIST NVD API 2.0 | https://services.nvd.nist.gov/rest/json/cves/2.0 | 2026-12-28T17:04:17.786Z | NVD keyword queries plus direct CVE lookup; NVD raw records are stored unmodified. |
| GitHub Security Advisories REST API + github/advisory-database code search | https://api.github.com/advisories/{ghsa_id} | 2026-12-28T17:04:17.786Z | GHSA REST records for curated IDs; github/advisory-database code search helps discover/review DSH records. |
| OSV API | https://api.osv.dev/v1/query | 2026-12-28T17:04:17.786Z | Pinned dependency queries verify DSH exposure; package-name queries sample plugin coverage. |
| GitHub Discussions GraphQL | https://api.github.com/graphql | 2026-12-28T17:04:17.786Z | Discussion metadata and search counts; full bodies intentionally not persisted. |
| GitHub Releases + repository security advisories + release-tag package.json/pnpm-lock.yaml + Electron release metadata | https://api.github.com/repos/deepseek-ai/deepseek-harness/releases | 2026-12-28T17:04:17.786Z | DSH release notes, published repository security advisories, release-tag package.json/pnpm-lock.yaml and Electron release metadata; used for release_review and runtime verification. |

**Reproduce**

```sh
node scripts/fetch.mjs            # refresh raw/*.json from public APIs
node scripts/build.mjs            # deterministically rebuild advisories.json
node scripts/build.mjs --check    # verify advisories.json matches raw + curation
node query.mjs check @deepseek-ai/dsh@0.3.0-rc.3
node query.mjs check zod@4.4.3
node scripts/report.mjs           # write reports/advisories-2026-12-28.md
node scripts/diff.mjs --base-ref HEAD --head advisories.json  # change summary
node --test
```

**Credentials:** `scripts/fetch.mjs` loads GitHub credentials at runtime from `GH_TOKEN`/`GITHUB_TOKEN` or the workspace loader `00-live/_key.mjs`; token values are never printed, echoed, or persisted. Raw snapshots store metadata only for Discussions (no full bodies, avoiding PoC duplication).

**Query examples**

```sh
node query.mjs list --scope plugin_runtime
node query.mjs query sharp
node query.mjs check @deepseek-ai/dsh@0.2.1-rc.2
node query.mjs check @deepseek-ai/dsh@0.3.0-rc.1
node query.mjs check @deepseek-ai/dsh@0.3.0-rc.3
node query.mjs check zod@4.4.3
node query.mjs report
```

