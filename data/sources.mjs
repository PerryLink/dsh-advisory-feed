// Source definitions for the DSH advisory feed.
//
// This file is intentionally data-only. It records *where* the seed snapshot
// came from and which public IDs were reviewed for the 2026-12-14 snapshot.
// No credentials belong here; GitHub auth is loaded at runtime by
// scripts/fetch.mjs from the environment or the workspace credential loader.

export const FEED_VERSION = '0.1.0'
export const FEED_ID = 'dsh-advisory-feed'
export const FEED_TITLE = 'DSH Plugin-Level CVE / Advisory / Recall Feed (v0.1 seed)'

export const UPSTREAM_REPO = 'deepseek-ai/deepseek-harness'
export const UPSTREAM_REPO_URL = 'https://github.com/deepseek-ai/deepseek-harness'

// ---------------------------------------------------------------------------
// DSH releases, repository security advisories and runtime (Electron/Node)
// verification. All endpoints are public GitHub REST / Electron public data;
// a read-only GITHUB_TOKEN improves rate limits and is never persisted.
// ---------------------------------------------------------------------------
export const DSH_REPO = 'deepseek-ai/deepseek-harness'
export const DSH_RELEASES_API = `https://api.github.com/repos/${DSH_REPO}/releases`
export const DSH_ADVISORIES_API = `https://api.github.com/repos/${DSH_REPO}/security-advisories`
export const DSH_TAGS_API = `https://api.github.com/repos/${DSH_REPO}/tags`

// Release tags whose release notes, tag commit, package.json and lockfile are
// reviewed by build.mjs (curation is required in data/curation.mjs).
export const DSH_RELEASE_REVIEWS = [
  {
    tag: 'dsh-v0.3.0-rc.3',
    reason: 'Latest published DSH release at the 2026-12-17 refresh; checked for security advisories, release notes and dependency/runtime pins.',
  },
]

// Packages tracked in a reviewed release lockfile. Resolved versions are
// compared with seeded advisory ranges and checked through OSV.
export const DSH_LOCKFILE_TRACKED_PACKAGES = [
  'undici',
  'zod',
  'tar',
  'sharp',
  'fflate',
  '@modelcontextprotocol/client',
  '@modelcontextprotocol/server',
  '@modelcontextprotocol/sdk',
]

// Release tags whose pnpm-lock.yaml is fetched to confirm exact resolved
// versions (the affected/fixed transition tags plus the reviewed release).
export const DSH_RUNTIME_LOCKFILE_TAGS = [
  'dsh-v0.2.2-rc.5',
  'dsh-v0.2.3-alpha.1',
  'dsh-v0.2.3-alpha.2',
  'dsh-v0.3.0-rc.3',
]

// Only tags at or above this DSH version have an Electron desktop runtime.
export const DSH_RUNTIME_TAG_MIN = '0.1.5-alpha.1'

// Public Electron release metadata (includes the bundled Node.js version).
export const ELECTRON_RELEASES_URL = 'https://releases.electronjs.org/releases.json'

// ---------------------------------------------------------------------------
// NVD (NIST National Vulnerability Database) API 2.0
// ---------------------------------------------------------------------------
export const NVD_API_BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

export const NVD_KEYWORD_QUERIES = [
  { name: 'deepseek-harness', params: { keywordSearch: 'deepseek-harness', resultsPerPage: 100 } },
  { name: 'deepseek harness', params: { keywordSearch: 'deepseek harness', resultsPerPage: 100 } },
  // Broad query used to verify coverage beyond exact keywords. Build filters
  // this set to DSH-related records; the raw snapshot records totalResults.
  { name: 'deepseek', params: { keywordSearch: 'deepseek', resultsPerPage: 2000 } },
]

export const NVD_DIRECT_CVES = [
  {
    id: 'CVE-2026-111497',
    reason:
      'Embedded Node.js / Brotli runtime CVE linked to DSH Desktop 0.2.1-rc.2 (Node 24.21.0) by DSH Discussions #10625',
  },
  {
    id: 'CVE-2026-115570',
    reason:
      'Embedded Electron runtime CVE (eMudhra intermediate certificates) in DSH Desktop; DSH release tags 0.1.5-alpha.1 through 0.2.3-alpha.1 lock Electron 44.0.0/44.7.0; fixed from 0.2.3-alpha.2 (Electron 44.11.5)',
  },
]

// ---------------------------------------------------------------------------
// OSV (https://osv.dev) — used to verify dependency advisories against the
// versions DSH actually pins, and to sample community/official packages for
// plugin-level advisories.
// ---------------------------------------------------------------------------
export const OSV_API_URL = 'https://api.osv.dev/v1/query'

export const OSV_PINNED_QUERIES = [
  {
    package: 'undici',
    version: '8.11.2',
    context: 'Pinned by DSH 0.2.1-rc.2 / 0.2.1-rc.3 (DSH Discussions #10847)',
  },
  {
    package: 'zod',
    version: '4.4.3',
    context: 'Pinned by ~50 @deepseek-ai/dsh-* packages in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (DSH Discussions #10847)',
  },
  {
    package: '@modelcontextprotocol/client',
    version: '2.2.0',
    context: 'Pinned by dsh-mcp-client; reported still pinned in DSH 0.3.0-alpha.1 (DSH Discussions #10847)',
  },
  {
    package: 'fflate',
    version: '0.8.2',
    context: 'Nested pin in @deepseek-ai/libreoffice-kit; reported still pinned in DSH 0.3.0-alpha.1 (DSH Discussions #10847)',
  },
  {
    package: '@modelcontextprotocol/server',
    version: '2.2.0',
    context: 'Pinned by dsh-cua-mcp / mcp-client; reported in DSH 0.3.0-alpha.1 and 0.3.0-rc.1 (DSH Discussions #10847, #15548)',
  },
  {
    package: 'tar',
    version: '7.5.24',
    context: 'Resolved in DSH 0.3.0-alpha.1; DSH declares tar ranges such as ^7.5.22 (DSH Discussions #10847, #15548)',
  },
  {
    package: 'sharp',
    version: '0.35.3',
    context: 'Example older host pin from DSH Discussions #12376; DSH 0.2.2-rc.1 itself pins sharp 0.35.5',
  },
  {
    package: 'undici',
    version: '8.12.4',
    context: 'Resolved in DSH 0.3.0-alpha.1 (resolved status reported in DSH Discussions #10847)',
  },
  {
    package: 'zod',
    version: '4.6.6',
    context: 'Resolved in DSH 0.3.0-alpha.1 (resolved status reported in DSH Discussions #10847)',
  },
  {
    package: 'electron',
    version: '44.7.0',
    context:
      'Resolved in DSH Desktop release tag lockfiles 0.1.5-alpha.1 through 0.2.3-alpha.1 (CVE-2026-115570; bundles Node 24.21.0)',
  },
  {
    package: 'electron',
    version: '44.11.5',
    context:
      'Resolved in DSH Desktop release tag lockfiles from 0.2.3-alpha.2 onward, including 0.3.0-rc.3 (fixed for CVE-2026-115570; bundles Node 24.22.3)',
  },
  {
    package: '@modelcontextprotocol/sdk',
    version: '1.31.0',
    context:
      'Resolved in DSH 0.3.0-rc.2 and 0.3.0-rc.3 (direct dependency of packages/subagent/subagent-claude-code); exposes GHSA-22jm-h49p-29qw plus the seeded MCP advisories',
  },
]

// Plugins / ecosystem packages sampled for *plugin-level* advisories in OSV.
/**
 * Community-maintained DSH plugins / clients / catalogs sampled for plugin-level
 * advisories on 2026-12-14. Names come from the 2026-12-14 market audit
 * (01-research/dsh-linux-seeds-2026-12-14/OVERLAP/04-market-trust.md).
 */
export const OSV_COMMUNITY_PACKAGES = [
  'dshmarket',
  'dsh-plugin-catalog',
  'dsh-trust-check',
  'dsh-market-pro',
  '@noob-stupid/dsh-plugin-console',
  'dsh-plugin-health',
  'dsh-undo-savepoint',
  'dsh-open-market',
  '@jieai/dsh-plugin-vet',
  'dsh-score',
  'dsh-secure-audit',
  'dsh-policy-ledger',
  'dsh-plugin-compat-check',
  'dsh-hcb',
  'testatum',
  'dsh-attachment-local',
  'dsh-tool-codereview',
  'dsh-security',
  'dsh-redteam-model',
  'dsh-memento',
  'dsh-plugin-shop',
  'dsh-ee',
  'dsh-client-connection',
]

/**
 * Official @deepseek-ai/dsh-* packages sampled in OSV. These are not
 * third-party plugins; they are checked separately so the coverage numbers are
 * not inflated.
 */
export const OSV_OFFICIAL_PACKAGES = [
  '@deepseek-ai/dsh-attachment-local',
  '@deepseek-ai/dsh-storage-json',
  '@deepseek-ai/dsh-commands',
  '@deepseek-ai/dsh-llm',
  '@deepseek-ai/dsh-sandbox-policy',
  '@deepseek-ai/dsh-session-projection',
  '@deepseek-ai/dsh-session-title',
  '@deepseek-ai/dsh-tool-todo',
  '@deepseek-ai/dsh-client-connection',
]

// ---------------------------------------------------------------------------
// GitHub Security Advisories (GHSA)
// ---------------------------------------------------------------------------
// 17 advisories tied to DSH CVEs / the embedded Node and Electron runtimes, plus 14
// dependency advisories seeded from #10847, #15548 and #12376.
export const GHSA_IDS = [
  // DSH host / runtime CVEs (15 DSH + Node CVE-2026-111497 + Electron CVE-2026-115570)
  'GHSA-8m2g-8cgm-3vcp', // CVE-2026-82533 (GitHub-reviewed)
  'GHSA-23q9-h232-4q79', // CVE-2026-101078
  'GHSA-m9ww-cpfc-8cf2', // CVE-2026-101102
  'GHSA-vcc3-4jvw-qx89', // CVE-2026-101131
  'GHSA-rh7q-h525-wx9f', // CVE-2026-101132
  'GHSA-5mvr-2xwh-9v9q', // CVE-2026-108788
  'GHSA-wc99-rg5g-w3c8', // CVE-2026-108789
  'GHSA-g5wx-c65h-w9px', // CVE-2026-95182
  'GHSA-8rmg-g7v9-j8x6', // CVE-2026-95183
  'GHSA-87qr-qp63-3pcq', // CVE-2026-116367
  'GHSA-4m7q-ghvx-6vx5', // CVE-2026-116368
  'GHSA-h3m7-c9pq-7995', // CVE-2026-82033
  'GHSA-57f4-hq9x-xg3f', // CVE-2026-142226
  'GHSA-pcwh-62r9-5qxh', // CVE-2026-150619
  'GHSA-2cr2-mhc2-cvqc', // CVE-2026-155214 (NVD/VulDB host sandbox-local profile link following)
  'GHSA-9v8h-qqgm-4m35', // CVE-2026-111497 (Node/Brotli)
  'GHSA-jr5w-w6x2-84p9', // CVE-2026-115570 (Electron eMudhra intermediate certificates)
  // Dependency advisories relevant to DSH-pinned versions
  'GHSA-xjj6-f33q-929c', // undici 8.x (CVE-2026-109869)
  'GHSA-4qv8-2p9j-2685', // undici 8.x (CVE-2026-109924)
  'GHSA-f72v-6w45-q472', // undici 8.x (CVE-2026-109841)
  'GHSA-mrhx-c7xc-m3w5', // zod < 4.6.6 (CVE-2023-54404)
  'GHSA-6prh-2h8m-c8cw', // @modelcontextprotocol/client < 2.3.0 (CVE-2026-111769)
  'GHSA-px8p-9vwx-vf98', // fflate < 0.8.3 (CVE-2026-45820)
  'GHSA-46jr-4wx8-v453', // @modelcontextprotocol/server < 2.3.0 (CVE-2026-111768)
  'GHSA-jm63-cq47-j5jp', // @modelcontextprotocol/server < 2.3.0 (CVE-2026-111770)
  'GHSA-rvq5-wwqv-78pq', // @modelcontextprotocol/server < 2.3.0 (CVE-2026-111771)
  'GHSA-7c32-79xj-j3jp', // tar < 8.0.2 (CVE-2026-140240)
  'GHSA-mhqm-9wj8-w7r4', // tar < 8.0.0 (CVE-2026-140244)
  'GHSA-wq5f-xc86-pv6w', // sharp < 0.35.5 (librsvg CVE-2026-96889)
  'GHSA-rgj7-g3m4-5g8c', // sharp < 0.35.4 (libheif)
  'GHSA-22jm-h49p-29qw', // @modelcontextprotocol/sdk < 1.32.0 (CVE-2026-111767; exposed in 0.3.0-rc.2 and 0.3.0-rc.3 lockfiles)
]

// Review status observed in github/advisory-database on 2026-12-14. Used only
// when the live code-search discovery cannot confirm a path.
export const GHSA_REVIEWED_HINTS = {
  'GHSA-8m2g-8cgm-3vcp': true,
}

// Code-search queries against github/advisory-database used for discovery.
export const GHSA_DISCOVERY_QUERIES = [
  '"@deepseek-ai" repo:github/advisory-database',
  '"deepseek-harness" repo:github/advisory-database',
  '"dsh-" repo:github/advisory-database',
]

// ---------------------------------------------------------------------------
// GitHub Discussions on deepseek-ai/deepseek-harness
// ---------------------------------------------------------------------------
// Curated metadata fetch list. Numbers are the security-related discussions
// reviewed for the snapshot:
//   - 587, 9977, 6004, 12376, 14801, 15079: feed entries
//   - 13799, 3354, 243, 10625, 10847, 15548: enrichment / provenance
//   - 14203: recall / submit-review-publish process proposal
//   - 1932, 4661, 5001, 6471, 8645, 12690: disclosure-channel evidence
export const DISCUSSION_NUMBERS = [
  587, 9977, 6004, 12376, 14801, 15079,
  13799, 3354, 243, 10625, 10847, 15548,
  14203,
  1932, 4661, 5001, 6471, 8645, 12690,
]

export const DISCUSSION_SEARCH_QUERY =
  'repo:deepseek-ai/deepseek-harness security OR vulnerability OR CVE OR 漏洞 OR 安全'

// API checks recorded to document the *observed* reporting channel state.
export const REPO_CHECKS = [
  {
    name: 'SECURITY.md (repository root)',
    method: 'GET',
    path: '/repos/deepseek-ai/deepseek-harness/contents/SECURITY.md',
    kind: 'security_md',
  },
  {
    name: 'SECURITY.md (deepseek-ai/.github)',
    method: 'GET',
    path: '/repos/deepseek-ai/.github/contents/SECURITY.md',
    kind: 'security_md',
  },
  {
    name: 'GitHub private vulnerability reporting',
    method: 'GET',
    path: '/repos/deepseek-ai/deepseek-harness/private-vulnerability-reporting',
    kind: 'private_reporting',
  },
]

// Disclosure-channel evidence discussions (chronological).
export const PROCESS_EVIDENCE_DISCUSSIONS = [1932, 4661, 5001, 6471, 8645, 12690]
// Recall / review-flow process proposal.
export const RECALL_PROCESS_DISCUSSIONS = [14203]
