// Human-reviewed curation layer for the DSH advisory feed.
//
// Raw facts (dates, CVSS scores, CWE ids, GHSA ranges, package names, URLs)
// come from raw/*.json, which is fetched by scripts/fetch.mjs. This file only
// adds editorial fields that cannot be derived automatically: concise safe
// summaries (no exploit steps), scope classification, affected-version
// interpretation, recall advice, verification/disclosure notes, and links to
// public DSH Discussions.
//
// Rules used while curating:
//   - Do not invent CVE/GHSA IDs, fixed versions, CVSS scores, or dates.
//   - Do not copy PoC code or step-by-step exploit instructions from reports.
//   - Mark non-plugin-level items explicitly (plugin_level: false).
//   - Where an authoritative source does not state a fixed version, use null
//     and say so; do not infer a fix.
//   - "unscored" means the public source did not assign a severity/CVSS.

// ---------------------------------------------------------------------------
// NVD CVE entries: all 15 DSH-related CVEs found in NVD, plus the embedded
// Node.js/Brotli CVE linked to DSH Desktop 0.2.1-rc.2.
// ---------------------------------------------------------------------------
export const NVD_CURATION = {
  'CVE-2026-82533': {
    title: 'DeepSeek Harness local control-plane authentication bypass (Host header)',
    summary:
      'Authentication bypass in the DSH local agent-control HTTP API: on the default configuration a confined tool process can reach the loopback API without credentials, and an exposed port widens the impact. A vendor fix commit and release are referenced; fixed in 0.1.2-alpha.1.',
    scope: 'bundled_package',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/client/connection',
      published_packages: ['@deepseek-ai/dsh-client-connection'],
      note: 'GitHub-reviewed GHSA-8m2g-8cgm-3vcp publishes the npm range against @deepseek-ai/dsh-client-connection.',
    },
    affected_versions: '< 0.1.2-alpha.1 (all releases before 0.1.2-alpha.1)',
    affected_ranges: [{ introduced: '0.0.0', fixed: '0.1.2-alpha.1' }],
    fixed_version: '0.1.2-alpha.1',
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-09-08 (status: Deferred); corroborated by GitHub-reviewed GHSA-8m2g-8cgm-3vcp with an npm package range and by OSV. Primary CVSS is NVD v3.1 (9.6, secondary source disclosure@vulncheck.com); NVD v4.0 (9.4) is also recorded.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE and GitHub-reviewed GHSA; NVD references the fix commit 3e24087 and the dsh-v0.1.2-alpha.1 release.',
    vendor_response: 'fix-referenced',
    recall_advice:
      'Upgrade @deepseek-ai/dsh (and @deepseek-ai/dsh-client-connection) to >= 0.1.2-alpha.1. Do not expose the local control-plane port through tunnels, SSH forwards, or reverse proxies. Advisory-only: no plugin-level yank/recall mechanism is available.',
    replacement: null,
    extra_sources: [
      {
        type: 'vendor-release',
        label: 'DSH release dsh-v0.1.2-alpha.1',
        url: 'https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.1.2-alpha.1',
      },
      {
        type: 'vendor-commit',
        label: 'Vendor fix commit 3e24087',
        url: 'https://github.com/deepseek-ai/deepseek-harness/commit/3e24087bfaeabe40b58ba2f7b936895b8f93fe27',
      },
    ],
    notes:
      'Non-plugin-level: bundled official DSH package / host control plane. This is the only NVD DSH CVE with a package-version range in a GitHub-reviewed GHSA.',
  },

  'CVE-2026-82033': {
    title: 'DSH web profile HTTP/WebSocket RPC missing authentication',
    summary:
      'Missing authentication in the DSH web profile HTTP and WebSocket RPC control plane prior to 0.1.2-alpha.2 allows a local process to reach unauthenticated session RPC methods. A vendor fix commit and release are referenced.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'web profile HTTP/WebSocket RPC control plane',
    },
    affected_versions: '< 0.1.2-alpha.2 (prior to 0.1.2-alpha.2)',
    affected_ranges: [{ introduced: '0.0.0', fixed: '0.1.2-alpha.2' }],
    fixed_version: '0.1.2-alpha.2',
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-11-04 (status: Deferred); NVD references the fix commit 3e24087 and the dsh-v0.1.2-alpha.2 release. GHSA-h3m7-c9pq-7995 mirrors the record. Primary CVSS is NVD v3.1 (8.4, secondary source disclosure@vulncheck.com); NVD v4.0 (8.6) is also recorded.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE; NVD references the vendor fix commit and release. No SECURITY.md or private reporting channel was available (see disclosure_process).',
    vendor_response: 'fix-referenced',
    recall_advice:
      'Upgrade to >= 0.1.2-alpha.2. Treat the local RPC control plane as sensitive and do not rely on loopback binding as authentication. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [
      {
        type: 'vendor-release',
        label: 'DSH release dsh-v0.1.2-alpha.2',
        url: 'https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.1.2-alpha.2',
      },
      {
        type: 'vendor-commit',
        label: 'Vendor fix commit 3e24087',
        url: 'https://github.com/deepseek-ai/deepseek-harness/commit/3e24087bfaeabe40b58ba2f7b936895b8f93fe27',
      },
    ],
    notes: 'Non-plugin-level (host RPC control plane).',
  },

  'CVE-2026-95182': {
    title: 'DSH untrusted search path at commit c291e796',
    summary:
      'NVD reports an untrusted search path (CWE-426) in DeepSeek Harness at commit c291e796 that may allow code execution when crafted executable files are opened in place of legitimate content. No fixed release is named in the public record.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'host runtime (commit c291e796)',
    },
    affected_versions: 'commit c291e796 (no release range stated in NVD/GHSA)',
    affected_ranges: [],
    version_matching: 'commit-only',
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-10-16 (status: Deferred); CVSS v3.1 (10.0, critical) from NVD secondary source. GHSA-g5wx-c65h-w9px mirrors the record. No vendor release is named in the sources.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE; NVD status Deferred. NVD references public PoC artifacts; this feed intentionally does not link or reproduce them.',
    vendor_response: 'unknown',
    recall_advice:
      'No fixed release is named in the public record. Track upstream and verify a fix before relying on a newer release; avoid opening untrusted executable files in affected builds. Advisory-only: no plugin-level yank.',
    replacement: null,
    notes:
      'Non-plugin-level. The record targets a development commit (c291e796); this feed does not map it to a release range.',
  },

  'CVE-2026-95183': {
    title: 'DSH context-compaction prompt injection at commit c291e796',
    summary:
      'NVD reports a prompt-injection issue (CWE-94) in DSH context compaction via crafted external content at commit c291e796. No fixed release is named.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'context compaction (commit c291e796)',
    },
    affected_versions: 'commit c291e796 (no release range stated in NVD/GHSA)',
    affected_ranges: [],
    version_matching: 'commit-only',
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-10-16 (status: Deferred); CVSS v3.1 (8.8, high) from NVD secondary source. GHSA-8rmg-g7v9-j8x6 mirrors the record. No vendor release is named.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE; NVD status Deferred. NVD references a public gist; this feed intentionally does not link or reproduce it.',
    vendor_response: 'unknown',
    recall_advice:
      'No fixed release is named in the public record. Treat external content as untrusted input; verify upstream fix status before relying on a newer release. Advisory-only: no plugin-level yank.',
    replacement: null,
    notes: 'Non-plugin-level; commit-pinned record.',
  },

  'CVE-2026-101078': {
    title: 'DSH Landlock sandbox backend isolation weakness (up to 0.1.7-rc.2)',
    summary:
      'NVD/VulDB report an improper isolation/compartmentalization issue (CWE-653) in the Linux Landlock sandbox backend (packages/sandbox/sandbox-local/src/profiles.ts) in DSH up to 0.1.7-rc.2; local attack.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/sandbox/sandbox-local (Landlock backend)',
    },
    affected_versions: '<= 0.1.7-rc.2 (NVD: up to 0.1.7-rc.2)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.1.7-rc.2' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-09-28 (status: Deferred); GHSA-23q9-h232-4q79 mirrors the record. Primary CVSS is v3.1 (6.3, medium, VulDB secondary); NVD v4.0 (1.9, low) is also recorded. NVD description states the vendor was contacted and did not respond.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.',
    vendor_response: 'no-response-reported',
    recall_advice:
      'No fixed version is stated. Upgrade to a release newer than 0.1.7-rc.2 only after confirming the fix; do not treat the Landlock backend as a hard boundary for untrusted local code. Advisory-only: no plugin-level yank.',
    replacement: null,
    notes: 'Non-plugin-level (host sandbox backend).',
  },

  'CVE-2026-101102': {
    title: 'DSH code-mode run_code sandbox issue (up to 0.1.0-rc.7)',
    summary:
      'NVD/VulDB report a sandbox isolation issue in the code-mode run_code path (Code Mode Sandbox) up to 0.1.0-rc.7; the record itself notes DSH documents the worker as containment, not a security boundary.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'code-mode sandbox (run_code)',
    },
    affected_versions: '<= 0.1.0-rc.7 (NVD: up to 0.1.0-rc.7)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.1.0-rc.7' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-09-28 (status: Deferred); GHSA-m9ww-cpfc-8cf2 mirrors the record. Primary CVSS is v3.1 (6.3, medium, VulDB secondary); NVD v4.0 (5.3, medium) is also recorded. NVD description states the vendor did not respond and cites DSH design notes saying the worker is not a security boundary.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.',
    vendor_response: 'no-response-reported',
    recall_advice:
      'No fixed version is stated. Upgrade after confirming an upstream fix; do not run code-mode with host credentials or rely on the worker as an isolation boundary. Advisory-only: no plugin-level yank.',
    replacement: null,
    notes: 'Non-plugin-level (host code-mode worker).',
  },

  'CVE-2026-101131': {
    title: 'DSH E2B integration untrusted input in security decision (up to 0.1.5-rc.3)',
    summary:
      'Low-severity NVD/VulDB record for reliance on untrusted input in the E2B integration (E2B_API_KEY handling) in DSH up to 0.1.5-rc.3; local access required.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/e2b/e2b',
    },
    affected_versions: '<= 0.1.5-rc.3 (NVD: up to 0.1.5-rc.3)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.1.5-rc.3' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-09-28 (status: Deferred); GHSA-vcc3-4jvw-qx89 mirrors the record. Primary CVSS is v3.1 (3.3, low, VulDB primary); NVD v4.0 (1.9, low) is also recorded. NVD description states the vendor did not respond.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.',
    vendor_response: 'no-response-reported',
    recall_advice:
      'Low severity; no fixed version is stated. Upgrade after confirming an upstream fix; avoid exposing E2B credentials to untrusted local environments. Advisory-only: no plugin-level yank.',
    replacement: null,
    notes: 'Non-plugin-level (host E2B integration).',
  },

  'CVE-2026-101132': {
    title: 'DSH bundle patch path traversal in loadProfile (up to 0.1.7-rc.2)',
    summary:
      'NVD/VulDB report path traversal (CWE-22) via the dsh.bundle.patch manifest field in loadProfile (packages/boot/app-boot/src/profile.ts) up to 0.1.7-rc.2. Public report: DSH Discussions #3354.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/boot/app-boot (bundle patch handler)',
    },
    affected_versions: '<= 0.1.7-rc.2 (NVD: up to 0.1.7-rc.2)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.1.7-rc.2' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-09-28 (status: Deferred); GHSA-rh7q-h525-wx9f mirrors the record. Primary CVSS is v3.1 (3.1, low, VulDB secondary); NVD v4.0 (1.3, low) is also recorded. NVD references DSH Discussions #3354 as the public report and states the vendor did not respond.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB and public DSH Discussion #3354; NVD status Deferred; vendor non-response stated.',
    vendor_response: 'no-response-reported',
    recall_advice:
      'No fixed version is stated. Upgrade after upstream confirmation; do not install untrusted bundles or rely on bundle patch paths being confined. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [{ discussion: 3354 }],
    notes: 'Non-plugin-level, but directly relevant to how plugins/bundles are installed.',
  },

  'CVE-2026-108788': {
    title: 'DSH sandbox spawn profile issue (up to 0.1.1-rc.2)',
    summary:
      'NVD/VulDB report a sandbox issue in the spawn path when manipulating the profile in DSH up to 0.1.1-rc.2; local attack, medium severity.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'sandbox spawn (profile handling)',
    },
    affected_versions: '<= 0.1.1-rc.2 (NVD: up to 0.1.1-rc.2)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.1.1-rc.2' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-10-12 (status: Deferred); GHSA-5mvr-2xwh-9v9q mirrors the record. Primary CVSS is v3.1 (5.3, medium, VulDB secondary); NVD v4.0 (1.9, low) is also recorded. NVD description states the vendor did not respond.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.',
    vendor_response: 'no-response-reported',
    recall_advice:
      'No fixed version is stated. Upgrade after confirming an upstream fix; review profile handling before running untrusted profiles. Advisory-only: no plugin-level yank.',
    replacement: null,
    notes: 'Non-plugin-level (host sandbox).',
  },

  'CVE-2026-108789': {
    title: 'DSH workflow worker behavioral-workflow enforcement issue (up to 0.1.1-rc.2)',
    summary:
      'NVD/VulDB report improper enforcement of behavioral workflow (CWE-840/841) in dsh-workflow-worker-thread up to 0.1.1-rc.2. Public report: DSH Discussions #243 (workflow tool vm escape).',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'dsh-workflow-worker-thread',
    },
    affected_versions: '<= 0.1.1-rc.2 (NVD: up to 0.1.1-rc.2)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.1.1-rc.2' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-10-12 (status: Deferred); GHSA-wc99-rg5g-w3c8 mirrors the record. Primary CVSS is v3.1 (5.5, medium, VulDB secondary); NVD v4.0 (2.0, low) is also recorded. NVD references DSH Discussions #243 and states the vendor did not respond.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB and public DSH Discussion #243; NVD status Deferred; vendor non-response stated.',
    vendor_response: 'no-response-reported',
    recall_advice:
      'No fixed version is stated. Upgrade after confirming an upstream fix; do not treat workflow worker threads as a sandbox boundary. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [{ discussion: 243 }],
    notes: 'Non-plugin-level (host workflow worker).',
  },

  'CVE-2026-116367': {
    title: 'DSH cordis-host-runner sandbox createContext issue (up to 0.1.0-rc.5)',
    summary:
      'NVD/VulDB report a sandbox issue in packages/extensions/cordis-host-runner/src/sandbox.ts (createContext) up to 0.1.0-rc.5. A separate public report, DSH-DISC-9977, describes a node:vm escape in the dynamic plugin host path at a later version.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/extensions/cordis-host-runner/src/sandbox.ts',
    },
    affected_versions: '<= 0.1.0-rc.5 (NVD: up to 0.1.0-rc.5)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.1.0-rc.5' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-10-26 (status: Deferred); GHSA-87qr-qp63-3pcq mirrors the record. Primary CVSS is v3.1 (6.3, medium, VulDB secondary); NVD v4.0 (5.3, medium) is also recorded. NVD description states the vendor did not respond.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.',
    vendor_response: 'no-response-reported',
    recall_advice:
      'No fixed version is stated. Upgrade after confirming an upstream fix; do not treat the dynamic plugin vm sandbox as a containment boundary (see DSH-DISC-9977). Advisory-only: no plugin-level yank.',
    replacement: null,
    related_ids: ['DSH-DISC-9977'],
    notes:
      'Non-plugin-level CVE record. Related to plugin runtime, but reported against a different version/CWE than DSH-DISC-9977; not merged.',
  },

  'CVE-2026-116368': {
    title: 'DSH browser-auth improper authorization (up to 0.2.0-rc.2)',
    summary:
      'NVD/VulDB report improper authorization in browser auth (packages/client/connection/src/browser-auth.ts) in DSH up to 0.2.0-rc.2; high severity per NVD CVSS v3.1.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/client/connection (browser-auth)',
    },
    affected_versions: '<= 0.2.0-rc.2 (NVD: up to 0.2.0-rc.2)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.2.0-rc.2' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-10-26 (status: Deferred); GHSA-4m7q-ghvx-6vx5 mirrors the record. Primary CVSS is v3.1 (7.3, high, VulDB secondary); NVD v4.0 (6.9, medium) is also recorded. NVD description states the vendor did not respond.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB; NVD status Deferred; vendor non-response stated in the record.',
    vendor_response: 'no-response-reported',
    recall_advice:
      'No fixed version is stated. Upgrade after confirming an upstream fix; restrict exposure of browser-auth endpoints. Advisory-only: no plugin-level yank.',
    replacement: null,
    notes: 'Non-plugin-level (host browser auth).',
  },

  'CVE-2026-142226': {
    title: 'DSH experimental inspector RCE via unauthenticated CDP WebSocket (through 0.2.3-alpha.3)',
    summary:
      'NVD/VulnCheck report RCE in the experimental inspector through 0.2.3-alpha.3: local processes or malicious web pages can reach an unauthenticated CDP WebSocket and execute code in the host Node.js process. No fixed version is named.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/experimental/inspector',
    },
    affected_versions: '<= 0.2.3-alpha.3 (NVD: through 0.2.3-alpha.3)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.2.3-alpha.3' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-12-02 (status: Deferred); GHSA-57f4-hq9x-xg3f mirrors the record. Primary CVSS is v3.1 (7.5, high, NVD secondary source disclosure@vulncheck.com); NVD v4.0 (7.7, high) is also recorded. No fixed version is named in the sources.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE (VulnCheck); NVD status Deferred; no fixed version named. No vendor-response outcome is stated in NVD.',
    vendor_response: 'unknown',
    recall_advice:
      'Avoid exposing the experimental inspector; upgrade to a release newer than 0.2.3-alpha.3 only after confirming the fix (no fixed version is named). Advisory-only: no plugin-level yank.',
    replacement: null,
    notes: 'Non-plugin-level (experimental host inspector).',
  },

  'CVE-2026-150619': {
    title: 'DSH macOS Seatbelt profile information disclosure (up to 0.2.3-alpha.4)',
    summary:
      'NVD/VulDB report information disclosure via seatbeltProfileArgs in the sandbox-local profiles up to 0.2.3-alpha.4. Public report DSH-DISC-13799 describes a sandboxed tool process reading the parent DSH environment (provider keys) on macOS. No fixed version is named.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/sandbox/sandbox-local/src/profiles.ts',
    },
    affected_versions: '<= 0.2.3-alpha.4 (NVD: up to 0.2.3-alpha.4)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.2.3-alpha.4' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-12-13 (status: Deferred); GHSA-pcwh-62r9-5qxh mirrors the record. Primary CVSS is v3.1 (4.3, medium, VulDB primary); NVD v4.0 (2.1, low) is also recorded. NVD references DSH Discussions #13799 and says the vendor was contacted early (no outcome stated).',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE and public DSH Discussion #13799; NVD status Deferred.',
    vendor_response: 'contacted-response-unknown',
    recall_advice:
      'No fixed version is stated. Upgrade after confirming an upstream fix; on macOS do not rely on workspace-write to protect parent-process environment secrets. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [{ discussion: 13799 }],
    notes: 'Non-plugin-level (host sandbox on macOS).',
  },

  'CVE-2026-111497': {
    title: 'Node.js / Brotli decoder out-of-bounds write (embedded DSH runtime)',
    summary:
      'NVD-analyzed critical buffer overflow in the Brotli decoder affecting Node.js lines that include 24.21.0. DSH Desktop 0.2.1-rc.2 reported an embedded Node 24.21.0 (DSH Discussions #10625); release-tag verification maps Electron 44.0.0/44.7.0 (DSH 0.1.5-alpha.1–0.2.3-alpha.1) to Node 24.18.1/24.21.0 and Electron 44.11.5 (DSH 0.2.3-alpha.2 onward, including 0.3.0-rc.3) to Node 24.22.3. Fixed Node releases include 22.23.4, 24.22.1 and 26.12.1.',
    kind: 'runtime-advisory',
    scope: 'runtime_dependency',
    package: {
      name: 'node',
      ecosystem: 'runtime',
      component: 'embedded Node.js runtime (Desktop/Electron)',
      note: 'DSH Desktop 0.2.1-rc.2 reported embedded Node 24.21.0 in DSH Discussions #10625. Release-tag verification: Electron 44.7.0 (DSH 0.1.5-alpha.1–0.2.3-alpha.1) bundles Node 24.21.0; Electron 44.11.5 (DSH 0.2.3-alpha.2 onward, including 0.3.0-rc.3) bundles Node 24.22.3.',
    },
    affected_versions:
      'Node.js < 22.23.4; >= 23.0.0 < 24.22.1; >= 25.0.0 < 26.12.1 (Node CPE ranges in NVD; Brotli 1.0.3–1.2.0). DSH Desktop 0.2.1-rc.2 reported Node 24.21.0.',
    affected_ranges: [
      { introduced: '0.0.0', fixed: '22.23.4' },
      { introduced: '23.0.0', fixed: '24.22.1' },
      { introduced: '25.0.0', fixed: '26.12.1' },
    ],
    fixed_version: '24.22.1',
    fixed_versions: ['22.23.4', '24.22.1', '26.12.1'],
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-10-22, status: Analyzed. Primary CVSS is NVD v3.1 (9.8, critical); NVD v4.0 (9.2, critical) is also recorded. GHSA-9v8h-qqgm-4m35 covers the same issue. Node CPE ranges and fixed versions are taken from NVD configurations; the DSH embedded version is from DSH Discussions #10625. Release-tag runtime matrix (Electron release metadata): Electron 44.0.0 → Node 24.18.1 and Electron 44.7.0 → Node 24.21.0 are inside the affected 24.x range; Electron 44.11.5 → Node 24.22.3 is fixed. DSH 0.2.3-alpha.2 onward (including 0.3.0-rc.3) resolves Electron 44.11.5.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE and GHSA; Node security releases are referenced by NVD; DSH exposure was raised publicly in DSH Discussions #10625. DSH resolves the affected Electron/Node pairing from 0.2.3-alpha.2 onward; 0.3.0-rc.3 is verified through its release-tag lockfile.',
    vendor_response: 'fix-referenced',
    recall_advice:
      'Upgrade the embedded runtime to Node >= 24.22.1 (or >= 22.23.4 on the 22.x line / >= 26.12.1 on the 26.x line). Check process.versions.node in the DSH Desktop build; do not rely on a DSH version string alone. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [
      {
        type: 'vendor-advisory',
        label: 'Node.js October 2026 security releases',
        url: 'https://nodejs.org/en/blog/vulnerability/october-2026-security-releases',
      },
      {
        type: 'runtime-metadata',
        label: 'Electron release metadata (bundled Node versions)',
        url: 'https://releases.electronjs.org/releases.json',
      },
      {
        type: 'vendor-release',
        label: 'DSH release dsh-v0.2.2-rc.5 (Electron 44.7.0 / Node 24.21.0)',
        url: 'https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.2.2-rc.5',
      },
      {
        type: 'release-lockfile',
        label: 'DSH v0.3.0-rc.3 release lockfile (Electron 44.11.5)',
        url: 'https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml',
      },
      { discussion: 10625 },
    ],
    dsh_exposure: {
      pinned_version: '24.21.0',
      reported_versions: ['0.2.1-rc.2'],
      status:
        'DSH Desktop 0.2.1-rc.2 reported embedded Node 24.21.0 (DSH Discussions #10625). Release-tag verification maps Electron 44.0.0/44.7.0 (DSH 0.1.5-alpha.1–0.2.3-alpha.1) to Node 24.18.1/24.21.0 (affected) and Electron 44.11.5 (DSH 0.2.3-alpha.2 onward, including 0.3.0-rc.3) to Node 24.22.3 (fixed).',
      sources: ['DSH-DISC-10625', 'release-tag runtime matrix'],
    },
    notes:
      'Non-plugin-level runtime dependency. NVD record also lists non-Node Brotli CPEs; this entry only maps the Node.js runtime range relevant to DSH. The 0.3.0-rc.3 embedded Node version is verified indirectly via its Electron 44.11.5 pin and public Electron release metadata (Node 24.22.3); shipped binaries were not inspected. See raw/releases.json runtime matrix.',
  },

  'CVE-2026-115570': {
    title: 'Electron eMudhra intermediate certificate bypass (embedded DSH Desktop runtime)',
    summary:
      'NVD/GitHub report that Electron before 42.11.16, 43.8.1, 44.9.1 and 45.0.0-beta.6 did not block compromised eMudhra intermediate certificates in Chromium networking and Node.js TLS/HTTPS/fetch, allowing an attacker who can intercept traffic and holds a certificate from those intermediates to impersonate a TLS server. DSH Desktop release tags 0.1.5-alpha.1 through 0.2.3-alpha.1 resolve Electron 44.0.0/44.7.0; fixed from DSH 0.2.3-alpha.2 (Electron 44.11.5).',
    kind: 'runtime-advisory',
    scope: 'runtime_dependency',
    package: {
      name: 'electron',
      ecosystem: 'npm',
      component: 'embedded Electron runtime (DSH Desktop)',
      note: 'DSH Desktop is built with Electron (apps/desktop/package.json; resolved in pnpm-lock.yaml). 0.3.0-rc.3 resolves Electron 44.11.5, which includes the fix.',
    },
    affected_versions:
      'Electron < 42.11.16; >= 43.0.0-alpha.1 < 43.8.1; >= 44.0.0-alpha.1 < 44.9.1; >= 45.0.0-alpha.1 < 45.0.0-beta.6. DSH Desktop 0.1.5-alpha.1–0.2.3-alpha.1 resolve Electron 44.0.0/44.7.0; DSH 0.2.3-alpha.2 onward resolves 44.11.5.',
    affected_ranges: [
      { introduced: '0.0.0', fixed: '42.11.16' },
      { introduced: '43.0.0-alpha.1', fixed: '43.8.1' },
      { introduced: '44.0.0-alpha.1', fixed: '44.9.1' },
      { introduced: '45.0.0-alpha.1', fixed: '45.0.0-beta.6' },
    ],
    fixed_version: '44.9.1',
    fixed_versions: ['42.11.16', '43.8.1', '44.9.1', '45.0.0-beta.6'],
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-10-23 (status: Awaiting Analysis); GHSA-jr5w-w6x2-84p9 (high, CVSS 7.4 from GitHub) publishes the npm electron ranges and fixed versions; OSV returns GHSA-jr5w-w6x2-84p9 for electron@44.7.0 and no advisory for electron@44.11.5. DSH release-tag matrix: 0.1.5-alpha.1–0.2.3-alpha.1 declare/lock Electron 44.0.0 or 44.7.0; 0.2.3-alpha.2 onward (including 0.3.0-rc.3) locks Electron 44.11.5.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE, GitHub advisory GHSA-jr5w-w6x2-84p9, and upstream Electron releases (42.11.16, 43.8.1, 44.9.1, 45.0.0-beta.6). DSH fixed its bundled Electron in 0.2.3-alpha.2 (44.11.5). No DSH SECURITY.md or private reporting channel was available (see disclosure_process).',
    vendor_response: 'fix-referenced',
    recall_advice:
      'Use DSH Desktop releases from 0.2.3-alpha.2 onward (Electron 44.11.5) or later; older DSH Desktop builds 0.1.5-alpha.1–0.2.3-alpha.1 resolve Electron 44.0.0/44.7.0 and are affected. Verify the actual bundled Electron version; do not rely on TLS interception being blocked. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [
      {
        type: 'runtime-metadata',
        label: 'Electron release metadata (bundled Node versions)',
        url: 'https://releases.electronjs.org/releases.json',
      },
      {
        type: 'vendor-release',
        label: 'DSH release dsh-v0.2.2-rc.5 (electron ^44.7.0)',
        url: 'https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.2.2-rc.5',
      },
      {
        type: 'vendor-release',
        label: 'DSH release dsh-v0.2.3-alpha.2 (electron ^44.11.5)',
        url: 'https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.2.3-alpha.2',
      },
      {
        type: 'release-lockfile',
        label: 'DSH v0.2.2-rc.5 pnpm-lock.yaml (electron 44.7.0)',
        url: 'https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.2.2-rc.5/pnpm-lock.yaml',
      },
      {
        type: 'release-lockfile',
        label: 'DSH v0.3.0-rc.3 pnpm-lock.yaml (electron 44.11.5)',
        url: 'https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml',
      },
    ],
    dsh_exposure: {
      pinned_version: '44.7.0',
      pinned_in: ['apps/desktop (DSH Desktop Electron runtime)'],
      reported_versions: [],
      status:
        'DSH Desktop 0.1.5-alpha.1–0.2.3-alpha.1 declare/lock Electron 44.0.0/44.7.0 (< 44.9.1, affected); 0.2.3-alpha.2 onward (including 0.3.0-rc.3) resolve Electron 44.11.5 (fixed). DSH Discussion #13537 is titled CVE-2026-115570 but has no technical content.',
      sources: ['release-tag runtime matrix'],
    },
    notes:
      'Non-plugin-level runtime dependency. Electron 44.7.0 bundles Node 24.21.0 and Electron 44.11.5 bundles Node 24.22.3; the DSH upgrade therefore also moves the embedded Node runtime above the CVE-2026-111497 fix line (24.22.1). NVD has not independently analyzed the record (status Awaiting Analysis); CVSS is from GitHub. DSH release-tag evidence is in raw/releases.json.',
  },

  'CVE-2026-155214': {
    title: 'DSH sandbox-local profile link following (up to 0.3.0-rc.3)',
    summary:
      'NVD/VulDB report a link-following issue (CWE-59) in the local sandbox profile handling (packages/sandbox/sandbox-local/src/profiles.ts) in DeepSeek Harness up to 0.3.0-rc.3. The attack must be carried out locally; NVD states the exploit is publicly available and might be used. No fixed release is named in the public record.',
    scope: 'host',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/sandbox/sandbox-local/src/profiles.ts',
    },
    affected_versions: '<= 0.3.0-rc.3 (NVD: up to 0.3.0-rc.3; OSV lists 0.3.0-rc.1/rc.2/rc.3)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.3.0-rc.3' }],
    fixed_version: null,
    verification_status: 'authoritative-nvd',
    verification_notes:
      'NVD record published 2026-12-18 (status: Deferred); GHSA-2cr2-mhc2-cvqc mirrors the record (unreviewed). Primary CVSS is v3.1 (3.3, low, VulDB secondary); NVD v4.0 (1.9, low) is also recorded. OSV lists Git ranges covering 0.3.0-rc.1 through 0.3.0-rc.3 and cites a public proof of concept.',
    disclosure_status: 'public-cve',
    disclosure_notes:
      'Public CVE via VulDB and NVD; GHSA-2cr2-mhc2-cvqc is an unreviewed mirror. The record references a public proof-of-concept repository; this feed intentionally does not link or reproduce it.',
    vendor_response: 'unknown',
    recall_advice:
      'No fixed version is stated. Upgrade to a release newer than 0.3.0-rc.3 only after confirming an upstream fix; do not rely on the local sandbox profile boundary for untrusted local code. Advisory-only: no plugin-level yank.',
    replacement: null,
    notes: 'Non-plugin-level (host sandbox-local profile handling).',
  },
}

// ---------------------------------------------------------------------------
// Dependency advisories (GitHub Security Advisories + OSV)
// ---------------------------------------------------------------------------
// Build derives title, ranges, fixed versions, severity, CVSS, dates and URLs
// from raw/ghsa.json + raw/osv.json. This file supplies the DSH exposure
// mapping, safe summary, and recall advice.
// ---------------------------------------------------------------------------
export const GHSA_CURATION = {
  'GHSA-xjj6-f33q-929c': {
    primaryPackage: 'undici',
    dshFix: '8.12.2',
    summary:
      'A malicious server can crash the Node.js process through an unhandled error when a response carries more than five content-encodings. Fixed in undici 8.12.2 (8.x), 7.30.1 (7.x) and 6.29.1 (6.x).',
    dsh_exposure: {
      pinned_version: '8.11.2',
      pinned_in: ['packages/util/http-proxy', 'packages/web/web-fetch-http'],
      reported_versions: ['0.2.1-rc.2', '0.2.1-rc.3'],
      status:
        'Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved).',
      sources: ['DSH-DISC-10847'],
    },
    recall_advice:
      'Upgrade undici to >= 8.12.2 for the 8.x line (or 6.29.1 / 7.30.1 for older lines). For DSH, use a release resolving undici >= 8.12.2; npm overrides are a fragile workaround. Verify the actual resolved tree with npm audit/OSV. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 10847 }],
    notes:
      'OSV query for undici@8.11.2 returned 8 advisories on 2026-12-14; this feed seeds the 3 cited in DSH Discussions #10847.',
  },

  'GHSA-4qv8-2p9j-2685': {
    primaryPackage: 'undici',
    dshFix: '8.12.2',
    summary:
      'undici EventSource parser can be driven to exhaust process memory by a malicious or compromised SSE peer. Fixed in undici 8.12.2 (8.x), 7.30.1 (7.x) and 6.29.1 (6.x).',
    dsh_exposure: {
      pinned_version: '8.11.2',
      pinned_in: ['packages/util/http-proxy', 'packages/web/web-fetch-http'],
      reported_versions: ['0.2.1-rc.2', '0.2.1-rc.3'],
      status:
        'Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved).',
      sources: ['DSH-DISC-10847'],
    },
    recall_advice:
      'Upgrade undici to >= 8.12.2 for the 8.x line (or 6.29.1 / 7.30.1 for older lines). For DSH, use a release resolving undici >= 8.12.2; verify the resolved tree. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 10847 }],
    notes:
      'OSV query for undici@8.11.2 returned 8 advisories on 2026-12-14; this feed seeds the 3 cited in DSH Discussions #10847.',
  },

  'GHSA-f72v-6w45-q472': {
    primaryPackage: 'undici',
    dshFix: '8.12.2',
    summary:
      'undici fetch() Subresource Integrity validation can be bypassed by a non-lowercase algorithm token. Fixed in undici 8.12.2 (8.x) and 7.30.1 (7.x).',
    dsh_exposure: {
      pinned_version: '8.11.2',
      pinned_in: ['packages/util/http-proxy', 'packages/web/web-fetch-http'],
      reported_versions: ['0.2.1-rc.2', '0.2.1-rc.3'],
      status:
        'Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says DSH 0.3.0-alpha.1 resolves undici 8.12.4 (resolved).',
      sources: ['DSH-DISC-10847'],
    },
    recall_advice:
      'Upgrade undici to >= 8.12.2 for the 8.x line (or 7.30.1 for 7.x). For DSH, use a release resolving undici >= 8.12.2; verify the resolved tree. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 10847 }],
    notes:
      'OSV query for undici@8.11.2 returned 8 advisories on 2026-12-14; this feed seeds the 3 cited in DSH Discussions #10847.',
  },

  'GHSA-mrhx-c7xc-m3w5': {
    primaryPackage: 'zod',
    dshFix: '4.6.6',
    summary:
      'zod schemas can exhaust memory when validating oversized constrained collections. Fixed in zod 4.6.6.',
    dsh_exposure: {
      pinned_version: '4.4.3',
      pinned_in: ['~50 @deepseek-ai/dsh-* packages (e.g. mcp-client, dsh-agent-loop, dsh-api-*-controller)'],
      reported_versions: ['0.2.1-rc.2', '0.2.1-rc.3', '0.2.2-alpha.3'],
      status:
        'Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up comment says six official packages still pinned zod 4.4.3 in 0.2.2-alpha.3; DSH 0.3.0-alpha.1 resolves zod 4.6.6 (resolved).',
      sources: ['DSH-DISC-10847'],
    },
    recall_advice:
      'Upgrade zod to >= 4.6.6. For DSH, prefer a release that resolves zod >= 4.6.6 (reported resolved in 0.3.0-alpha.1); npm overrides work only if all pins are overridden. Verify the published tree with npm audit/OSV. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 10847 }],
    notes:
      'The GHSA/OSV alias is CVE-2023-54404; the 2026 GHSA publication date reflects advisory publication, not the original discovery date.',
  },

  'GHSA-6prh-2h8m-c8cw': {
    primaryPackage: '@modelcontextprotocol/client',
    otherAffectedPackages: ['@modelcontextprotocol/sdk'],
    dshFix: '2.3.0',
    summary:
      'MCP TypeScript SDK HTTP client transports and OAuth flows followed cross-origin redirects and re-sent custom headers and request bodies. Fixed in @modelcontextprotocol/client 2.3.0 (SDK 1.32.0).',
    dsh_exposure: {
      pinned_version: '2.2.0',
      pinned_in: ['@deepseek-ai/dsh-mcp-client'],
      reported_versions: ['0.2.1-rc.2', '0.2.1-rc.3', '0.3.0-alpha.1'],
      status:
        'Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says @deepseek-ai/dsh-mcp-client still pins @modelcontextprotocol/client@2.2.0 in 0.3.0-alpha.1 (still affected).',
      sources: ['DSH-DISC-10847'],
    },
    recall_advice:
      'Upgrade @modelcontextprotocol/client to >= 2.3.0 (or @modelcontextprotocol/sdk to >= 1.32.0). For DSH, use a release that updates dsh-mcp-client beyond 2.2.0; npm overrides are a fragile workaround. Verify the resolved tree. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 10847 }],
    notes:
      'GHSA affects both @modelcontextprotocol/client and @modelcontextprotocol/sdk; this entry is keyed to the package DSH pins and lists the SDK as another affected package.',
  },

  'GHSA-22jm-h49p-29qw': {
    primaryPackage: '@modelcontextprotocol/sdk',
    dshFix: '1.32.0',
    summary:
      'MCP TypeScript SDK experimental tasks were not tied to the session that created them, so a task could be accessed or acted on outside its originating session. Fixed in @modelcontextprotocol/sdk 1.32.0.',
    dsh_exposure: {
      pinned_version: '1.31.0',
      pinned_in: [
        'packages/subagent/subagent-claude-code (direct dependency in 0.3.0-rc.3 lockfile)',
        '@anthropic-ai/claude-agent-sdk (transitive dependent)',
      ],
      reported_versions: [],
      status:
        'Found during the 2026-12-15 DSH v0.3.0-rc.2 review and still present in the 2026-12-17 v0.3.0-rc.3 review: the release-tag lockfile resolves @modelcontextprotocol/sdk@1.31.0, which is inside the affected range >= 1.24.0, < 1.32.0. Earlier DSH versions were not mapped for this advisory in this snapshot; #10847/#15548 reported the MCP client/server advisories, not this SDK-only advisory.',
      sources: ['DSH release dsh-v0.3.0-rc.3 lockfile'],
    },
    recall_advice:
      'Upgrade @modelcontextprotocol/sdk to >= 1.32.0 (or @modelcontextprotocol/client and @modelcontextprotocol/server to >= 2.3.0, whose 1.32.0 SDK dependency clears this range). For DSH, use a release resolving SDK >= 1.32.0; verify the installed tree with npm audit/OSV. Advisory-only: no plugin-level yank.',
    related_ids: ['GHSA-6prh-2h8m-c8cw', 'GHSA-46jr-4wx8-v453', 'GHSA-rvq5-wwqv-78pq'],
    extra_sources: [],
    notes:
      'New dependency advisory added during the 2026-12-15 refresh after the 0.3.0-rc.2 lockfile exposed @modelcontextprotocol/sdk@1.31.0; still resolved at 1.31.0 in the 0.3.0-rc.3 lockfile. OSV query for @modelcontextprotocol/sdk@1.31.0 returned 4 advisories: this SDK-only advisory plus the three MCP client/server advisories already seeded. Not a plugin-level CVE.',
  },

  'GHSA-px8p-9vwx-vf98': {
    primaryPackage: 'fflate',
    dshFix: '0.8.3',
    summary:
      'fflate unzipSync() can enter an infinite loop on malformed ZIP64 archives, causing denial of service. Fixed in fflate 0.8.3 (and corresponding earlier lines).',
    dsh_exposure: {
      pinned_version: '0.8.2',
      pinned_in: ['@deepseek-ai/libreoffice-kit (nested dependency)'],
      reported_versions: ['0.2.1-rc.2', '0.2.1-rc.3', '0.3.0-alpha.1'],
      status:
        'Reported in DSH 0.2.1-rc.2 / 0.2.1-rc.3 (#10847); follow-up says @deepseek-ai/libreoffice-kit@0.2.5 still pins fflate@0.8.2 as a nested dependency in 0.3.0-alpha.1 (still affected).',
      sources: ['DSH-DISC-10847'],
    },
    recall_advice:
      'Upgrade fflate to >= 0.8.3; for DSH, update @deepseek-ai/libreoffice-kit to a release that resolves fflate >= 0.8.3. A top-level fflate override may not replace the nested copy; verify the resolved tree. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 10847 }],
    notes:
      'GHSA labels this medium while its CVSS v3.1 vector scores 7.5; both are shown as published, without overriding the source severity label.',
  },

  'GHSA-46jr-4wx8-v453': {
    primaryPackage: '@modelcontextprotocol/server',
    otherAffectedPackages: ['@modelcontextprotocol/sdk'],
    dshFix: '2.3.0',
    summary:
      'MCP TypeScript server SDK put no limit on array elements/object keys validated in one request, so a request within the default size limit could exhaust server memory. Fixed in @modelcontextprotocol/server 2.3.0 (SDK 1.32.0).',
    dsh_exposure: {
      pinned_version: '2.2.0',
      pinned_in: ['packages/experimental/cua-mcp (runtime dependency)', 'packages/mcp/mcp-client (dev dependency)'],
      reported_versions: ['0.3.0-alpha.1', '0.3.0-rc.1'],
      status:
        'Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548).',
      sources: ['DSH-DISC-10847', 'DSH-DISC-15548'],
    },
    recall_advice:
      'Upgrade @modelcontextprotocol/server to >= 2.3.0 (or @modelcontextprotocol/sdk to >= 1.32.0). For DSH, use a release that updates cua-mcp/mcp-client pins; verify the packaged tree. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 15548 }, { discussion: 10847 }],
    notes: 'One of 3 advisories OSV returned for @modelcontextprotocol/server@2.2.0 on 2026-12-14.',
  },

  'GHSA-jm63-cq47-j5jp': {
    primaryPackage: '@modelcontextprotocol/server',
    dshFix: '2.3.0',
    summary:
      'MCP TypeScript server SDK could deliver one HTTP client’s messages to another when clients shared a stateless transport or a server instance. Fixed in @modelcontextprotocol/server 2.3.0.',
    dsh_exposure: {
      pinned_version: '2.2.0',
      pinned_in: ['packages/experimental/cua-mcp (runtime dependency)', 'packages/mcp/mcp-client (dev dependency)'],
      reported_versions: ['0.3.0-alpha.1', '0.3.0-rc.1'],
      status:
        'Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548).',
      sources: ['DSH-DISC-10847', 'DSH-DISC-15548'],
    },
    recall_advice:
      'Upgrade @modelcontextprotocol/server to >= 2.3.0. For DSH, use a release that updates cua-mcp/mcp-client pins; verify the packaged tree. Avoid sharing one stateless transport or server instance across clients in the meantime. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 15548 }, { discussion: 10847 }],
    notes: 'One of 3 advisories OSV returned for @modelcontextprotocol/server@2.2.0 on 2026-12-14.',
  },

  'GHSA-rvq5-wwqv-78pq': {
    primaryPackage: '@modelcontextprotocol/server',
    otherAffectedPackages: ['@modelcontextprotocol/sdk', '@modelcontextprotocol/express', '@modelcontextprotocol/server-legacy'],
    dshFix: '2.3.0',
    summary:
      'MCP TypeScript server SDK bearer authentication accepted tokens issued for another service. Fixed in @modelcontextprotocol/server 2.3.0 (SDK 1.32.0).',
    dsh_exposure: {
      pinned_version: '2.2.0',
      pinned_in: ['packages/experimental/cua-mcp (runtime dependency)', 'packages/mcp/mcp-client (dev dependency)'],
      reported_versions: ['0.3.0-alpha.1', '0.3.0-rc.1'],
      status:
        'Reported in DSH 0.3.0-alpha.1 (#10847) and still pinned in 0.3.0-rc.1 (#15548).',
      sources: ['DSH-DISC-10847', 'DSH-DISC-15548'],
    },
    recall_advice:
      'Upgrade @modelcontextprotocol/server to >= 2.3.0. For DSH, use a release that updates cua-mcp/mcp-client pins; verify the packaged tree. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 15548 }, { discussion: 10847 }],
    notes:
      'Third advisory OSV returned for @modelcontextprotocol/server@2.2.0; #15548 cited two server advisories, this feed seeds all three returned by OSV.',
  },

  'GHSA-7c32-79xj-j3jp': {
    primaryPackage: 'tar',
    dshFix: '8.0.2',
    summary:
      'node-tar path-reservation bookkeeping can be made to exhaust memory or CPU with a small archive. Fixed in tar 8.0.2.',
    dsh_exposure: {
      pinned_version: '7.5.24',
      pinned_in: ['dsh-upstream-skills / direct tar ranges such as ^7.5.22'],
      reported_versions: ['0.3.0-alpha.1', '0.3.0-rc.1'],
      status:
        'Resolved tar 7.5.24 reported in DSH 0.3.0-alpha.1 (#10847); DSH 0.3.0-rc.1 still declares tar ranges such as ^7.5.22 and a packaged tree reported tar <= 8.0.1 (#15548). Fixing requires a major-range review (tar >= 8.0.2).',
      sources: ['DSH-DISC-10847', 'DSH-DISC-15548'],
    },
    recall_advice:
      'Upgrade tar to >= 8.0.2. For DSH, a direct major-version range update and compatibility review is required (lockfile-only fixes are insufficient); verify the packaged tree. Advisory-only: no plugin-level yank.',
    related_ids: [],
    extra_sources: [{ discussion: 15548 }, { discussion: 10847 }],
    notes:
      'OSV query for tar@7.5.24 returned 22 advisories on 2026-12-14; this feed seeds the 2 cited in #15548. Use npm audit/OSV for the full set.',
  },

  'GHSA-mhqm-9wj8-w7r4': {
    primaryPackage: 'tar',
    dshFix: '8.0.0',
    summary:
      'node-tar symlink containment bypass via a nested symlink combined with ".." in a lexical linkpath check. Fixed in tar 8.0.0.',
    dsh_exposure: {
      pinned_version: '7.5.24',
      pinned_in: ['dsh-upstream-skills / direct tar ranges such as ^7.5.22'],
      reported_versions: ['0.3.0-alpha.1', '0.3.0-rc.1'],
      status:
        'Resolved tar 7.5.24 reported in DSH 0.3.0-alpha.1 (#10847); DSH 0.3.0-rc.1 packaged tree reported tar <= 8.0.1 (#15548). Fixing requires tar >= 8.0.0 (recommend >= 8.0.2 to also clear GHSA-7c32-79xj-j3jp).',
      sources: ['DSH-DISC-10847', 'DSH-DISC-15548'],
    },
    recall_advice:
      'Upgrade tar to >= 8.0.0; prefer >= 8.0.2 to clear both seeded tar advisories. For DSH, a direct major-version range update and compatibility review is required; verify the packaged tree. Advisory-only: no plugin-level yank.',
    related_ids: ['GHSA-7c32-79xj-j3jp'],
    extra_sources: [{ discussion: 15548 }, { discussion: 10847 }],
    notes:
      'OSV query for tar@7.5.24 returned 22 advisories on 2026-12-14; this feed seeds the 2 cited in #15548. #15548 recommends tar >= 8.0.2 to clear reported ranges.',
  },

  'GHSA-wq5f-xc86-pv6w': {
    primaryPackage: 'sharp',
    dshFix: '0.35.5',
    summary:
      'sharp bundles an affected librsvg dependency (upstream CVE-2026-96889); fixed in sharp 0.35.5. DSH 0.2.2-rc.1 itself pins sharp 0.35.5; the risk described in #12376 is for downstream hosts that also depend on an older sharp.',
    dsh_exposure: {
      pinned_version: '0.35.5',
      pinned_in: ['@deepseek-ai/dsh-attachment-local (exact pin in 0.2.2-rc.1)'],
      reported_versions: [],
      status:
        'DSH 0.2.2-rc.1 pins sharp 0.35.5 (fixed). Downstream hosts that also depend on sharp < 0.35.5 can end up with two copies of sharp; #12376 reports an enterprise registry blocking sharp 0.35.3.',
      sources: ['DSH-DISC-12376'],
    },
    recall_advice:
      'Use sharp >= 0.35.5 and align the host and DSH copies to one version. DSH 0.2.2-rc.1 already pins 0.35.5; the actionable issue is the exact pin preventing deduplication, tracked as DSH-DISC-12376. Advisory-only: no plugin-level yank.',
    related_ids: ['DSH-DISC-12376'],
    extra_sources: [{ discussion: 12376 }],
    notes:
      'GHSA reference also cites upstream librsvg CVE-2026-96889 (not the same as the npm package alias). The sharp vulnerability is not present in DSH’s own 0.35.5 pin.',
  },

  'GHSA-rgj7-g3m4-5g8c': {
    primaryPackage: 'sharp',
    dshFix: '0.35.4',
    summary:
      'sharp bundles affected libheif dependencies (two upstream advisories, one critical). Fixed in sharp 0.35.4; DSH 0.2.2-rc.1 pins sharp 0.35.5, which also includes this fix.',
    dsh_exposure: {
      pinned_version: '0.35.5',
      pinned_in: ['@deepseek-ai/dsh-attachment-local (exact pin in 0.2.2-rc.1)'],
      reported_versions: [],
      status:
        'DSH 0.2.2-rc.1 pins sharp 0.35.5 (fixed). Downstream hosts that also depend on sharp < 0.35.4 are exposed; #12376 describes how an older host copy (0.35.3) was blocked by a registry policy.',
      sources: ['DSH-DISC-12376'],
    },
    recall_advice:
      'Use sharp >= 0.35.5 (which clears both seeded sharp advisories) and align host/DSH copies. Advisory-only: no plugin-level yank.',
    related_ids: ['DSH-DISC-12376'],
    extra_sources: [{ discussion: 12376 }],
    notes:
      'Second sharp advisory returned by OSV for sharp@0.35.3; DSH 0.2.2-rc.1 pins 0.35.5, which satisfies it.',
  },
}

// ---------------------------------------------------------------------------
// Community / ecosystem reports from DSH Discussions (no CVE/GHSA found)
// ---------------------------------------------------------------------------
// Metadata (title, URL, created date, comments) comes from raw/discussions.json.
export const DISCUSSION_CURATION = {
  '587': {
    id: 'DSH-DISC-587',
    kind: 'design-advisory',
    scope: 'plugin_ecosystem',
    title: 'Third-party plugin trust boundary: in-process boot execution and no install verification',
    summary:
      'A public source-level analysis reports that third-party DSH bundles execute in the core process during boot, before runtime guards, and can rewrite security-relevant config; the install path (dsh plugin add) performs no signature/source/config-diff verification. A commenter reports independent local reproduction and a recheck on 0.2.2-rc.1. This is a plugin-ecosystem trust-model advisory, not a CVE against one plugin.',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'plugin install and boot trust boundary',
      note: 'Applies to the plugin mechanism as a whole; no third-party plugin package is named in the report.',
    },
    affected_versions:
      'All tested releases from 0.1.0-rc.6 through 0.2.2-rc.1; not version-bounded (report comments say the trust model is unchanged)',
    affected_ranges: [],
    version_matching: 'not-version-bound',
    fixed_version: null,
    severity: 'unscored',
    cvss: null,
    cwe: [],
    verification_status: 'community-reproduced',
    verification_notes:
      'Public source analysis by the reporter plus an independent reproduction comment (local, harmless PoC) and a recheck comment on 0.2.2-rc.1. No NVD CVE, GHSA, or OSV advisory was found for this report as of 2026-12-14.',
    disclosure_status: 'public-design-advisory',
    disclosure_notes:
      'Posted publicly in DSH Discussions because the repository has no documented private reporting channel; no maintainer response is recorded in the thread metadata. No embargo was requested in the post.',
    vendor_response: 'no-response-recorded',
    recall_advice:
      'Treat third-party DSH plugins/bundles as trusted in-process code: install only reviewed, pinned packages and review their patch/config layers before boot. There is no plugin signature/source verification in the tested releases and no plugin-level recall/yank mechanism; removal/replacement is manual (remove the package from the profile). This is a structural finding; upgrading within the tested 0.2.x line is not documented as a fix.',
    replacement: null,
    extra_sources: [{ discussion: 14203 }],
    related_ids: ['DSH-DISC-9977', 'DSH-DISC-14203'],
    notes:
      'Plugin-level (ecosystem) entry, not a specific plugin CVE. The full report contains reproduction details; this feed summarizes impact without exploit steps. Related recall/review-flow proposal: DSH-DISC-14203.',
    plugin_level: true,
  },

  '9977': {
    id: 'DSH-DISC-9977',
    kind: 'community-report',
    scope: 'plugin_runtime',
    title: 'Dynamic plugin node:vm sandbox escape in cordis-host-runner (reported on v0.2.1-alpha.5)',
    summary:
      'A public report describes a node:vm escape in the cordis dynamic-plugin host path (cordis-host-runner) at master @ 1517a4d / v0.2.1-alpha.5: model-supplied code evaluated in a vm context with host-realm functions could reach host-process capabilities. The reporter notes the sandbox is documented as non-containment (a declared design limitation) and that host-only dynamic packages lacked the approval applied to client halves.',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/extensions/cordis-host-runner (dynamic plugin vm sandbox)',
      note: 'Dynamic plugin mechanism; no third-party plugin package is named.',
    },
    affected_versions:
      'Reported on master @ 1517a4d (described as v0.2.1-alpha.5); not version-bounded; no fixed version stated',
    affected_ranges: [],
    version_matching: 'not-version-bound',
    fixed_version: null,
    severity: 'unscored',
    cvss: null,
    cwe: ['CWE-94'],
    verification_status: 'community-reproduced',
    verification_notes:
      'Reporter states the escape was reproduced on the reported revision and links an attachment in the thread. Only one reporter is recorded; no independent confirmation or maintainer response is recorded in the thread metadata. Reporter explicitly characterizes the vm sandbox as a documented design limitation rather than a hidden defect. No CVE assigned in the thread; CVE-2026-116367 is a separate NVD record against an earlier version.',
    disclosure_status: 'public-discussion-no-advisory',
    disclosure_notes:
      'Public DSH Discussion; no CVE/GHSA/OSV advisory found for this report as of 2026-12-14. CVE-2026-116367 is related in file area but differs in reported version and CWE; not merged.',
    vendor_response: 'no-response-recorded',
    recall_advice:
      'Treat the dynamic-plugin host vm path as untrusted code execution, not a containment boundary: do not give DSH host credentials or sensitive host access when dynamic plugins are enabled, and run in a disposable environment. No fixed version is stated; upgrade only after confirming an upstream fix. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [],
    related_ids: ['CVE-2026-116367', 'DSH-DISC-587'],
    notes:
      'Plugin-level (runtime) entry. The report includes a PoC; this feed summarizes impact and does not reproduce any exploit code or steps. CVE-2026-116367 is listed separately as a host-level NVD record (affected up to 0.1.0-rc.5).',
    plugin_level: true,
  },

  '6004': {
    id: 'DSH-DISC-6004',
    kind: 'community-report',
    scope: 'bundled_package',
    title: 'Path traversal in @deepseek-ai/dsh-storage-json 0.1.5-alpha.1 legacy bootstrap',
    summary:
      'A public report describes a path-traversal/arbitrary-file-write weakness (CWE-22/CWE-73) in the legacy storage migration of @deepseek-ai/dsh-storage-json 0.1.5-alpha.1: a record key influenced by a legacy file was used as a path segment without the package’s own key validation. An independent commenter reports a source-level review confirming the missing check.',
    package: {
      name: '@deepseek-ai/dsh-storage-json',
      ecosystem: 'npm',
      component: 'packages/storage/storage-json (bootstrapLegacyUnit)',
    },
    affected_versions:
      '0.1.5-alpha.1 and possibly earlier (reporter; no fixed version stated as of report date)',
    affected_ranges: [{ introduced: '0.0.0', last_affected: '0.1.5-alpha.1' }],
    version_matching: 'semver',
    fixed_version: null,
    severity: 'medium',
    cvss: {
      version: '3.1',
      score: 5.5,
      vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
      source: 'reporter self-assessed in DSH Discussions #6004',
      v4: {
        score: 5.1,
        vector: 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N',
      },
    },
    cwe: ['CWE-22', 'CWE-73'],
    verification_status: 'community-source-reviewed',
    verification_notes:
      'Reporter analysis plus an independent commenter claiming a line-by-line source review at master 5dda764 / 0.1.5-alpha.1 and confirming the vulnerability. No NVD CVE, GHSA, or OSV advisory was found for this report as of 2026-12-14; no vendor fix is recorded in the thread metadata.',
    disclosure_status: 'public-discussion-no-advisory',
    disclosure_notes:
      'Public DSH Discussion; no CVE/GHSA/OSV advisory found as of 2026-12-14. No maintainer response is recorded in the thread metadata.',
    vendor_response: 'no-response-recorded',
    recall_advice:
      'No fixed version is stated as of the report. Upgrade @deepseek-ai/dsh-storage-json beyond 0.1.5-alpha.1 only after confirming an upstream fix; avoid migrating legacy per-record storage from untrusted sources. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [],
    related_ids: [],
    notes:
      'Non-plugin-level: bundled official package. No CVE/GHSA/OSV record found; listed as a public-source community report.',
    plugin_level: false,
  },

  '12376': {
    id: 'DSH-DISC-12376',
    kind: 'supply-chain-advisory',
    scope: 'bundled_package',
    title: 'dsh-attachment-local exact-pins sharp, blocking deduplication and security updates downstream',
    summary:
      'A public report describes a supply-chain/maintenance problem in @deepseek-ai/dsh-attachment-local 0.2.2-rc.1: it exact-pins sharp 0.35.5 (a fixed version), which prevents a host that also depends on sharp from deduplicating to one native module. The report cites an enterprise registry blocking an older host sharp 0.35.3 for CVE-2026-96889 and asks for a range or peer dependency. This is not a vulnerability in the pinned 0.35.5 version.',
    package: {
      name: '@deepseek-ai/dsh-attachment-local',
      ecosystem: 'npm',
      component: 'published npm package (sharp dependency pin)',
    },
    affected_versions:
      'Reported for @deepseek-ai/dsh-attachment-local 0.2.2-rc.1; affects downstream hosts that also depend on sharp != 0.35.5',
    affected_ranges: [],
    version_matching: 'not-version-bound',
    fixed_version: null,
    severity: 'unscored',
    cvss: null,
    cwe: [],
    verification_status: 'community-reproduced',
    verification_notes:
      'Reporter provides npm-only reproduction steps (lockfile shows two sharp copies) and a registry-policy failure scenario. No independent confirmation or NVD/GHSA advisory for the pin itself; sharp advisories are tracked separately as GHSA-wq5f-xc86-pv6w and GHSA-rgj7-g3m4-5g8c.',
    disclosure_status: 'public-supply-chain-advisory',
    disclosure_notes:
      'Public DSH Discussion / bug report; no CVE/GHSA for the pin issue. No maintainer response recorded in thread metadata.',
    vendor_response: 'no-response-recorded',
    recall_advice:
      'Align the host and DSH copies of sharp to >= 0.35.5 (or use a package-manager override) to avoid two native modules and security-gateway failures. Upstream request: relax the exact pin to a range or peer dependency. Do not recall @deepseek-ai/dsh-attachment-local 0.2.2-rc.1 for this issue; its pinned sharp 0.35.5 is fixed. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [
      {
        type: 'ghsa',
        label: 'sharp advisory GHSA-wq5f-xc86-pv6w (librsvg CVE-2026-96889)',
        url: 'https://github.com/advisories/GHSA-wq5f-xc86-pv6w',
      },
    ],
    related_ids: ['GHSA-wq5f-xc86-pv6w', 'GHSA-rgj7-g3m4-5g8c', 'CVE-2026-96889'],
    notes:
      'Non-plugin-level: bundled official package supply-chain advisory. Included because it affects downstream plugin/host installability and recall/replacement decisions.',
    plugin_level: false,
  },

  '14801': {
    id: 'DSH-DISC-14801',
    kind: 'community-report',
    scope: 'host',
    title: 'workspace-write sandbox escape via hardlink aliasing (reported 0.2.2-rc.5 / 0.2.3-alpha.3)',
    summary:
      'A public report describes a workspace-write sandbox escape via hardlink aliasing (CWE-59/CWE-693): writes through a hardlink inside the workspace can modify inodes outside it, and the sandbox still reports enforcement. The reporter tested 0.2.2-rc.5 and 0.2.3-alpha.3 and self-assigned CVSS 3.1 5.9; no fixed version is stated.',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'packages/sandbox/sandbox-local',
    },
    affected_versions:
      'Reported tested on 0.2.2-rc.5 and 0.2.3-alpha.3; reporter assumes earlier 0.2.x affected. No fixed version stated.',
    affected_ranges: [{ introduced: '0.2.0-0', last_affected: '0.2.3-alpha.3' }],
    version_matching: 'semver',
    fixed_version: null,
    severity: 'medium',
    cvss: {
      version: '3.1',
      score: 5.9,
      vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:C/C:N/I:H/A:N',
      source: 'reporter self-assessed in DSH Discussions #14801',
    },
    cwe: ['CWE-59', 'CWE-693'],
    verification_status: 'community-reproduced',
    verification_notes:
      'Reporter provides reproduction details and request logs; no independent confirmation or maintainer response recorded in thread metadata. No NVD CVE, GHSA, or OSV advisory found for this report as of 2026-12-14.',
    disclosure_status: 'public-discussion-no-advisory',
    disclosure_notes:
      'Public DSH Discussion; no CVE/GHSA/OSV advisory found as of 2026-12-14. No maintainer response recorded.',
    vendor_response: 'no-response-recorded',
    recall_advice:
      'No fixed version is stated. Upgrade to a release newer than 0.2.3-alpha.3 only after confirming an upstream fix; avoid untrusted hardlinks in workspaces and do not treat workspace-write as a hard boundary against hardlink aliasing. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [],
    related_ids: [],
    notes:
      'Non-plugin-level host sandbox report. The report links a PoC repository; this feed does not link or reproduce it. Range start 0.2.0-0 reflects the reporter’s statement that earlier 0.2.x is assumed affected; only 0.2.2-rc.5 and 0.2.3-alpha.3 were tested.',
    plugin_level: false,
  },

  '15079': {
    id: 'DSH-DISC-15079',
    kind: 'community-report',
    scope: 'host',
    title: 'dsh web: sandboxed agent can reach the in-memory launch token via SIGUSR1 inspector (reported on 0.2.2-rc.5)',
    summary:
      'A public report describes an agent-to-owner privilege escalation on Linux Landlock (and likely macOS Seatbelt) deployments of dsh web: the main process accepts SIGUSR1, which starts the Node.js inspector on loopback; a same-UID sandboxed agent that can see and signal the main process can reach it, read the in-memory browser launch token, obtain the owner auth cookie and answer its own approval prompts. The reporter notes bwrap with --unshare-pid blocks this path and suggests disabling SIGUSR1 inspector activation as mitigation. No fixed version is stated.',
    package: {
      name: '@deepseek-ai/dsh',
      ecosystem: 'npm',
      component: 'dsh web host / browser launch token / sandbox process boundary',
      note: 'Reported on @deepseek-ai/dsh 0.2.2-rc.5 (Linux Flatpak, Landlock runner); bwrap with --unshare-pid isolates the PID namespace and blocks the signal path. No plugin is named.',
    },
    affected_versions:
      'Reported on @deepseek-ai/dsh 0.2.2-rc.5 (Linux, Landlock runner); bwrap deployments with --unshare-pid are not affected by this path; Landlock/Seatbelt do not isolate process visibility. Not version-bounded; no fixed version stated.',
    affected_ranges: [],
    version_matching: 'not-version-bound',
    fixed_version: null,
    severity: 'unscored',
    cvss: null,
    cwe: ['CWE-269', 'CWE-863', 'CWE-522'],
    verification_status: 'community-reproduced',
    verification_notes:
      'Public report with high-level reproduction (no payload) and observed 401 vs 303 auth responses; the reporter states the full approval bypass was not tested and that other control-plane consequences were recorded in earlier reports. No comments or independent confirmation; no maintainer response recorded. No NVD CVE, GHSA or OSV advisory found for this report; 0.3.0-rc.2 and 0.3.0-rc.3 release notes name no fix.',
    disclosure_status: 'public-discussion-no-advisory',
    disclosure_notes:
      'Public DSH Discussion #15079; no CVE/GHSA/OSV advisory found as of the snapshot. Published because the repository has no SECURITY.md and private vulnerability reporting is disabled (see disclosure_process). No maintainer response recorded in thread metadata.',
    vendor_response: 'no-response-recorded',
    recall_advice:
      'No fixed version is stated. For dsh web on Linux Landlock or macOS Seatbelt deployments, disable SIGUSR1 inspector activation on the main process (for example NODE_OPTIONS=--disable-sigusr1) and prefer a sandbox backend with a private PID namespace (bwrap --unshare-pid) where available. Do not rely on the agent sandbox as a boundary against owner-control-plane escalation. Advisory-only: no plugin-level yank.',
    replacement: null,
    extra_sources: [],
    related_ids: [],
    notes:
      'Non-plugin-level host report; does not change the third-party plugin-specific CVE count (0). The report references prior disclosures (#14253, #8887/#8678, #15025) that are not separately curated in this seed. Summary omits reproduction steps and payload.',
    plugin_level: false,
  },
}

// ---------------------------------------------------------------------------
// Curated review of DSH releases (release notes, repository advisories and
// tag lockfile/runtime matrix). Raw facts come from raw/releases.json; each
// reviewed tag must have an entry here or build.mjs fails.
// ---------------------------------------------------------------------------
export const RELEASE_REVIEW_CURATION = {
  'dsh-v0.3.0-rc.3': {
    release_notes_review:
      'Release notes (published 2026-12-16T08:22:41Z) cover enabling the Computer Use (CUA) plugin by default with improved agent/user guidance and reminders, a CUA screen-cast preview with a virtual pointer showing movement and click positions, and fixes for chat mode bringing in unexpected extra tools when plugins are enabled, macOS CUA captures selecting the virtual pointer/glow panel, Windows CUA releasing pressed keys and mouse buttons after failure/cancel, and Windows CUA misclassifying transient UWP windows or reporting scaled-capture size failures. No CVE, GHSA, vulnerability fix or exploit detail is named.',
    scope_note:
      'Release body only; the full compare link (dsh-v0.3.0-rc.2...dsh-v0.3.0-rc.3) was not audited commit-by-commit in this refresh.',
    conclusion:
      'No new plugin-specific or host CVE/GHSA/OSV advisory was found for DSH v0.3.0-rc.3: the repository security-advisories list is empty and the release notes name no advisory. The plugin-specific CVE count remains 0. The release tag lockfile still resolves affected versions for 8 of 14 seeded dependency advisories (MCP client 2.2.0, MCP server 2.2.0, MCP SDK 1.31.0, tar 7.5.22, fflate 0.8.2 via libreoffice-kit 0.2.5) and resolves Electron 44.11.5 (fixed for CVE-2026-115570; bundles Node 24.22.3, fixed for CVE-2026-111497). The lockfile now also resolves fflate 0.8.3 (fixed for GHSA-px8p-9vwx-vf98) for one importer, but the nested fflate 0.8.2 copy keeps that advisory exposed. No advisory was added in this refresh; GHSA-22jm-h49p-29qw (CVE-2026-111767) was already added during the 2026-12-15 rc.2 review.',
    caveats: [
      'The repository security-advisories endpoint lists published advisories only; GitHub-reviewed entries in github/advisory-database are checked separately via GHSA discovery.',
      'The lockfile check covers the declared tracked packages and seeded advisories; other OSV advisories may exist (for example tar@7.5.22 returns 23 OSV advisories, of which the feed seeds 2; MCP SDK 1.31.0 returns 4, all now seeded).',
      'The embedded Node version is inferred from the Electron version via public Electron release metadata; shipped DSH Desktop binaries were not inspected.',
      'The full commit range dsh-v0.3.0-rc.2...dsh-v0.3.0-rc.3 was not audited commit-by-commit.',
    ],
  },
}

// Optional label overrides for extra_sources of type discussion are resolved
// automatically from raw/discussions.json.
