// Feed querying, version checks, and Markdown report rendering.
//
// Used by query.mjs (CLI) and by tests. Dependency-free (Node built-ins only).

import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { evaluateRanges } from './semver.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
export const FEED_PATH = resolve(HERE, '..', 'advisories.json')

export const SCOPE_ORDER = [
  'plugin_ecosystem',
  'plugin_runtime',
  'plugin',
  'bundled_package',
  'host',
  'dependency',
  'runtime_dependency',
]

// Friendly aliases for the two names users most often type for DSH itself and
// for the official packages that carry their own GHSA records.
export const PACKAGE_ALIASES = {
  dsh: '@deepseek-ai/dsh',
  'deepseek-harness': '@deepseek-ai/dsh',
  'deepseek_harness': '@deepseek-ai/dsh',
  'dsh-client-connection': '@deepseek-ai/dsh-client-connection',
  'dsh-storage-json': '@deepseek-ai/dsh-storage-json',
  'dsh-attachment-local': '@deepseek-ai/dsh-attachment-local',
  'mcp-client': '@modelcontextprotocol/client',
  'mcp-server': '@modelcontextprotocol/server',
}

export function loadFeed(path = FEED_PATH) {
  return JSON.parse(readFileSync(path, 'utf8'))
}

export function normalizePackageName(name) {
  const n = String(name || '').trim()
  if (!n) return ''
  const lower = n.toLowerCase()
  if (PACKAGE_ALIASES[lower]) return PACKAGE_ALIASES[lower]
  return n
}

export function parsePackageSpec(spec) {
  const s = String(spec || '').trim()
  if (!s) throw new Error('empty package spec')
  const at = s.lastIndexOf('@')
  if (at > 0) {
    const name = s.slice(0, at)
    const version = s.slice(at + 1)
    if (!version) throw new Error(`invalid package spec (empty version): ${spec}`)
    return { name: normalizePackageName(name), version, raw: s }
  }
  return { name: normalizePackageName(s), version: null, raw: s }
}

function advisoryPackageNames(a, { includeOther = false } = {}) {
  const names = [a.package?.name, ...(a.package?.published_packages || [])]
  if (includeOther) names.push(...(a.package?.other_affected_packages || []))
  return names.filter(Boolean)
}

function matchesExactPackage(a, name) {
  const target = name.toLowerCase()
  return advisoryPackageNames(a).some((n) => n.toLowerCase() === target)
}

function searchableText(a) {
  return [
    a.id,
    ...(a.aliases || []),
    ...advisoryPackageNames(a, { includeOther: true }),
    a.target_plugin || '',
    a.title,
    a.summary,
    a.notes || '',
    ...(a.related_ids || []),
    ...(a.sources || []).map((s) => `${s.type} ${s.label || ''} ${s.url}`),
  ]
    .join(' ')
    .toLowerCase()
}

export function sortAdvisories(list) {
  return [...list].sort((a, b) => {
    const s = SCOPE_ORDER.indexOf(a.scope) - SCOPE_ORDER.indexOf(b.scope)
    if (s !== 0) return s
    if (a.discovered_date !== b.discovered_date) return a.discovered_date < b.discovered_date ? 1 : -1
    return a.id.localeCompare(b.id)
  })
}

export function filterAdvisories(feed, { scope, severity, pluginLevel } = {}) {
  let list = feed.advisories || []
  if (scope) list = list.filter((a) => a.scope === scope)
  if (severity) list = list.filter((a) => a.severity === severity)
  if (pluginLevel === true) list = list.filter((a) => a.plugin_level === true)
  return sortAdvisories(list)
}

export function findAdvisories(feed, term, filters = {}) {
  const q = String(term || '').trim().toLowerCase()
  if (!q) return []
  return filterAdvisories(feed, filters).filter((a) => searchableText(a).includes(q))
}

/**
 * Check a package (and optional version) against the feed.
 *
 * Returns a structured result:
 *   { package, version, found, groups: {affected, notMatched, undecidable, listed},
 *     dependencyExposures, snapshotDate, disclaimer }
 *
 * `affected` entries are matched by published SemVer ranges. Entries with
 * commit-only / not-version-bound matching are returned under `undecidable`,
 * not as clean. `dependencyExposures` lists dependency/runtime advisories whose
 * public DSH report explicitly names this exact DSH version; it is not an
 * exhaustive dependency audit.
 */
export function checkPackage(feed, spec) {
  const { name, version } = parsePackageSpec(spec)
  const matched = sortAdvisories(feed.advisories.filter((a) => matchesExactPackage(a, name)))
  const groups = { affected: [], notMatched: [], undecidable: [], listed: [] }

  for (const a of matched) {
    if (version === null) {
      groups.listed.push({ advisory: a, status: 'listed' })
      continue
    }
    if (a.version_matching !== 'semver' || !Array.isArray(a.affected_ranges) || a.affected_ranges.length === 0) {
      groups.undecidable.push({
        advisory: a,
        status: 'undecidable',
        reason: a.version_matching === 'commit-only' ? 'commit-only range' : 'not version-bounded',
      })
      continue
    }
    const ev = evaluateRanges(version, a.affected_ranges)
    if (ev.matched === null) {
      groups.undecidable.push({ advisory: a, status: 'undecidable', reason: ev.reason })
    } else if (ev.matched) {
      groups.affected.push({ advisory: a, status: 'affected', matchedRanges: ev.matchedRanges })
    } else {
      groups.notMatched.push({ advisory: a, status: 'not-matched' })
    }
  }

  const dependencyExposures = []
  if (version !== null && name === '@deepseek-ai/dsh') {
    for (const a of sortAdvisories(feed.advisories)) {
      if (!['dependency', 'runtime_dependency'].includes(a.scope)) continue
      const affectedVersions = new Set([
        ...(a.dsh_exposure?.reported_versions || []),
        ...(a.dsh_exposure?.verified_versions || []),
      ])
      if (affectedVersions.has(version)) dependencyExposures.push(a)
    }
  }

  return {
    package: name,
    version,
    found: matched.length > 0,
    groups,
    dependencyExposures,
    snapshotDate: feed.snapshot_date,
    disclaimer: feed.disclaimer,
  }
}

// ---------------------------------------------------------------------------
// Text rendering
// ---------------------------------------------------------------------------
function short(s, n = 110) {
  const t = String(s || '').replace(/\s+/g, ' ').trim()
  return t.length > n ? `${t.slice(0, n - 1)}…` : t
}

export function renderListText(advisories, title = 'Advisories') {
  const lines = [`${title} (${advisories.length})`]
  if (advisories.length === 0) {
    lines.push('  (none)')
    return lines.join('\n')
  }
  for (const a of advisories) {
    const fixed = a.fixed_version === null ? 'no fixed version stated' : `fixed: ${a.fixed_version}`
    lines.push(`- ${a.id} [${a.scope}${a.plugin_level ? ', plugin-level' : ''}] ${a.severity} | ${a.package.name} | ${fixed} | ${short(a.title, 95)}`)
  }
  return lines.join('\n')
}

export function renderCheckText(result) {
  const lines = []
  lines.push(`DSH advisory feed check — snapshot ${result.snapshotDate}`)
  lines.push(`Package: ${result.package}${result.version ? `@${result.version}` : ''}`)
  lines.push('')
  lines.push(`DISCLAIMER: ${result.disclaimer}`)
  lines.push('')

  if (!result.found) {
    lines.push(`No advisory records were found for "${result.package}" in this snapshot.`)
    lines.push('This is not evidence of safety: the feed only contains reviewed public sources and is not exhaustive.')
    return lines.join('\n')
  }

  const { affected, notMatched, undecidable, listed } = result.groups
  if (result.version === null) {
    lines.push(`Advisories listed for this package (version not supplied): ${listed.length}`)
    for (const item of listed) {
      lines.push(formatCheckItem(item.advisory, 'LISTED'))
    }
  } else {
    lines.push(`Version-matched advisories (AFFECTED): ${affected.length}`)
    for (const item of affected) lines.push(formatCheckItem(item.advisory, 'AFFECTED'))

    lines.push('')
    lines.push(`Not matched by published affected ranges: ${notMatched.length}`)
    for (const item of notMatched) lines.push(formatCheckItem(item.advisory, 'not-matched'))

    lines.push('')
    lines.push(`Cannot be decided from version alone (commit-pinned / not version-bounded): ${undecidable.length}`)
    for (const item of undecidable) {
      const reason = item.reason === 'commit-only range' ? 'commit-only range in public source' : 'report is not version-bounded'
      lines.push(formatCheckItem(item.advisory, 'UNDECIDABLE', `— ${reason}`))
    }

    if (result.package === '@deepseek-ai/dsh') {
      lines.push('')
      lines.push(`Dependency/runtime advisories reported or release-verified for exactly DSH ${result.version}: ${result.dependencyExposures.length}`)
      if (result.dependencyExposures.length === 0) {
        lines.push('  (none reported or release-verified for this exact version; this is not a dependency audit)')
      } else {
        for (const a of result.dependencyExposures) {
          const pinned = a.dsh_exposure?.pinned_version ? `pinned ${a.dsh_exposure.pinned_version}` : 'see exposure notes'
          lines.push(`  - [EXPOSURE] ${a.id} [${a.scope}] ${a.severity} | ${a.package.name} (${pinned}) | fixed: ${a.fixed_version ?? 'n/a'} | ${short(a.title, 90)}`)
          if (a.dsh_exposure?.status) lines.push(`      exposure: ${short(a.dsh_exposure.status, 170)}`)
          if (a.dsh_exposure?.verified_versions?.length) {
            lines.push(`      release-verified affected DSH versions: ${short(a.dsh_exposure.verified_versions.join(', '), 170)}`)
          }
        }
      }
    }
  }

  lines.push('')
  if (result.version !== null) {
    lines.push('Reading this result:')
    lines.push('- "AFFECTED" means the version falls inside a published SemVer range in this seed feed.')
    lines.push('- "not-matched" only means outside the published range(s); it does not prove the version is fixed or safe.')
    lines.push('- "UNDECIDABLE" entries have no version range in public sources; treat them as open questions.')
    if (result.package === '@deepseek-ai/dsh') {
      lines.push('- Dependency exposure covers only seeded public reports and release-tag lockfile/runtime verification for exact DSH versions; run npm audit/OSV on the real tree.')
    }
  }
  return lines.join('\n')
}

function formatCheckItem(a, status, suffix = '') {
  const fixed = a.fixed_version === null ? 'no fixed version stated' : `fixed: ${a.fixed_version}`
  return `  - [${status}] ${a.id} | ${a.severity} | ${a.scope} | ${fixed} | ${short(a.title, 95)}${suffix ? ` ${suffix}` : ''}`
}

// ---------------------------------------------------------------------------
// Markdown report
// ---------------------------------------------------------------------------
function mdEscape(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/\n+/g, ' ')
}
function mdLink(label, url) {
  return `[${String(label).replace(/\]/g, '\\]')}](${url})`
}
function packageLine(a) {
  const p = a.package || {}
  const parts = [`${p.name} (${p.ecosystem})`]
  if (p.component) parts.push(`component: ${p.component}`)
  if (p.published_packages?.length) parts.push(`published packages: ${p.published_packages.join(', ')}`)
  if (p.other_affected_packages?.length) parts.push(`other affected packages: ${p.other_affected_packages.join(', ')}`)
  return parts.join('; ')
}
function cvssLine(a) {
  if (!a.cvss) return 'not scored by the public source'
  const c = a.cvss
  const score = c.score === null || c.score === undefined ? 'base score not provided by source' : `base score ${c.score}`
  let text = `CVSS ${c.version} ${score} (${c.vector}); source: ${c.source}`
  if (c.v4?.vector) text += `; CVSS 4.0 ${c.v4.score ?? ''} (${c.v4.vector})`
  return text
}
function severityLine(a) {
  if (a.severity === 'unscored' && !a.cvss) return 'unscored (no severity or CVSS assigned by public source)'
  return `${a.severity} — ${cvssLine(a)}`
}
function fixedLine(a) {
  if (a.fixed_version === null) return 'none stated in public source (see recall advice / notes)'
  if (a.fixed_versions && a.fixed_versions.length > 1) return `${a.fixed_version} (all fixed branches in source: ${a.fixed_versions.join(', ')})`
  return a.fixed_version
}
function renderAdvisoryMd(a, headingLevel = 3) {
  const h = '#'.repeat(headingLevel)
  const lines = []
  lines.push(`${h} ${a.id} — ${a.title}`)
  lines.push('')
  lines.push(`- **Scope / plugin-level:** \`${a.scope}\` — plugin_level: \`${a.plugin_level}\`${a.plugin_level ? ' (plugin-mechanism advisory; not a third-party plugin CVE unless stated)' : ' (non-plugin-level)'}`)
  lines.push(`- **Package / plugin:** ${packageLine(a)}`)
  lines.push(`- **Kind:** \`${a.kind}\``)
  lines.push(`- **Affected versions:** ${a.affected_versions}`)
  lines.push(`- **Fixed version:** ${fixedLine(a)}`)
  lines.push(`- **Severity / CVSS:** ${severityLine(a)}`)
  lines.push(`- **CWE:** ${a.cwe?.length ? a.cwe.join(', ') : 'not assigned in source'}`)
  lines.push(`- **Discovered (first public source):** ${a.discovered_date}`)
  lines.push(`- **Verification:** \`${a.verification_status}\` — ${a.verification_notes}`)
  lines.push(`- **Disclosure:** \`${a.disclosure_status}\` (vendor response: \`${a.vendor_response}\`) — ${a.disclosure_notes}`)
  lines.push(`- **Recall / replacement advice:** ${a.recall_advice}`)
  lines.push(`- **Replacement:** ${a.replacement === null ? 'none specified' : a.replacement}`)
  lines.push(`- **Yank available:** ${a.yank_available ? 'yes' : 'no'}`)
  if (a.dsh_exposure) {
    lines.push(`- **DSH exposure:** ${a.dsh_exposure.status}`)
    if (a.dsh_exposure.pinned_version) lines.push(`  - Pinned/reported version: \`${a.dsh_exposure.pinned_version}\`${a.dsh_exposure.reported_versions?.length ? `; reported DSH versions: ${a.dsh_exposure.reported_versions.join(', ')}` : ''}`)
    if (a.dsh_exposure.verified_versions?.length) {
      lines.push(`  - Release-verified affected DSH versions (${a.dsh_exposure.verified_versions.length}): ${a.dsh_exposure.verified_versions.join(', ')}`)
    }
    if (a.dsh_exposure.verified_fixed_versions?.length) {
      lines.push(`  - Release-verified fixed / not-matched DSH versions (${a.dsh_exposure.verified_fixed_versions.length}): ${a.dsh_exposure.verified_fixed_versions.join(', ')}`)
    }
  }
  if (a.related_ids?.length) lines.push(`- **Related IDs:** ${a.related_ids.join(', ')}`)
  if (a.notes) lines.push(`- **Notes:** ${a.notes}`)
  lines.push(`- **Sources (${a.sources.length}):**`)
  for (const s of a.sources) {
    lines.push(`  - ${mdLink(s.label || s.url, s.url)} (${s.type})`)
  }
  lines.push('')
  return lines.join('\n')
}

function summaryTable(advisories) {
  const lines = []
  lines.push('| ID | Scope | `plugin_level` | Severity | Package | Fixed | Title |')
  lines.push('|---|---|---|---|---|---|---|')
  for (const a of advisories) {
    lines.push(
      `| ${mdEscape(a.id)} | \`${a.scope}\` | ${a.plugin_level ? 'true' : 'false'} | ${a.severity} | ${mdEscape(a.package.name)} | ${mdEscape(a.fixed_version ?? '—')} | ${mdEscape(a.title)} |`,
    )
  }
  return lines.join('\n')
}

export function renderMarkdownReport(feed) {
  const advisories = feed.advisories
  const byId = new Map(advisories.map((a) => [a.id, a]))
  const scopeGroups = {
    pluginEcosystem: advisories.filter((a) => ['plugin', 'plugin_runtime', 'plugin_ecosystem'].includes(a.scope)),
    bundled: advisories.filter((a) => a.scope === 'bundled_package'),
    hostRuntime: advisories.filter((a) => a.scope === 'host' || a.scope === 'runtime_dependency'),
    dependency: advisories.filter((a) => a.scope === 'dependency'),
  }
  const L = []
  L.push('# DSH Plugin-Level CVE / Advisory / Recall Feed — Seed Report')
  L.push('')
  L.push(`> **Snapshot:** ${feed.snapshot_date} · **Generated:** ${feed.generated_at} · **Feed:** \`${feed.feed_id}\` ${feed.feed_version} · **Schema:** ${feed.schema_version}`)
  L.push('>')
  L.push(`> **Not a security certification.** ${feed.disclaimer}`)
  L.push('')
  L.push('## 1. Executive summary')
  L.push('')
  L.push(`This report describes the refreshed seed snapshot of a **DSH plugin-level CVE / advisory / recall feed**. It contains **${advisories.length} reviewed entries** built from public NVD, GitHub Security Advisory, OSV, DSH Discussions and DSH release/runtime sources, with a deterministic build, release review and a query CLI.`)
  L.push('')
  L.push('**Headline findings**')
  L.push('')
  for (const k of feed.key_findings) L.push(`- ${k}`)
  L.push('')
  L.push('**Coverage at a glance**')
  L.push('')
  L.push('| Dimension | Counts |')
  L.push('|---|---|')
  L.push(`| Total entries | ${feed.coverage.total_advisories} |`)
  L.push(`| By scope | ${Object.entries(feed.coverage.by_scope).map(([k, v]) => `\`${k}\`: ${v}`).join('; ')} |`)
  L.push(`| By severity | ${Object.entries(feed.coverage.by_severity).map(([k, v]) => `\`${k}\`: ${v}`).join('; ')} |`)
  L.push(`| Plugin-level entries | ${feed.coverage.plugin_level_entries} (plugin-specific: ${feed.coverage.plugin_specific_entries}) |`)
  L.push(`| NVD DSH CVEs observed / in feed | ${feed.coverage.nvd_dsh_cves_observed} / ${feed.coverage.nvd_dsh_cves_in_feed} |`)
  L.push(`| Dependency advisories | ${feed.coverage.dependency_advisories} |`)
  L.push(`| Discussion-derived entries | ${feed.coverage.discussion_reports} |`)
  L.push('')
  L.push('**Honest gap statement:** no public plugin-specific CVE, GHSA, or OSV advisory was found for third-party DSH plugins in this snapshot. The feed therefore includes adjacent NVD host CVEs, official bundled-package/GHSA findings, dependency advisories pinned by DSH, and plugin-mechanism reports from DSH Discussions — each explicitly marked with its scope and `plugin_level`.')
  L.push('')
  L.push('## 2. Coverage, sources and discovery')
  L.push('')
  L.push('**NVD**')
  L.push('')
  for (const q of feed.coverage.raw_snapshot.nvd_queries) {
    L.push(`- keywordSearch \`${q.name}\`: totalResults ${q.total_results}, DSH-matched ${q.matched_dsh}`)
  }
  L.push(`- Direct runtime CVE lookup: ${feed.sources_used.find((s) => s.id === 'nvd')?.direct_cves?.join(', ') || 'CVE-2026-111497'}`)
  L.push(`- DSH CVEs in NVD: ${feed.coverage.nvd_dsh_cves_observed}; all are covered in the feed.`)
  L.push('')
  L.push('**OSV package coverage (plugin-level sample)**')
  L.push('')
  L.push(`- Community DSH plugin/ecosystem packages checked: ${feed.coverage.osv_plugin_coverage.community_packages_checked}; with advisories: ${feed.coverage.osv_plugin_coverage.community_packages_with_advisories}`)
  L.push(`- Official \`@deepseek-ai/dsh-*\` packages checked: ${feed.coverage.osv_plugin_coverage.official_packages_checked}; with advisories: ${feed.coverage.osv_plugin_coverage.official_packages_with_advisories}`)
  for (const x of feed.coverage.osv_plugin_coverage.official_packages_with_advisories_list) {
    L.push(`  - \`${x.package}\`: ${x.ids.join(', ')}`)
  }
  L.push(`- Pinned dependency versions queried: ${feed.coverage.raw_snapshot.osv_pinned_queries} (see raw/osv.json). This is a sample, not an exhaustive audit.`)
  L.push('')
  L.push('**GitHub Security Advisories**')
  L.push('')
  L.push(`- GHSA records fetched: ${feed.coverage.raw_snapshot.ghsa_records}`)
  L.push(`- github/advisory-database code-search: ${feed.coverage.ghsa_advisory_database_discovery.unique_paths} unique paths; reviewed paths: ${feed.coverage.ghsa_advisory_database_discovery.reviewed_paths}`)
  L.push(`- GitHub-reviewed GHSA observed for a DSH package: ${feed.coverage.ghsa_reviewed_for_dsh_package.length ? feed.coverage.ghsa_reviewed_for_dsh_package.join(', ') : 'none'}`)
  L.push('')
  L.push('**DSH Discussions**')
  L.push('')
  L.push(`- Search query: \`${feed.coverage.discussion_search.query}\` → ${feed.coverage.discussion_search.discussion_count} matching discussions; ${feed.coverage.discussion_search.sampled} sampled in metadata discovery.`)
  L.push(`- Curated threads reviewed (metadata only; bodies not persisted): ${feed.coverage.raw_snapshot.discussion_threads}`)
  L.push('')
  L.push('### 2.1 Release review and runtime verification')
  L.push('')
  const rv = feed.release_review
  if (!rv) {
    L.push('No release review data in this feed.')
    L.push('')
  } else {
    L.push(`Reviewed at ${rv.reviewed_at}. ${rv.policy}`)
    L.push('')
    for (const r of rv.reviewed_releases) {
      L.push(`**${r.tag} — ${r.name || r.tag}** (${r.published_at || 'date unknown'})`)
      L.push('')
      L.push(`- Release: ${mdLink(r.tag, r.url)}; commit: ${r.commit_url ? mdLink(r.tag_commit ? r.tag_commit.slice(0, 12) : 'commit', r.commit_url) : 'unknown'}`)
      L.push(`- Repository security advisories: status ${r.repo_security_advisories.status ?? 'unknown'}, published count ${r.repo_security_advisories.count}`)
      L.push(`- Release notes review: ${r.release_notes_review || 'not reviewed'}`)
      if (r.scope_note) L.push(`- Scope note: ${r.scope_note}`)
      if (r.lockfile) {
        const ex = r.lockfile.seeded_exposure
        L.push(`- Lockfile: ${mdLink('pnpm-lock.yaml', r.lockfile.url)} (sha256 ${r.lockfile.sha256.slice(0, 16)}…, ${r.lockfile.size} bytes)`)
        L.push(`- Tracked packages: ${Object.entries(r.lockfile.tracked_packages).map(([k, v]) => `\`${k}@${v.join('/')}\``).join(', ')}`)
        L.push(`- Seeded dependency advisories exposed in lockfile (${ex.exposed.length}): ${ex.exposed.map((x) => `${x.advisory_id} [${x.matches.map((m) => `${m.package}@${m.version}`).join(', ')}]`).join('; ') || 'none'}`)
        L.push(`- Seeded dependency advisories not matched in lockfile (${ex.not_matched.length}): ${ex.not_matched.map((x) => x.advisory_id).join(', ') || 'none'}`)
        L.push(`- OSV results for tracked versions: ${r.lockfile.osv_checks.map((x) => `${x.key}=${x.osv_count ?? 'error'}`).join('; ')}`)
      }
      L.push(`- Runtime verification: ${Object.entries(r.runtime_verification).map(([id, v]) => `${id}: affected ${v.affected_dsh_versions.length} tags (${v.affected_dsh_versions[0] || '?'}…${v.affected_dsh_versions[v.affected_dsh_versions.length - 1] || '?'}), fixed ${v.fixed_dsh_versions.length} tags (${v.fixed_dsh_versions[0] || '?'} onward)`).join('; ')}`)
      L.push(`- Conclusion: ${r.conclusion || 'see caveats'}`)
      for (const c of r.caveats) L.push(`  - Caveat: ${c}`)
      L.push('')
    }
    const rm = rv.runtime_matrix
    if (rm) {
      L.push(`Runtime matrix: ${rm.desktop_tags_checked} DSH Desktop release tags checked; Electron release metadata ${mdLink('releases.json', rm.electron_releases_url)} maps ${Object.entries(rm.electron_versions).map(([v, x]) => `${v}→Node ${x.node}`).join(', ')}.`)
      L.push('')
      L.push(`- ${rm.note}`)
      if (rm.errors?.length) L.push(`- Runtime matrix errors: ${rm.errors.length}`)
      L.push('')
    }
  }
  L.push('## 3. All advisories — summary table')
  L.push('')
  L.push(summaryTable(advisories))
  L.push('')
  L.push('## 4. Plugin-level advisories (mechanism / ecosystem)')
  L.push('')
  if (scopeGroups.pluginEcosystem.length === 0) {
    L.push('No plugin-level entries.')
  } else {
    L.push('These entries concern DSH’s plugin mechanism. None is a third-party-plugin-specific CVE; both are public Discussions reports with no CVE/GHSA and no stated fixed version at snapshot time.')
    L.push('')
    for (const a of scopeGroups.pluginEcosystem) L.push(renderAdvisoryMd(a, 3))
  }
  L.push('## 5. Bundled official package advisories (non-plugin-level)')
  L.push('')
  for (const a of scopeGroups.bundled) L.push(renderAdvisoryMd(a, 3))
  L.push('## 6. Host / runtime advisories (non-plugin-level)')
  L.push('')
  for (const a of scopeGroups.hostRuntime) L.push(renderAdvisoryMd(a, 3))
  L.push('## 7. Dependency advisories (non-plugin-level)')
  L.push('')
  L.push('These are advisories in third-party packages pinned/declared by DSH, seeded from DSH Discussions #10847, #15548 and #12376 and verified against OSV. They are not plugin-level CVEs; the DSH exposure field records the reported pinned versions and status.')
  L.push('')
  for (const a of scopeGroups.dependency) L.push(renderAdvisoryMd(a, 3))
  L.push('## 8. Disclosure process, author-response window and observed repo state')
  L.push('')
  const pol = feed.disclosure_process.policy
  L.push('**This feed’s editorial policy (not an official DSH policy)**')
  L.push('')
  L.push(`- Coordinated disclosure: **${pol.coordinated_disclosure_days} days** from private/author notification before public write-up.`)
  L.push(`- Author-response window: **${pol.author_response_window_days} days** for maintainers/authors to acknowledge before escalation.`)
  L.push(`- No unfixed exploit details: **${pol.no_unfixed_exploit_details ? 'yes' : 'no'}** — summaries omit PoC code and step-by-step exploit instructions.`)
  L.push(`- No safe/secure conclusion: **${pol.no_safety_conclusion ? 'yes' : 'no'}** — absence of an advisory is not evidence of security.`)
  L.push(`- Recall actions: ${pol.recall_actions}.`)
  L.push('')
  const obs = feed.disclosure_process.observed_repo_state
  L.push('**Observed repository security-channel state**')
  L.push('')
  L.push(`- Checked at: ${obs.checked_at}`)
  L.push(`- \`SECURITY.md\` at repository root: **${obs.security_md_root}**; org \`.github\`: **${obs.security_md_org_github}**`)
  L.push(`- GitHub private vulnerability reporting enabled: **${obs.private_vulnerability_reporting_enabled}**`)
  L.push(`- Observed public channel: ${obs.public_reporting_channel_observed}`)
  L.push('')
  L.push('Public discussions requesting a private security channel / policy:')
  L.push('')
  for (const e of obs.evidence_discussions) {
    L.push(`- ${mdLink(`#${e.number} — ${e.title}`, e.url)} (${e.created_at.slice(0, 10)}, ${e.category}; comments: ${e.comments_total})`)
  }
  L.push('')
  if (feed.disclosure_process.recall_process_evidence?.length) {
    L.push('Recall / review-flow process proposal:')
    L.push('')
    for (const e of feed.disclosure_process.recall_process_evidence) {
      L.push(`- ${mdLink(`#${e.number} — ${e.title}`, e.url)} (${e.created_at.slice(0, 10)}; comments: ${e.comments_total})`)
    }
    L.push('')
  }
  L.push('## 9. Methodology, verification levels and scope classes')
  L.push('')
  L.push(`- **Plugin-level definition:** ${feed.methodology.plugin_level_definition}`)
  L.push(`- **Discovered-date semantics:** ${feed.methodology.discovered_date_semantics}`)
  L.push(`- **Range handling:** ${feed.methodology.date_and_range_handling}`)
  L.push(`- **No exploit material:** ${feed.methodology.no_exploit_material}`)
  L.push(`- **No safety conclusion:** ${feed.methodology.no_safety_conclusion}`)
  L.push(`- **Recall semantics:** ${feed.methodology.recall_semantics}`)
  L.push('')
  L.push('**Scope classes**')
  L.push('')
  for (const [k, v] of Object.entries(feed.methodology.scope_classes)) L.push(`- \`${k}\`: ${v}`)
  L.push('')
  L.push('**Verification levels**')
  L.push('')
  for (const [k, v] of Object.entries(feed.methodology.verification_levels)) L.push(`- \`${k}\`: ${v}`)
  L.push('')
  L.push('## 10. Recall / replacement guidance')
  L.push('')
  L.push('No plugin-level yank/recall mechanism was found in the reviewed sources; `yank_available` is `false` for every entry. For recall/replacement, this feed provides:')
  L.push('')
  L.push('1. `recall_advice` and `fixed_version`/`fixed_versions` per entry (null fixed versions mean no fix is stated in public sources — not that the issue is unfixed upstream).')
  L.push('2. `replacement` (mostly null; no replacement package is recommended where none is documented).')
  L.push('3. A manual process: remove or pin the affected plugin/dependency; upgrade to a release that resolves the advisory; verify the actual installed tree (`npm audit`/OSV); rerun `query.mjs check`.')
  L.push('')
  L.push('## 11. Limitations')
  L.push('')
  for (const l of feed.limitations) L.push(`- ${l}`)
  L.push('')
  L.push('## 12. Sources, provenance and reproducibility')
  L.push('')
  L.push('| Source | Endpoint / identifier | Accessed | Notes |')
  L.push('|---|---|---|---|')
  for (const s of feed.sources_used) {
    L.push(`| ${mdEscape(s.name)} | ${mdEscape(s.endpoint || s.repo || '')} | ${s.accessed_at} | ${mdEscape(s.notes || '')} |`)
  }
  L.push('')
  L.push('**Reproduce**')
  L.push('')
  L.push('```sh')
  L.push('node scripts/fetch.mjs            # refresh raw/*.json from public APIs')
  L.push('node scripts/build.mjs            # deterministically rebuild advisories.json')
  L.push('node scripts/build.mjs --check    # verify advisories.json matches raw + curation')
  L.push('node query.mjs check @deepseek-ai/dsh@0.3.0-rc.2')
  L.push('node query.mjs check zod@4.4.3')
  L.push(`node scripts/report.mjs           # write reports/advisories-${feed.snapshot_date}.md`)
  L.push('node scripts/diff.mjs --base-ref HEAD --head advisories.json  # change summary')
  L.push('node --test')
  L.push('```')
  L.push('')
  L.push('**Credentials:** `scripts/fetch.mjs` loads GitHub credentials at runtime from `GH_TOKEN`/`GITHUB_TOKEN` or the workspace loader `00-live/_key.mjs`; token values are never printed, echoed, or persisted. Raw snapshots store metadata only for Discussions (no full bodies, avoiding PoC duplication).')
  L.push('')
  L.push('**Query examples**')
  L.push('')
  L.push('```sh')
  L.push('node query.mjs list --scope plugin_runtime')
  L.push('node query.mjs query sharp')
  L.push('node query.mjs check @deepseek-ai/dsh@0.2.1-rc.2')
  L.push('node query.mjs check @deepseek-ai/dsh@0.3.0-rc.1')
  L.push('node query.mjs check @deepseek-ai/dsh@0.3.0-rc.2')
  L.push('node query.mjs check zod@4.4.3')
  L.push('node query.mjs report')
  L.push('```')
  L.push('')
  return `${L.join('\n')}\n`
}
