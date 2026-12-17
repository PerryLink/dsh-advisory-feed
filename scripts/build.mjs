#!/usr/bin/env node
// Deterministically build advisories.json from raw/*.json + data/curation.mjs.
//
// Usage:
//   node scripts/build.mjs                 # write advisories.json
//   node scripts/build.mjs --out <file>    # write to another path
//   node scripts/build.mjs --check         # compare against advisories.json
//   node scripts/build.mjs --help
//
// The build is deterministic for a fixed raw snapshot: generated_at comes from
// raw/metadata.json (fetch time), never from the clock.

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as S from '../data/sources.mjs'
import {
  NVD_CURATION,
  GHSA_CURATION,
  DISCUSSION_CURATION,
  RELEASE_REVIEW_CURATION,
} from '../data/curation.mjs'
import { compareVersions, evaluateRanges, parseGhsaRangeString, rangesToText } from '../lib/semver.mjs'
import {
  validateFeed,
  SCOPES,
  KINDS,
  SEVERITIES,
  VERIFICATION_STATUSES,
  DISCLOSURE_STATUSES,
  VENDOR_RESPONSES,
} from '../lib/validate.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RAW_DIR = join(ROOT, 'raw')
const DEFAULT_OUT = join(ROOT, 'advisories.json')
const args = process.argv.slice(2)
const flags = new Set(args.filter((a) => a.startsWith('-')))
if (flags.has('--help') || flags.has('-h')) {
  console.log(`DSH advisory feed — deterministic build

Usage:
  node scripts/build.mjs                 Write advisories.json
  node scripts/build.mjs --out <file>    Write to another path
  node scripts/build.mjs --check         Verify advisories.json matches raw + curation
  node scripts/build.mjs --help          Show this help

Inputs: raw/{nvd,osv,osv-coverage,ghsa,discussions,metadata}.json + data/curation.mjs
Output: advisories.json (deterministic for a fixed raw snapshot)
`)
  process.exit(0)
}
function argValue(flag) {
  const i = args.indexOf(flag)
  if (i >= 0 && args[i + 1] && !args[i + 1].startsWith('-')) return args[i + 1]
  const eq = args.find((a) => a.startsWith(`${flag}=`))
  return eq ? eq.slice(flag.length + 1) : null
}
const OUT = argValue('--out') || DEFAULT_OUT
const CHECK = flags.has('--check')

const readRaw = (name) => JSON.parse(readFileSync(join(RAW_DIR, name), 'utf8'))
const raw = {
  nvd: readRaw('nvd.json'),
  osv: readRaw('osv.json'),
  osvCoverage: readRaw('osv-coverage.json'),
  ghsa: readRaw('ghsa.json'),
  discussions: readRaw('discussions.json'),
  releases: readRaw('releases.json'),
  metadata: readRaw('metadata.json'),
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function fail(message) {
  console.error(`[build][error] ${message}`)
  process.exit(1)
}
function dateOnly(iso, context) {
  if (typeof iso !== 'string' || !/^\d{4}-\d{2}-\d{2}/.test(iso)) fail(`missing/invalid date for ${context}: ${JSON.stringify(iso)}`)
  return iso.slice(0, 10)
}
function uniq(arr) {
  return [...new Set(arr)]
}
function scopeOrder(scope) {
  const order = ['plugin_ecosystem', 'plugin_runtime', 'bundled_package', 'host', 'dependency', 'runtime_dependency', 'plugin']
  const i = order.indexOf(scope)
  return i === -1 ? order.length : i
}
function pluginLevelOf(scope) {
  return ['plugin', 'plugin_runtime', 'plugin_ecosystem'].includes(scope)
}
function countBy(list, key) {
  const out = {}
  for (const x of list) out[x[key]] = (out[x[key]] || 0) + 1
  // Stable key order for deterministic JSON.
  const order = key === 'scope' ? SCOPES : key === 'kind' ? KINDS : SEVERITIES
  return Object.fromEntries(order.filter((k) => out[k]).map((k) => [k, out[k]]))
}
function pushSource(list, seen, source) {
  if (!source || !source.url) fail(`invalid source: ${JSON.stringify(source)}`)
  if (seen.has(source.url)) return
  seen.add(source.url)
  list.push(source)
}
function expandSource(src) {
  if (src.discussion !== undefined) {
    const d = raw.discussions.discussions[String(src.discussion)]
    if (!d) fail(`extra source references missing discussion #${src.discussion}`)
    return { type: 'discussion', label: `DSH Discussions #${d.number} — ${d.title}`, url: d.url }
  }
  if (!src.url) fail(`unable to expand source: ${JSON.stringify(src)}`)
  return { type: src.type || 'reference', ...(src.label ? { label: src.label } : {}), url: src.url }
}
function countDiscussionSources(sources) {
  return uniq(
    sources
      .filter((s) => s.url.includes('/discussions/'))
      .map((s) => {
        const m = s.url.match(/\/discussions\/(\d+)/)
        return m ? Number(m[1]) : null
      })
      .filter((x) => x !== null),
  ).sort((a, b) => a - b)
}

// OSV IDs known to exist in OSV, so we never emit an unverified OSV URL.
const osvKnownIds = new Set()
for (const q of raw.osv.pinned_queries) for (const id of Object.keys(q.advisories)) osvKnownIds.add(id)
for (const ids of Object.values(raw.osvCoverage.community)) for (const id of ids) osvKnownIds.add(id)
for (const ids of Object.values(raw.osvCoverage.official)) for (const id of ids) osvKnownIds.add(id)

// GHSA -> CVE mapping from raw GHSA records.
const ghsaByCve = new Map()
for (const [id, a] of Object.entries(raw.ghsa.advisories)) {
  if (a.cve_id) {
    if (!ghsaByCve.has(a.cve_id)) ghsaByCve.set(a.cve_id, [])
    ghsaByCve.get(a.cve_id).push(id)
  }
}
for (const ids of ghsaByCve.values()) ids.sort()

const nvdDshIds = uniq(raw.nvd.queries.flatMap((q) => q.matched_dsh_ids || [])).sort()
const nvdDirectIds = raw.nvd.direct.map((d) => d.id)
const reviewedReleases = raw.releases.reviewed || {}
const runtimeMatrixTags = raw.releases.runtime_matrix?.tags || []

// ---------------------------------------------------------------------------
// NVD entries
// ---------------------------------------------------------------------------
function nvdCvss(cve) {
  const metrics = cve.metrics || {}
  const v31 = metrics.cvssMetricV31?.[0]
  const v40 = metrics.cvssMetricV40?.[0]
  const primary = v31 || v40
  if (!primary?.cvssData?.vectorString) fail(`${cve.id}: no CVSS metric in NVD record`)
  const data = primary.cvssData
  const sourceLabel = `${primary.source || 'NVD'}${primary.type ? ` (${String(primary.type).toLowerCase()})` : ''}`
  const cvss = {
    version: data.version || (v31 ? '3.1' : '4.0'),
    score: data.baseScore ?? null,
    vector: data.vectorString,
    source: sourceLabel,
  }
  if (v31 && v40) {
    cvss.v4 = {
      score: v40.cvssData?.baseScore ?? null,
      vector: v40.cvssData?.vectorString || null,
    }
  }
  const severity = String(data.baseSeverity || '').toLowerCase() || 'unscored'
  return { severity, cvss }
}

function nvdCwes(cve) {
  const values = []
  for (const w of cve.weaknesses || []) {
    for (const d of w.description || []) {
      if (typeof d.value === 'string' && /^CWE-\d+$/.test(d.value)) values.push(d.value)
    }
  }
  return uniq(values).sort()
}

function buildNvdEntry(id, cur) {
  const cve = raw.nvd.cves[id]
  if (!cve) fail(`NVD curation references ${id}, but raw/nvd.json has no such CVE`)
  if (!cur.title || !cur.summary) fail(`${id}: title and summary are required in curation`)
  if (!cur.scope || !SCOPES.includes(cur.scope)) fail(`${id}: invalid scope`)
  if (!cur.verification_status || !VERIFICATION_STATUSES.includes(cur.verification_status)) fail(`${id}: invalid verification_status`)
  if (!cur.disclosure_status || !DISCLOSURE_STATUSES.includes(cur.disclosure_status)) fail(`${id}: invalid disclosure_status`)
  if (!cur.vendor_response || !VENDOR_RESPONSES.includes(cur.vendor_response)) fail(`${id}: invalid vendor_response`)

  const { severity, cvss } = nvdCvss(cve)
  const cwe = nvdCwes(cve)
  const ghsaIds = ghsaByCve.get(id) || []
  const aliases = uniq([...ghsaIds, ...(cur.aliases || [])])
  const sources = []
  const seen = new Set()
  pushSource(sources, seen, { type: 'nvd', label: `NVD — ${id}`, url: `https://nvd.nist.gov/vuln/detail/${id}` })
  for (const ghsaId of ghsaIds) {
    pushSource(sources, seen, { type: 'ghsa', label: `GitHub Advisory — ${ghsaId}`, url: `https://github.com/advisories/${ghsaId}` })
    if (osvKnownIds.has(ghsaId)) {
      pushSource(sources, seen, { type: 'osv', label: `OSV — ${ghsaId}`, url: `https://osv.dev/vulnerability/${ghsaId}` })
    }
  }
  for (const extra of cur.extra_sources || []) pushSource(sources, seen, expandSource(extra))

  const ranges = cur.affected_ranges || []
  const versionMatching = cur.version_matching || (ranges.length > 0 ? 'semver' : 'commit-only')
  const fixedVersions = cur.fixed_versions || (cur.fixed_version ? [cur.fixed_version] : [])

  return {
    id,
    aliases,
    kind: cur.kind || 'cve',
    scope: cur.scope,
    plugin_level: pluginLevelOf(cur.scope),
    target_plugin: null,
    title: cur.title,
    summary: cur.summary,
    package: cur.package || { name: '@deepseek-ai/dsh', ecosystem: 'npm' },
    affected_versions: cur.affected_versions,
    affected_ranges: ranges,
    version_matching: versionMatching,
    fixed_version: cur.fixed_version ?? null,
    fixed_versions: fixedVersions,
    severity,
    cvss,
    cwe,
    sources,
    discovered_date: dateOnly(cve.published, id),
    verification_status: cur.verification_status,
    verification_notes: cur.verification_notes,
    disclosure_status: cur.disclosure_status,
    disclosure_notes: cur.disclosure_notes,
    vendor_response: cur.vendor_response,
    recall_advice: cur.recall_advice,
    replacement: cur.replacement ?? null,
    yank_available: false,
    ...(cur.dsh_exposure ? { dsh_exposure: structuredClone(cur.dsh_exposure) } : {}),
    ...(cur.related_ids ? { related_ids: cur.related_ids } : {}),
    notes: cur.notes,
    provenance: { nvd: id, ghsa: ghsaIds, discussions: countDiscussionSources(sources) },
  }
}

// ---------------------------------------------------------------------------
// Dependency GHSA entries
// ---------------------------------------------------------------------------
function osvSeverityFor(id) {
  for (const q of raw.osv.pinned_queries) {
    const adv = q.advisories[id]
    if (adv?.severity?.length) return adv.severity[0]
  }
  return null
}
function osvQueriesFor(id) {
  const hits = []
  for (const q of raw.osv.pinned_queries) {
    if (q.advisories[id]) hits.push(`${q.package}@${q.version}`)
  }
  return hits
}
function osvAliasesFor(id) {
  for (const q of raw.osv.pinned_queries) {
    const adv = q.advisories[id]
    if (adv) return adv.aliases || []
  }
  return []
}

function buildDependencyEntry(id, cur) {
  const g = raw.ghsa.advisories[id]
  if (!g) fail(`GHSA curation references ${id}, but raw/ghsa.json has no such advisory`)
  const primary = cur.primaryPackage || g.vulnerabilities[0]?.package?.name
  if (!primary) fail(`${id}: cannot determine primary package`)
  const matching = (g.vulnerabilities || []).filter((v) => v.package?.name === primary && v.package?.ecosystem === 'npm')
  if (matching.length === 0) fail(`${id}: no npm vulnerability entry for primary package ${primary}`)

  const ranges = []
  const fixes = []
  for (const v of matching) {
    if (!v.vulnerable_version_range) fail(`${id}: missing vulnerable_version_range`)
    ranges.push(parseGhsaRangeString(v.vulnerable_version_range))
    if (v.first_patched_version) fixes.push(v.first_patched_version)
  }
  const fixedVersions = uniq(fixes).sort((a, b) => compareVersions(a, b))
  if (fixedVersions.length === 0) fail(`${id}: no first_patched_version for ${primary}`)
  const fixedVersion = cur.dshFix || fixedVersions[fixedVersions.length - 1]
  if (!fixedVersions.includes(fixedVersion)) fail(`${id}: dshFix ${fixedVersion} is not among GHSA fixes ${fixedVersions.join(', ')}`)

  const otherAffected = uniq(
    (g.vulnerabilities || [])
      .map((v) => v.package?.name)
      .filter((n) => n && n !== primary),
  ).sort()
  if (cur.otherAffectedPackages) {
    for (const p of cur.otherAffectedPackages) if (!otherAffected.includes(p)) otherAffected.push(p)
  }

  const aliasSet = new Set()
  if (g.cve_id) aliasSet.add(g.cve_id)
  for (const a of osvAliasesFor(id)) if (/^CVE-/.test(a)) aliasSet.add(a)
  const aliases = [...aliasSet].sort()

  let cvss = null
  if (g.cvss?.vector_string) {
    cvss = {
      version: g.cvss.vector_string.startsWith('CVSS:4') ? '4.0' : '3.1',
      score: g.cvss.score ?? null,
      vector: g.cvss.vector_string,
      source: 'GitHub Security Advisory API',
    }
  } else {
    const osvSev = osvSeverityFor(id)
    if (osvSev?.score) {
      cvss = {
        version: String(osvSev.type || '').includes('V4') ? '4.0' : '3.1',
        score: null,
        vector: osvSev.score,
        source: 'OSV/GHSA vector (GHSA API did not provide a base score)',
      }
    }
  }
  const severity = String(g.severity || 'unscored').toLowerCase()
  if (severity !== 'unscored' && !cvss) fail(`${id}: severity ${severity} but no CVSS vector available`)

  const sources = []
  const seen = new Set()
  pushSource(sources, seen, { type: 'ghsa', label: `GitHub Advisory — ${id}`, url: `https://github.com/advisories/${id}` })
  pushSource(sources, seen, { type: 'osv', label: `OSV — ${id}`, url: `https://osv.dev/vulnerability/${id}` })
  for (const cve of aliases) {
    const refs = (g.references || []).map((r) => (typeof r === 'string' ? r : r.url || ''))
    const nvdUrl = `https://nvd.nist.gov/vuln/detail/${cve}`
    if (raw.nvd.cves[cve] || refs.includes(nvdUrl)) {
      pushSource(sources, seen, { type: 'nvd', label: `NVD — ${cve}`, url: nvdUrl })
    }
  }
  for (const extra of cur.extra_sources || []) pushSource(sources, seen, expandSource(extra))
  const lockfileReleases = []
  for (const [tag, rev] of Object.entries(reviewedReleases)) {
    if (!rev.lockfile?.tracked_packages?.[primary]?.length) continue
    lockfileReleases.push(rev.package_json?.version || tag.replace(/^dsh-v/, ''))
    pushSource(sources, seen, {
      type: 'release-lockfile',
      label: `DSH ${rev.package_json?.version || tag.replace(/^dsh-v/, '')} release lockfile (pnpm-lock.yaml)`,
      url: rev.lockfile.url,
    })
  }

  const osvHits = osvQueriesFor(id)
  const exposureSources = cur.dsh_exposure?.sources || []
  const reviewedHint = raw.ghsa.discovery?.reviewed?.[id]
  const reviewText = reviewedHint === true ? '; github/advisory-database path observed as github-reviewed' : ''

  return {
    id,
    aliases,
    kind: 'dependency-advisory',
    scope: 'dependency',
    plugin_level: false,
    target_plugin: null,
    title: String(g.summary || '').replace(/\s+/g, ' ').trim(),
    summary: cur.summary,
    package: {
      name: primary,
      ecosystem: 'npm',
      ...(otherAffected.length ? { other_affected_packages: otherAffected } : {}),
    },
    affected_versions: rangesToText(ranges),
    affected_ranges: ranges,
    version_matching: 'semver',
    fixed_version: fixedVersion,
    fixed_versions: fixedVersions,
    severity,
    cvss,
    cwe: Array.isArray(g.cwe_ids) ? g.cwe_ids : [],
    sources,
    discovered_date: dateOnly(g.published_at, id),
    verification_status: 'authoritative-ghsa',
    verification_notes:
      `GitHub Security Advisory ${id} (published ${dateOnly(g.published_at, id)}, severity ${severity})${g.cve_id ? `, CVE ${g.cve_id}` : ''}${reviewText}. ` +
      `Ranges/fixed versions come from the GHSA API; OSV query for ${osvHits.join(', ') || 'the pinned tree'} returned this advisory in the current OSV snapshot (see raw/osv.json).`,
    disclosure_status: 'public-ghsa',
    disclosure_notes:
      `Public GitHub Security Advisory / OSV record. DSH exposure: ${cur.dsh_exposure?.status || 'see dsh_exposure'}` +
      (exposureSources.length ? ` (${exposureSources.join(', ')})` : ''),
    vendor_response: 'fix-referenced',
    recall_advice: cur.recall_advice,
    replacement: null,
    yank_available: false,
    dsh_exposure: cur.dsh_exposure ? structuredClone(cur.dsh_exposure) : undefined,
    ...(cur.related_ids?.length ? { related_ids: cur.related_ids } : {}),
    notes: cur.notes,
    provenance: {
      ghsa: id,
      osv: osvHits,
      discussions: countDiscussionSources(sources),
      ...(lockfileReleases.length ? { release_lockfiles: lockfileReleases } : {}),
    },
  }
}

// ---------------------------------------------------------------------------
// Discussion entries
// ---------------------------------------------------------------------------
function buildDiscussionEntry(num, cur) {
  const d = raw.discussions.discussions[String(num)]
  if (!d) fail(`discussion curation references #${num}, but raw/discussions.json has no such thread`)
  if (!cur.id || !/^DSH-DISC-\d+$/.test(cur.id)) fail(`#${num}: invalid id`)
  if (!cur.title || !cur.summary) fail(`${cur.id}: title and summary required`)
  if (!cur.scope || !SCOPES.includes(cur.scope)) fail(`${cur.id}: invalid scope`)
  if (!cur.kind || !KINDS.includes(cur.kind)) fail(`${cur.id}: invalid kind`)
  if (cur.plugin_level !== pluginLevelOf(cur.scope)) fail(`${cur.id}: plugin_level must match scope`)
  if (cur.verification_status === 'authoritative-nvd' || cur.verification_status === 'authoritative-ghsa') {
    fail(`${cur.id}: discussion-only entries cannot use an authoritative-* verification status`)
  }
  if (!VERIFICATION_STATUSES.includes(cur.verification_status)) fail(`${cur.id}: invalid verification_status`)
  if (!DISCLOSURE_STATUSES.includes(cur.disclosure_status)) fail(`${cur.id}: invalid disclosure_status`)
  if (!VENDOR_RESPONSES.includes(cur.vendor_response)) fail(`${cur.id}: invalid vendor_response`)
  if (!cur.version_matching || !['semver', 'commit-only', 'not-version-bound'].includes(cur.version_matching)) {
    fail(`${cur.id}: invalid version_matching`)
  }

  const sources = []
  const seen = new Set()
  pushSource(sources, seen, { type: 'discussion', label: `DSH Discussions #${d.number} — ${d.title}`, url: d.url })
  for (const extra of cur.extra_sources || []) pushSource(sources, seen, expandSource(extra))

  const ranges = cur.affected_ranges || []
  if (cur.version_matching === 'semver' && ranges.length === 0) fail(`${cur.id}: semver entry requires affected_ranges`)
  if (cur.version_matching !== 'semver' && ranges.length > 0) fail(`${cur.id}: non-semver entry must not have affected_ranges`)
  const fixedVersions = cur.fixed_versions || (cur.fixed_version ? [cur.fixed_version] : [])

  return {
    id: cur.id,
    aliases: [],
    kind: cur.kind,
    scope: cur.scope,
    plugin_level: cur.plugin_level,
    target_plugin: cur.target_plugin ?? null,
    title: cur.title,
    summary: cur.summary,
    package: cur.package,
    affected_versions: cur.affected_versions,
    affected_ranges: ranges,
    version_matching: cur.version_matching,
    fixed_version: cur.fixed_version ?? null,
    fixed_versions: fixedVersions,
    severity: cur.severity,
    cvss: cur.cvss ?? null,
    cwe: cur.cwe || [],
    sources,
    discovered_date: dateOnly(d.created_at, `discussion #${num}`),
    verification_status: cur.verification_status,
    verification_notes: cur.verification_notes,
    disclosure_status: cur.disclosure_status,
    disclosure_notes: cur.disclosure_notes,
    vendor_response: cur.vendor_response,
    recall_advice: cur.recall_advice,
    replacement: cur.replacement ?? null,
    yank_available: false,
    ...(cur.related_ids?.length ? { related_ids: cur.related_ids } : {}),
    notes: cur.notes,
    provenance: {
      discussions: countDiscussionSources(sources),
      ...(raw.ghsa.advisories[cur.id] ? { ghsa: cur.id } : {}),
    },
  }
}

// ---------------------------------------------------------------------------
// Assemble
// ---------------------------------------------------------------------------
// Fail loudly if raw NVD discovery contains DSH CVEs that have not been
// triaged in curation.
for (const id of nvdDshIds) {
  if (!NVD_CURATION[id]) {
    fail(`new DSH-related NVD CVE ${id} is not triaged in data/curation.mjs; review it before rebuilding`)
  }
}
for (const id of nvdDirectIds) {
  if (!NVD_CURATION[id]) fail(`direct NVD CVE ${id} is not triaged in data/curation.mjs`)
}
for (const tag of Object.keys(reviewedReleases)) {
  if (!RELEASE_REVIEW_CURATION[tag]) fail(`DSH release ${tag} is not triaged in RELEASE_REVIEW_CURATION`)
}
const repoAdvisoryItems = raw.releases.repo_security_advisories?.items || []
if (raw.releases.repo_security_advisories?.status !== 200) {
  fail(
    `DSH repository security advisories could not be verified (status ${raw.releases.repo_security_advisories?.status ?? 'unknown'}); refusing to claim the list is empty`,
  )
}
if (repoAdvisoryItems.length > 0) {
  fail(
    `DSH repository security advisories are non-empty (${repoAdvisoryItems
      .map((a) => a.ghsa_id || a.cve_id || 'unknown')
      .join(', ')}); triage them before rebuilding`,
  )
}

const advisories = []
for (const [id, cur] of Object.entries(NVD_CURATION)) advisories.push(buildNvdEntry(id, cur))
for (const [id, cur] of Object.entries(GHSA_CURATION)) advisories.push(buildDependencyEntry(id, cur))
for (const [num, cur] of Object.entries(DISCUSSION_CURATION)) advisories.push(buildDiscussionEntry(num, cur))

// ---------------------------------------------------------------------------
// Release-tag verification of dsh_exposure (lockfile + runtime matrix).
// ---------------------------------------------------------------------------
function sortVersionList(values) {
  return [...values].sort((a, b) => {
    try {
      return compareVersions(a, b)
    } catch {
      return a.localeCompare(b)
    }
  })
}

function lockfileMatchesForAdvisory(a, rev) {
  if (a.kind !== 'dependency-advisory') return []
  const g = raw.ghsa.advisories?.[a.id]
  const tracked = rev.lockfile?.tracked_packages || {}
  if (!g) return []
  const matches = []
  for (const v of g.vulnerabilities || []) {
    const pkg = v.package?.name
    if (!pkg || v.package?.ecosystem !== 'npm') continue
    const versions = tracked[pkg] || []
    if (versions.length === 0 || !v.vulnerable_version_range) continue
    let range
    try {
      range = parseGhsaRangeString(v.vulnerable_version_range)
    } catch {
      continue
    }
    for (const version of versions) {
      if (evaluateRanges(version, [range]).matched === true) {
        matches.push({
          package: pkg,
          version,
          vulnerable_version_range: v.vulnerable_version_range,
          first_patched_version: v.first_patched_version || null,
        })
      }
    }
  }
  return matches
}

function trackedVersionsForAdvisory(a, rev) {
  const g = raw.ghsa.advisories?.[a.id]
  const tracked = rev.lockfile?.tracked_packages || {}
  const out = {}
  const names = new Set([a.package?.name, ...(g?.vulnerabilities || []).map((v) => v.package?.name)])
  for (const pkg of names) {
    if (pkg && tracked[pkg]?.length) out[pkg] = tracked[pkg]
  }
  return out
}

function enrichExposure(a) {
  if (!a.dsh_exposure || !Array.isArray(a.affected_ranges)) return
  const verified = new Set()
  const fixed = new Set()

  if (a.scope === 'dependency') {
    const parts = []
    for (const [tag, rev] of Object.entries(reviewedReleases)) {
      const releaseVersion = rev.package_json?.version || tag.replace(/^dsh-v/, '')
      const matches = lockfileMatchesForAdvisory(a, rev)
      const tracked = trackedVersionsForAdvisory(a, rev)
      if (Object.keys(tracked).length === 0) continue
      if (matches.length > 0) verified.add(releaseVersion)
      else fixed.add(releaseVersion)
      if (matches.length > 0) {
        parts.push(
          `DSH ${releaseVersion} release-tag lockfile matches this advisory's seeded ranges: ${matches
            .map((m) => `${m.package}@${m.version}`)
            .join(', ')}`,
        )
      } else {
        const trackedText = Object.entries(tracked)
          .map(([pkg, versions]) => `${pkg}@${versions.join('/')}`)
          .join(', ')
        parts.push(`DSH ${releaseVersion} release-tag lockfile resolves ${trackedText} (not matched by this advisory's seeded ranges)`)
      }
    }
    if (parts.length > 0) {
      a.dsh_exposure.status = `${String(a.dsh_exposure.status || '').replace(/\s+$/, '')} Release-tag verification: ${parts.join('; ')}.`
    }
  } else if (a.scope === 'runtime_dependency') {
    const field =
      a.package?.name === 'electron' ? 'electron_version' : a.package?.name === 'node' ? 'node_version' : null
    if (field) {
      for (const entry of runtimeMatrixTags) {
        const version = entry[field]
        if (!version) continue
        const ev = evaluateRanges(version, a.affected_ranges)
        if (ev.matched === true) verified.add(entry.dsh_version)
        else if (ev.matched === false) fixed.add(entry.dsh_version)
      }
    }
  }

  const verifiedList = sortVersionList(verified)
  const fixedList = sortVersionList(fixed)
  if (verifiedList.length > 0) a.dsh_exposure.verified_versions = verifiedList
  if (fixedList.length > 0) a.dsh_exposure.verified_fixed_versions = fixedList
}

for (const a of advisories) enrichExposure(a)

advisories.sort((a, b) => {
  const s = scopeOrder(a.scope) - scopeOrder(b.scope)
  if (s !== 0) return s
  if (a.discovered_date !== b.discovered_date) return a.discovered_date < b.discovered_date ? 1 : -1
  return a.id.localeCompare(b.id)
})

// ---------------------------------------------------------------------------
// Coverage, key findings, disclosure process and methodology
// ---------------------------------------------------------------------------
const snapshotDate = raw.metadata.fetched_date
const fetchedAt = raw.metadata.fetched_at
const dshCvesInFeed = advisories.filter((a) => a.provenance.nvd && nvdDshIds.includes(a.provenance.nvd))
const runtimeCvesInFeed = advisories.filter((a) => a.provenance.nvd && nvdDirectIds.includes(a.provenance.nvd))
const dependencyAdvisories = advisories.filter((a) => a.kind === 'dependency-advisory')
const discussionEntries = advisories.filter((a) => a.id.startsWith('DSH-DISC-'))
const communityCov = raw.osvCoverage.community
const officialCov = raw.osvCoverage.official
const communityWith = Object.entries(communityCov).filter(([, ids]) => ids.length > 0)
const officialWith = Object.entries(officialCov).filter(([, ids]) => ids.length > 0)
const ghsaDiscoveryPaths = Object.keys(raw.ghsa.discovery?.paths || {})
const ghsaReviewed = Object.entries(raw.ghsa.discovery?.reviewed || {}).filter(([, v]) => v === true).map(([k]) => k)

// ---------------------------------------------------------------------------
// Release review: DSH releases, repository advisories, tag lockfile + runtime
// ---------------------------------------------------------------------------
const releaseReviews = Object.entries(reviewedReleases).map(([tag, rev]) => {
  const cur = RELEASE_REVIEW_CURATION[tag]
  const lock = rev.lockfile || null
  const tracked = lock?.tracked_packages || {}
  const exposed = []
  const notMatched = []
  for (const a of dependencyAdvisories) {
    const matches = lockfileMatchesForAdvisory(a, rev)
    const trackedVersions = trackedVersionsForAdvisory(a, rev)
    if (Object.keys(trackedVersions).length === 0) continue
    if (matches.length > 0) {
      exposed.push({
        advisory_id: a.id,
        primary_package: a.package.name,
        matches,
        tracked_versions: trackedVersions,
      })
    } else {
      notMatched.push({
        advisory_id: a.id,
        primary_package: a.package.name,
        tracked_versions: trackedVersions,
      })
    }
  }
  exposed.sort((a, b) => a.advisory_id.localeCompare(b.advisory_id))
  notMatched.sort((a, b) => a.advisory_id.localeCompare(b.advisory_id))

  const runtimeVerification = {}
  for (const a of advisories.filter((x) => x.scope === 'runtime_dependency')) {
    runtimeVerification[a.id] = {
      package: a.package.name,
      affected_dsh_versions: a.dsh_exposure?.verified_versions || [],
      fixed_dsh_versions: a.dsh_exposure?.verified_fixed_versions || [],
    }
  }

  return {
    tag,
    name: rev.name,
    url: rev.html_url,
    published_at: rev.published_at,
    prerelease: rev.prerelease,
    tag_commit: rev.tag_commit,
    commit_url: rev.commit_url,
    release_notes_review: cur.release_notes_review,
    scope_note: cur.scope_note,
    conclusion: cur.conclusion,
    caveats: cur.caveats || [],
    package_json: rev.package_json,
    lockfile: lock
      ? {
          url: lock.url,
          blob_sha: lock.blob_sha,
          size: lock.size,
          sha256: lock.sha256,
          tracked_packages: tracked,
          electron_versions: lock.electron_versions || [],
          osv_checks: Object.entries(lock.osv || {})
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([key, v]) => ({
              key,
              package: v.package,
              version: v.version,
              osv_count: Array.isArray(v.ids) ? v.ids.length : null,
              osv_ids: v.ids || [],
              ...(v.error ? { error: v.error } : {}),
            })),
          seeded_exposure: { exposed, not_matched: notMatched },
        }
      : null,
    runtime_verification: runtimeVerification,
    repo_security_advisories: {
      status: raw.releases.repo_security_advisories?.status ?? null,
      count: raw.releases.repo_security_advisories?.count ?? 0,
      items: (raw.releases.repo_security_advisories?.items || []).map((x) => ({
        ghsa_id: x.ghsa_id,
        cve_id: x.cve_id,
        summary: x.summary,
        severity: x.severity,
        published_at: x.published_at,
        html_url: x.html_url,
      })),
      errors: raw.releases.repo_security_advisories?.errors || [],
    },
    new_plugin_specific_cves: 0,
    new_advisories_for_release: 0,
  }
})

const releaseReview = {
  reviewed_at: fetchedAt,
  policy:
    'Reviews DSH release notes, published repository security advisories, release-tag lockfiles and runtime pins. It does not conclude that a release is safe; absence of an advisory is not evidence of security.',
  reviewed_releases: releaseReviews,
  runtime_matrix: {
    desktop_tags_checked: runtimeMatrixTags.length,
    electron_releases_url: raw.releases.runtime_matrix?.electron_releases_url,
    electron_versions: raw.releases.runtime_matrix?.electron_versions || {},
    electron_errors: raw.releases.runtime_matrix?.electron_errors || [],
    tags: runtimeMatrixTags.map((t) => ({
      tag: t.tag,
      dsh_version: t.dsh_version,
      release_url: t.release_url,
      electron_specifier: t.electron_specifier,
      electron_version: t.electron_version,
      electron_source: t.electron_source,
      ...(t.lockfile_url ? { lockfile_url: t.lockfile_url } : {}),
      node_version: t.node_version,
    })),
    errors: raw.releases.runtime_matrix?.errors || [],
    note: 'electron_version comes from the release-tag pnpm-lock.yaml for key tags and otherwise from the declared apps/desktop/package.json specifier; node_version is looked up in public Electron release metadata. Shipped DSH Desktop binaries were not inspected.',
  },
}

const coverage = {
  total_advisories: advisories.length,
  by_scope: countBy(advisories, 'scope'),
  by_kind: countBy(advisories, 'kind'),
  by_severity: countBy(advisories, 'severity'),
  plugin_level_entries: advisories.filter((a) => a.plugin_level).length,
  plugin_specific_entries: advisories.filter((a) => a.scope === 'plugin').length,
  plugin_mechanism_entries: advisories.filter((a) => ['plugin_runtime', 'plugin_ecosystem'].includes(a.scope)).length,
  nvd_dsh_cves_observed: nvdDshIds.length,
  nvd_dsh_cves_in_feed: dshCvesInFeed.length,
  nvd_runtime_cves_in_feed: runtimeCvesInFeed.length,
  dependency_advisories: dependencyAdvisories.length,
  discussion_reports: discussionEntries.length,
  ghsa_reviewed_for_dsh_package: ghsaReviewed,
  osv_plugin_coverage: {
    community_packages_checked: Object.keys(communityCov).length,
    community_packages_with_advisories: communityWith.length,
    community_packages_with_advisories_list: communityWith.map(([pkg, ids]) => ({ package: pkg, ids })),
    official_packages_checked: Object.keys(officialCov).length,
    official_packages_with_advisories: officialWith.length,
    official_packages_with_advisories_list: officialWith.map(([pkg, ids]) => ({ package: pkg, ids })),
    note: 'Package-name queries on OSV; community packages are third-party DSH plugins/ecosystem tools, official packages are @deepseek-ai/dsh-* packages.',
  },
  ghsa_advisory_database_discovery: {
    queries: (raw.ghsa.discovery?.queries || []).map((q) => ({
      query: q.query,
      total_count: q.total_count ?? null,
      paths: (q.paths || []).length,
      ...(q.error ? { error: q.error } : {}),
    })),
    unique_paths: ghsaDiscoveryPaths.length,
    reviewed_paths: ghsaDiscoveryPaths.filter((p) => p.includes('/github-reviewed/')).length,
  },
  discussion_search: {
    query: raw.discussions.discovery?.query || S.DISCUSSION_SEARCH_QUERY,
    discussion_count: raw.discussions.discovery?.discussion_count ?? null,
    sampled: (raw.discussions.discovery?.sampled || []).length,
  },
  release_review: {
    releases_reviewed: releaseReviews.length,
    reviewed_tags: releaseReviews.map((r) => r.tag),
    repo_security_advisories_published: raw.releases.repo_security_advisories?.count ?? 0,
    new_plugin_specific_cves: 0,
    new_advisories_for_reviewed_releases: 0,
    lockfile_exposed_dependency_advisories: releaseReviews[0]?.lockfile?.seeded_exposure?.exposed?.length ?? 0,
    lockfile_not_matched_dependency_advisories: releaseReviews[0]?.lockfile?.seeded_exposure?.not_matched?.length ?? 0,
    runtime_desktop_tags_checked: runtimeMatrixTags.length,
    runtime_entries_verified: advisories.filter((a) => a.scope === 'runtime_dependency' && a.dsh_exposure?.verified_versions?.length).length,
  },
  raw_snapshot: {
    fetched_at: fetchedAt,
    snapshot_date: snapshotDate,
    nvd_queries: raw.nvd.queries.map((q) => ({ name: q.name, total_results: q.total_results, matched_dsh: q.matched_dsh_ids.length })),
    ghsa_records: Object.keys(raw.ghsa.advisories).length,
    osv_pinned_queries: raw.osv.pinned_queries.length,
    discussion_threads: Object.keys(raw.discussions.discussions).length,
    release_reviews: Object.keys(reviewedReleases).length,
    runtime_desktop_tags: runtimeMatrixTags.length,
  },
}

const electronEntry = advisories.find((a) => a.id === 'CVE-2026-115570')
const nodeEntry = advisories.find((a) => a.id === 'CVE-2026-111497')
const electronAffected = electronEntry?.dsh_exposure?.verified_versions || []
const electronFixed = electronEntry?.dsh_exposure?.verified_fixed_versions || []
const latestReview = releaseReviews.at(-1)
const latestReviewVersion = latestReview?.package_json?.version || latestReview?.tag?.replace(/^dsh-v/, '') || 'unknown'
const latestReviewDate = latestReview?.published_at ? latestReview.published_at.slice(0, 10) : 'unknown date'
const latestExposed = latestReview?.lockfile?.seeded_exposure?.exposed || []
const latestNotMatched = latestReview?.lockfile?.seeded_exposure?.not_matched || []

const keyFindings = [
  `No public plugin-specific CVE, GHSA, or OSV advisory was found for any third-party DSH plugin in the ${Object.keys(communityCov).length}-package community sample as of ${snapshotDate}. The feed therefore marks every entry with an explicit scope; none is a third-party plugin CVE.`,
  `${nvdDshIds.length} NVD CVEs match DeepSeek Harness (host/bundled-level, none third-party-plugin-specific). One of them, CVE-2026-82533, is also backed by the GitHub-reviewed package advisory GHSA-8m2g-8cgm-3vcp for official package @deepseek-ai/dsh-client-connection. Two additional NVD runtime CVEs are tracked: CVE-2026-111497 (embedded Node/Brotli) and CVE-2026-115570 (embedded Electron eMudhra certificates).`,
  `${advisories.filter((a) => a.plugin_level).length} plugin-level entries are public DSH Discussions reports about the plugin mechanism (DSH-DISC-587 trust boundary; DSH-DISC-9977 dynamic-plugin node:vm escape). Neither has a CVE or a stated fixed version as of the snapshot.`,
  `${dependencyAdvisories.length} dependency advisories were seeded from OSV/GHSA for packages DSH pinned or declared in DSH Discussions #10847, #15548 and #12376, alongside ${runtimeCvesInFeed.length} NVD runtime advisories (Node/Brotli; Electron eMudhra certificates).`,
  `OSV returned 0 advisories for ${Object.keys(communityCov).length} community DSH plugin/ecosystem packages sampled; ${officialWith.length} of ${Object.keys(officialCov).length} official @deepseek-ai/dsh-* packages sampled had an advisory (GHSA-8m2g-8cgm-3vcp, which maps to CVE-2026-82533). This sample is not exhaustive.`,
  `DSH v${latestReviewVersion} (released ${latestReviewDate}) was reviewed: the repository security-advisories list is empty and the release notes name no CVE/GHSA/vulnerability fix. The tag lockfile still resolves affected versions for ${latestExposed.length} of ${dependencyAdvisories.length} seeded dependency advisories (MCP client 2.2.0, MCP server 2.2.0, MCP SDK 1.31.0, tar 7.5.22, fflate 0.8.2 via libreoffice-kit 0.2.5; the lockfile also resolves fflate 0.8.3, but the nested 0.8.2 copy keeps GHSA-px8p-9vwx-vf98 exposed) and resolves Electron 44.11.5 (fixed for CVE-2026-115570; bundles Node 24.22.3, fixed for CVE-2026-111497); ${latestNotMatched.length} seeded dependency advisories are not matched by the resolved versions. No advisory was added in this refresh. No new plugin-specific CVE was found.`,
  `Runtime verification across ${runtimeMatrixTags.length} DSH Desktop release tags: ${electronAffected.length} tags (${electronAffected[0] || '?'} through ${electronAffected[electronAffected.length - 1] || '?'}) declare/lock Electron 44.0.0/44.7.0 and are affected by CVE-2026-115570; they embed Node 24.18.1/24.21.0, inside the CVE-2026-111497 affected range. ${electronFixed.length} tags (${electronFixed[0] || '?'} onward, including ${latestReviewVersion}) resolve Electron 44.11.5 and Node 24.22.3 (fixed for both). Derived from release-tag package.json/pnpm-lock.yaml and Electron release metadata; shipped binaries were not inspected.`,
  `As observed on ${snapshotDate}, deepseek-ai/deepseek-harness has no SECURITY.md (repository root and org .github) and GitHub private vulnerability reporting is disabled; multiple public Discussions request a private channel (#1932, #4661, #5001, #6471, #8645, #12690).`,
  `No documented plugin-level yank/recall mechanism was found; every entry has yank_available: false and recall_advice is advisory-only. DSH-DISC-14203 proposes a submit → review → publish → recall flow, and notes recall is manual today.`,
]

const checkByPath = Object.fromEntries((raw.discussions.repo_state?.checks || []).map((c) => [c.path, c]))
const securityRoot = checkByPath['/repos/deepseek-ai/deepseek-harness/contents/SECURITY.md']
const securityOrg = checkByPath['/repos/deepseek-ai/.github/contents/SECURITY.md']
const privateReporting = checkByPath['/repos/deepseek-ai/deepseek-harness/private-vulnerability-reporting']
const processEvidence = S.PROCESS_EVIDENCE_DISCUSSIONS.map((n) => {
  const d = raw.discussions.discussions[String(n)]
  if (!d) fail(`missing process-evidence discussion #${n}`)
  return {
    id: `DSH-DISC-${n}`,
    number: n,
    title: d.title,
    url: d.url,
    created_at: d.created_at,
    category: d.category,
    comments_total: d.comments.total_count,
  }
})
const recallProcessEvidence = S.RECALL_PROCESS_DISCUSSIONS.map((n) => {
  const d = raw.discussions.discussions[String(n)]
  if (!d) fail(`missing recall-process discussion #${n}`)
  return {
    id: `DSH-DISC-${n}`,
    number: n,
    title: d.title,
    url: d.url,
    created_at: d.created_at,
    category: d.category,
    comments_total: d.comments.total_count,
    last_comment_at: d.comments.last_comment_at,
  }
})

const disclosureProcess = {
  policy: {
    coordinated_disclosure_days: 90,
    author_response_window_days: 7,
    no_unfixed_exploit_details: true,
    no_safety_conclusion: true,
    recall_actions: 'advisory-only; this feed performs no yanks or removals',
    notes:
      'The feed policy is 90-day coordinated disclosure with a 7-day author-response window before any public write-up; unfixed exploit details are not published; the feed never concludes that a version is safe. This policy is the feed’s own editorial policy, not an official DSH policy.',
  },
  observed_repo_state: {
    checked_at: raw.discussions.repo_state?.checked_at || fetchedAt,
    security_md_root: securityRoot?.result ?? 'unknown',
    security_md_org_github: securityOrg?.result ?? 'unknown',
    private_vulnerability_reporting_enabled: privateReporting?.result?.enabled ?? null,
    public_reporting_channel_observed: 'GitHub Discussions (issues/PRs are not accepted as the security intake in the reports reviewed)',
    evidence_discussions: processEvidence,
    api_checks: (raw.discussions.repo_state?.checks || []).map((c) => ({
      name: c.name,
      method: c.method,
      path: c.path,
      status: c.status,
      result: c.result,
    })),
    notes:
      'Observed via public GitHub REST API at snapshot time; this state may change. The repo security-channel requests are public Discussions, not evidence of unfixed vulnerabilities.',
  },
  recall_process_evidence: recallProcessEvidence,
  seed_disclosure_summary: {
    public_cve_entries: advisories.filter((a) => a.disclosure_status === 'public-cve').length,
    public_ghsa_entries: advisories.filter((a) => a.disclosure_status === 'public-ghsa').length,
    public_discussion_no_advisory: advisories.filter((a) => a.disclosure_status === 'public-discussion-no-advisory').length,
    public_design_or_supply_chain: advisories.filter((a) => ['public-design-advisory', 'public-supply-chain-advisory'].includes(a.disclosure_status)).length,
    entries_with_fixed_version: advisories.filter((a) => a.fixed_version !== null).length,
    entries_without_fixed_version: advisories.filter((a) => a.fixed_version === null).length,
  },
}

const methodology = {
  feed_version: S.FEED_VERSION,
  scope_classes: {
    plugin: 'A specific third-party DSH plugin package. (0 entries in this snapshot.)',
    plugin_runtime: 'DSH’s dynamic-plugin execution mechanism (affects plugins generally).',
    plugin_ecosystem: 'Plugin install/trust model affecting the ecosystem.',
    bundled_package: 'An official @deepseek-ai/* package shipped with or published by DSH; not a third-party plugin.',
    host: 'DSH host/runtime core.',
    dependency: 'Third-party dependency pinned/declared by DSH.',
    runtime_dependency: 'Embedded runtime (e.g. Node.js or Electron in DSH Desktop).',
  },
  plugin_level_definition:
    'plugin_level is true only for scope plugin, plugin_runtime, or plugin_ecosystem. Every host/bundled/dependency/runtime entry is explicitly plugin_level: false and is included only as adjacent seed data because no third-party plugin CVE was found.',
  discovered_date_semantics:
    'discovered_date is the earliest public source publication date found in the snapshot (NVD published date for CVEs, GHSA published_at for dependency advisories, or Discussion created date for community reports). It is not the private discovery date.',
  verification_levels: {
    'authoritative-nvd': 'Published CVE record in NVD; verification notes record NVD status (e.g. Deferred/Analyzed) and CVSS source.',
    'authoritative-ghsa': 'Published GitHub Security Advisory and/or OSV record; ranges/severity from the GHSA API/OSV.',
    'community-reproduced': 'Public DSH Discussion report with reproduction details by the reporter (or a commenter); not independently confirmed unless verification_notes say so.',
    'community-source-reviewed': 'Public DSH Discussion report with at least one additional source-level review comment; no authoritative advisory.',
    'community-reported': 'Public DSH Discussion report without recorded independent verification.',
  },
  date_and_range_handling:
    'affected_ranges are machine-readable SemVer ranges ({introduced, fixed} or {introduced, last_affected}); affected_versions is the human-readable form. commit-only and not-version-bound entries have empty affected_ranges and are reported as undecidable by version.',
  release_review:
    'Reviews curated DSH release tags through public GitHub APIs: release notes, published repository security advisories, the tag commit, package.json and pnpm-lock.yaml, plus Electron release metadata for embedded Node versions. Findings are recorded in release_review; absence of an advisory is not evidence of safety.',
  runtime_verification:
    'Runtime exposure is verified by mapping DSH release tags to Electron/Node versions and evaluating the same SemVer ranges used by query.mjs check. Electron version comes from the release-tag pnpm-lock.yaml for key tags and otherwise from the declared apps/desktop/package.json specifier; Node version is looked up in public Electron release metadata. dsh_exposure.verified_versions and verified_fixed_versions are release-tag-verified; reported_versions remain discussion-reported.',
  release_lockfile_verification:
    'For the reviewed release, tracked package versions are read from the tag pnpm-lock.yaml, checked against seeded GHSA ranges, and compared with OSV results. Only declared tracked packages and seeded advisories are covered; use npm audit/OSV for a full tree.',
  no_exploit_material:
    'Summaries, sources and notes omit PoC code, PoC links and step-by-step exploit instructions. Raw snapshots keep NVD/GHSA/OSV records (public advisories) and Discussion metadata only; full Discussion bodies are not persisted. Some public NVD/GHSA records themselves reference PoC artifacts; the feed and report do not surface or reproduce those references.',
  no_safety_conclusion:
    'The feed never concludes that a package or version is safe. Absence of an advisory in this seed snapshot is not evidence of security.',
  recall_semantics:
    'yank_available is false for all entries: no plugin-level yank/recall mechanism was found in the reviewed sources. recall_advice and replacement are recommendations only.',
  reproducibility:
    'node scripts/fetch.mjs refreshes raw/*.json; node scripts/build.mjs rebuilds advisories.json deterministically from raw + data/curation.mjs; node scripts/report.mjs writes the dated Markdown report; node scripts/diff.mjs compares snapshots; node --test runs checks.',
}

const sourcesUsed = raw.metadata.sources.map((s) => ({
  ...s,
  accessed_at: fetchedAt,
  notes:
    s.id === 'nvd'
      ? 'NVD keyword queries plus direct CVE lookup; NVD raw records are stored unmodified.'
      : s.id === 'ghsa'
        ? 'GHSA REST records for curated IDs; github/advisory-database code search helps discover/review DSH records.'
        : s.id === 'osv'
          ? 'Pinned dependency queries verify DSH exposure; package-name queries sample plugin coverage.'
          : s.id === 'releases'
            ? 'DSH release notes, published repository security advisories, release-tag package.json/pnpm-lock.yaml and Electron release metadata; used for release_review and runtime verification.'
            : 'Discussion metadata and search counts; full bodies intentionally not persisted.',
}))

const limitations = [
  'Public sources only. Zero-days, private reports, and unindexed issues are not represented.',
  'The snapshot is dated ' + snapshotDate + ' and will go stale; re-run fetch + build and triage new findings.',
  'All 14 DSH NVD entries are status "Deferred" (VulDB/VulnCheck records); CVE-2026-111497 is "Analyzed" and CVE-2026-115570 is "Awaiting Analysis" (CVSS from GitHub). NVD has not independently analyzed the DSH entries, and several do not state a fixed version.',
  'Some NVD records describe declared design limitations (e.g. code-mode worker; dynamic-plugin vm sandbox) and severity may be disputed.',
  'Community reports from DSH Discussions are not independently confirmed unless verification_notes state otherwise; they have no CVE/GHSA and may be single-reporter.',
  'Dependency exposure is based on public reports (#10847, #15548, #12376) and OSV queries; exploitability/reachability inside DSH was not independently tested by this feed.',
  'Runtime verification for Electron/Node uses DSH release-tag package.json and pnpm-lock.yaml plus public Electron release metadata; it assumes DSH Desktop binaries embed the release-tag Electron version and does not inspect shipped binaries. Future releases or non-Electron hosts are not covered.',
  `The v${latestReviewVersion} review covered release notes, the published repository security-advisories list, the tag lockfile and runtime pins; it did not audit the full commit range or every OSV advisory (tar@7.5.22 returns 23 OSV advisories, of which the feed seeds 2). Absence of a finding is not a safety conclusion.`,
  'DSH-DISC-15079 is a single-reporter community report with no comments or independent confirmation; it is included as host-level context and does not change the plugin-specific CVE count (0).',
  'The 50-thread Discussions discovery sample is not exhaustive; other security-related threads (for example #8678, #9680/#9678, #13810) remain uncurated in this seed.',
  'OSV plugin coverage samples ' +
    Object.keys(communityCov).length +
    ' community packages and ' +
    Object.keys(officialCov).length +
    ' official packages; absence of advisories is not evidence of safety.',
  'discovered_date is the earliest public source date, not the private discovery date.',
  'No plugin-level yank/recall mechanism exists in the reviewed sources; recall_advice is advisory only.',
]

const disclaimer =
  'Public-source seed feed for DSH plugins and adjacent DSH components. It is not a security certification and makes no safe/secure conclusion: absence of an entry is not evidence that a package or version is safe. Summaries omit PoC code and unfixed exploit steps. Severity/CVSS are reproduced from public sources (NVD, GHSA, OSV, or reporter self-assessment as noted); community reports are not independently confirmed unless stated. Recall advice is advisory only; this feed performs no yanks or removals.'

const feed = {
  schema_version: S.FEED_VERSION,
  feed_id: S.FEED_ID,
  feed_version: 'v0.1-seed',
  title: S.FEED_TITLE,
  snapshot_date: snapshotDate,
  generated_at: fetchedAt,
  license: 'Data: CC-BY-4.0; build/query code: MIT',
  disclaimer,
  scope_note:
    'This seed feed is focused on DSH plugin-level CVE/advisory/recall data. No public plugin-specific CVE/GHSA/OSV advisory was found, so adjacent non-plugin-level entries are included and clearly marked (plugin_level: false, scope fields). Release review and runtime verification are recorded in release_review. See coverage and key_findings.',
  coverage,
  key_findings: keyFindings,
  release_review: releaseReview,
  disclosure_process: disclosureProcess,
  methodology,
  limitations,
  sources_used: sourcesUsed,
  advisories,
}

const errors = validateFeed(feed)
if (errors.length > 0) {
  console.error('[build] validation failed:')
  for (const e of errors) console.error('  -', e)
  process.exit(1)
}

const payload = `${JSON.stringify(feed, null, 2)}\n`

if (CHECK) {
  if (!existsSync(DEFAULT_OUT)) fail(`--check: ${DEFAULT_OUT} does not exist`)
  const current = readFileSync(DEFAULT_OUT, 'utf8')
  if (current !== payload) {
    console.error('[build][check] advisories.json is out of date with raw + curation')
    process.exit(1)
  }
  console.log(`[build][check] advisories.json matches raw + curation (${advisories.length} advisories)`)
  process.exit(0)
}

mkdirSync(dirname(OUT), { recursive: true })
const tmp = `${OUT}.tmp`
writeFileSync(tmp, payload)
renameSync(tmp, OUT)
console.log(
  `[build] wrote ${OUT} — ${advisories.length} advisories (${coverage.plugin_level_entries} plugin-level, ${coverage.plugin_specific_entries} plugin-specific; ${coverage.by_scope.host || 0} host, ${coverage.by_scope.bundled_package || 0} bundled, ${coverage.by_scope.dependency || 0} dependency, ${coverage.by_scope.runtime_dependency || 0} runtime)`,
)
console.log(`[build] validation: OK (${errors.length} errors)`)
