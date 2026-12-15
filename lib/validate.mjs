// Rule-based feed validator (dependency-free). Used by scripts/build.mjs before
// writing advisories.json and by the test suite.

export const SCOPES = [
  'plugin', // a specific third-party plugin package
  'plugin_runtime', // DSH's dynamic-plugin execution mechanism
  'plugin_ecosystem', // plugin install/trust model affecting the ecosystem
  'bundled_package', // official @deepseek-ai/* package shipped with DSH
  'host', // DSH host / runtime core
  'dependency', // third-party dependency pinned by DSH
  'runtime_dependency', // embedded runtime (e.g. Node.js in Desktop)
]

export const KINDS = [
  'cve',
  'ghsa',
  'dependency-advisory',
  'runtime-advisory',
  'community-report',
  'supply-chain-advisory',
  'design-advisory',
]

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unscored']

export const VERIFICATION_STATUSES = [
  'authoritative-nvd',
  'authoritative-ghsa',
  'community-reproduced',
  'community-source-reviewed',
  'community-reported',
]

export const DISCLOSURE_STATUSES = [
  'public-cve',
  'public-ghsa',
  'public-discussion-no-advisory',
  'public-design-advisory',
  'public-supply-chain-advisory',
]

export const VENDOR_RESPONSES = [
  'fix-referenced',
  'no-response-reported',
  'no-response-recorded',
  'contacted-response-unknown',
  'unknown',
]

export const VERSION_MATCHING = ['semver', 'commit-only', 'not-version-bound']

const ID_RE = /^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|DSH-DISC-\d+)$/
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/
const CWE_RE = /^CWE-\d+$/
const URL_BLOCKLIST = /(localhost|127\.0\.0\.1|example\.com|example\.org|TODO|PLACEHOLDER)/i

export function validateFeed(feed, { minAdvisories = 5 } = {}) {
  const errors = []
  const err = (msg) => errors.push(msg)

  if (!feed || typeof feed !== 'object' || Array.isArray(feed)) {
    return ['feed must be an object']
  }
  if (typeof feed.schema_version !== 'string' || !feed.schema_version) err('schema_version must be a non-empty string')
  if (typeof feed.feed_id !== 'string' || !feed.feed_id) err('feed_id must be a non-empty string')
  if (typeof feed.title !== 'string' || !feed.title) err('title must be a non-empty string')
  if (typeof feed.snapshot_date !== 'string' || !DATE_RE.test(feed.snapshot_date)) err('snapshot_date must be YYYY-MM-DD')
  if (typeof feed.generated_at !== 'string' || Number.isNaN(Date.parse(feed.generated_at))) err('generated_at must be an ISO timestamp')
  if (typeof feed.disclaimer !== 'string' || feed.disclaimer.length < 40) err('disclaimer must be present and non-trivial')
  if (!Array.isArray(feed.advisories)) {
    err('advisories must be an array')
    return errors
  }
  if (feed.advisories.length < minAdvisories) err(`advisories must contain at least ${minAdvisories} entries (got ${feed.advisories.length})`)

  const seenIds = new Set()
  for (const a of feed.advisories) {
    const where = a && a.id ? a.id : '(missing id)'
    if (!a || typeof a !== 'object') {
      err('advisory entry must be an object')
      continue
    }
    if (typeof a.id !== 'string' || !ID_RE.test(a.id)) err(`${where}: id must be CVE, GHSA, or DSH-DISC format`)
    if (seenIds.has(a.id)) err(`${where}: duplicate id`)
    seenIds.add(a.id)

    if (!KINDS.includes(a.kind)) err(`${where}: invalid kind ${JSON.stringify(a.kind)}`)
    if (!SCOPES.includes(a.scope)) err(`${where}: invalid scope ${JSON.stringify(a.scope)}`)
    if (typeof a.plugin_level !== 'boolean') err(`${where}: plugin_level must be boolean`)
    else {
      const expected = ['plugin', 'plugin_runtime', 'plugin_ecosystem'].includes(a.scope)
      if (a.plugin_level !== expected) err(`${where}: plugin_level must be ${expected} for scope ${a.scope}`)
    }
    if (a.scope === 'plugin') {
      if (typeof a.target_plugin !== 'string' || !a.target_plugin) err(`${where}: scope "plugin" requires target_plugin`)
    } else if (a.target_plugin !== null && a.target_plugin !== undefined) {
      if (typeof a.target_plugin !== 'string') err(`${where}: target_plugin must be string or null`)
    }
    if (typeof a.title !== 'string' || a.title.length < 8) err(`${where}: title must be non-empty`)
    if (typeof a.summary !== 'string' || a.summary.length < 20) err(`${where}: summary must be non-empty`)
    for (const f of ['title', 'summary', 'recall_advice', 'notes']) {
      if (typeof a[f] === 'string' && a[f].includes('```')) err(`${where}: ${f} must not contain code blocks / exploit material`)
    }

    if (!a.package || typeof a.package !== 'object') err(`${where}: package must be an object`)
    else {
      if (typeof a.package.name !== 'string' || !a.package.name) err(`${where}: package.name required`)
      if (typeof a.package.ecosystem !== 'string' || !a.package.ecosystem) err(`${where}: package.ecosystem required`)
      if (a.package.published_packages !== undefined && !Array.isArray(a.package.published_packages)) {
        err(`${where}: package.published_packages must be an array`)
      }
      if (a.package.other_affected_packages !== undefined && !Array.isArray(a.package.other_affected_packages)) {
        err(`${where}: package.other_affected_packages must be an array`)
      }
    }

    if (typeof a.affected_versions !== 'string' || !a.affected_versions) err(`${where}: affected_versions required`)
    if (!VERSION_MATCHING.includes(a.version_matching)) err(`${where}: invalid version_matching`)
    if (!Array.isArray(a.affected_ranges)) err(`${where}: affected_ranges must be an array`)
    else {
      if (a.version_matching === 'semver' && a.affected_ranges.length === 0) err(`${where}: semver matching requires affected_ranges`)
      if (a.version_matching !== 'semver' && a.affected_ranges.length > 0) err(`${where}: non-semver matching must not have affected_ranges`)
      for (const r of a.affected_ranges) {
        if (!r || typeof r !== 'object') {
          err(`${where}: invalid affected_range`)
          continue
        }
        const hasUpper = r.fixed !== undefined || r.last_affected !== undefined
        if (!hasUpper) err(`${where}: affected_range needs fixed or last_affected`)
        for (const key of ['introduced', 'fixed', 'last_affected']) {
          if (r[key] !== undefined && (typeof r[key] !== 'string' || !r[key])) err(`${where}: invalid range ${key}`)
        }
      }
    }
    if (a.fixed_version !== null && typeof a.fixed_version !== 'string') err(`${where}: fixed_version must be string or null`)
    if (!Array.isArray(a.fixed_versions)) err(`${where}: fixed_versions must be an array`)
    else {
      if (a.fixed_version !== null && !a.fixed_versions.includes(a.fixed_version)) err(`${where}: fixed_versions must include fixed_version`)
      if (a.fixed_version === null && a.fixed_versions.length > 0) err(`${where}: fixed_versions non-empty but fixed_version null`)
    }

    if (!SEVERITIES.includes(a.severity)) err(`${where}: invalid severity`)
    if (a.cvss !== null) {
      if (typeof a.cvss !== 'object' || Array.isArray(a.cvss)) err(`${where}: cvss must be object or null`)
      else {
        if (a.severity === 'unscored') err(`${where}: severity is unscored but cvss is non-null`)
        if (typeof a.cvss.vector !== 'string' || !a.cvss.vector.startsWith('CVSS:')) err(`${where}: cvss.vector invalid`)
        if (typeof a.cvss.version !== 'string' || !a.cvss.version) err(`${where}: cvss.version required`)
        if (typeof a.cvss.source !== 'string' || !a.cvss.source) err(`${where}: cvss.source required`)
        if (a.cvss.score !== null && (typeof a.cvss.score !== 'number' || a.cvss.score < 0 || a.cvss.score > 10)) {
          err(`${where}: cvss.score must be 0..10 or null`)
        }
      }
    } else if (a.severity !== 'unscored') {
      err(`${where}: scored severity requires cvss object`)
    }
    if (!Array.isArray(a.cwe) || a.cwe.some((c) => typeof c !== 'string' || !CWE_RE.test(c))) {
      err(`${where}: cwe must be an array of CWE ids`)
    }

    if (!Array.isArray(a.sources) || a.sources.length === 0) err(`${where}: sources required`)
    else {
      const urls = new Set()
      for (const s of a.sources) {
        if (!s || typeof s !== 'object') {
          err(`${where}: invalid source`)
          continue
        }
        if (typeof s.type !== 'string' || !s.type) err(`${where}: source.type required`)
        if (typeof s.url !== 'string' || !/^https:\/\/[^\s]+$/.test(s.url)) err(`${where}: source URL must be https: ${JSON.stringify(s.url)}`)
        if (URL_BLOCKLIST.test(s.url)) err(`${where}: source URL looks like a placeholder: ${s.url}`)
        if (s.label !== undefined && typeof s.label !== 'string') err(`${where}: source.label must be string`)
        if (urls.has(s.url)) err(`${where}: duplicate source URL ${s.url}`)
        urls.add(s.url)
      }
    }

    if (typeof a.discovered_date !== 'string' || !DATE_RE.test(a.discovered_date)) err(`${where}: discovered_date must be YYYY-MM-DD`)
    else {
      const d = new Date(`${a.discovered_date}T00:00:00Z`)
      if (Number.isNaN(d.getTime())) err(`${where}: invalid discovered_date`)
      if (feed.snapshot_date && a.discovered_date > feed.snapshot_date) err(`${where}: discovered_date is after snapshot_date`)
    }
    if (!VERIFICATION_STATUSES.includes(a.verification_status)) err(`${where}: invalid verification_status`)
    if (typeof a.verification_notes !== 'string' || !a.verification_notes) err(`${where}: verification_notes required`)
    if (!DISCLOSURE_STATUSES.includes(a.disclosure_status)) err(`${where}: invalid disclosure_status`)
    if (typeof a.disclosure_notes !== 'string' || !a.disclosure_notes) err(`${where}: disclosure_notes required`)
    if (!VENDOR_RESPONSES.includes(a.vendor_response)) err(`${where}: invalid vendor_response`)
    if (typeof a.recall_advice !== 'string' || a.recall_advice.length < 20) err(`${where}: recall_advice required`)
    if (a.replacement !== null && typeof a.replacement !== 'string') err(`${where}: replacement must be string or null`)
    if (typeof a.yank_available !== 'boolean') err(`${where}: yank_available must be boolean`)
    if (a.related_ids !== undefined && (!Array.isArray(a.related_ids) || a.related_ids.some((x) => typeof x !== 'string'))) {
      err(`${where}: related_ids must be an array of strings`)
    }
    if (a.dsh_exposure !== undefined) {
      const e = a.dsh_exposure
      if (!e || typeof e !== 'object') err(`${where}: dsh_exposure must be an object`)
      else {
        if (e.pinned_version !== null && e.pinned_version !== undefined && typeof e.pinned_version !== 'string') err(`${where}: dsh_exposure.pinned_version must be string or null`)
        if (!Array.isArray(e.reported_versions)) err(`${where}: dsh_exposure.reported_versions must be array`)
        for (const key of ['verified_versions', 'verified_fixed_versions']) {
          if (e[key] !== undefined && (!Array.isArray(e[key]) || e[key].some((x) => typeof x !== 'string'))) {
            err(`${where}: dsh_exposure.${key} must be an array of strings`)
          }
        }
        if (typeof e.status !== 'string' || !e.status) err(`${where}: dsh_exposure.status required`)
        if (!Array.isArray(e.sources)) err(`${where}: dsh_exposure.sources must be array`)
      }
    }
    if (typeof a.verification_notes === 'string' && /(?:^|\b)(?:is|are)\s+(?:safe|secure)\b/i.test(`${a.summary} ${a.recall_advice} ${a.verification_notes}`)) {
      err(`${where}: advisory text must not conclude that a package is safe/secure`)
    }
    if (a.verification_status === 'authoritative-nvd' && !a.sources.some((s) => s.url.includes('nvd.nist.gov'))) {
      err(`${where}: authoritative-nvd entry must cite nvd.nist.gov`)
    }
    if (a.verification_status === 'authoritative-ghsa' && !a.sources.some((s) => s.url.includes('github.com/advisories/') || s.url.includes('osv.dev/vulnerability/'))) {
      err(`${where}: authoritative-ghsa entry must cite GHSA/OSV`)
    }
  }

  // Coverage counts must match the advisories array.
  if (feed.coverage && typeof feed.coverage === 'object') {
    const c = feed.coverage
    if (c.total_advisories !== feed.advisories.length) err(`coverage.total_advisories=${c.total_advisories} != ${feed.advisories.length}`)
    const expected = {
      plugin_level_entries: feed.advisories.filter((a) => a.plugin_level).length,
      plugin_specific_entries: feed.advisories.filter((a) => a.scope === 'plugin').length,
    }
    for (const [k, v] of Object.entries(expected)) {
      if (c[k] !== v) err(`coverage.${k}=${c[k]} != ${v}`)
    }
    for (const [dim, key] of [
      ['by_scope', 'scope'],
      ['by_kind', 'kind'],
      ['by_severity', 'severity'],
    ]) {
      if (!c[dim] || typeof c[dim] !== 'object') {
        err(`coverage.${dim} required`)
        continue
      }
      const actual = {}
      for (const a of feed.advisories) actual[a[key]] = (actual[a[key]] || 0) + 1
      for (const k of Object.keys(actual)) {
        if (c[dim][k] !== actual[k]) err(`coverage.${dim}.${k}=${c[dim][k]} != ${actual[k]}`)
      }
      for (const k of Object.keys(c[dim])) {
        if (!actual[k]) err(`coverage.${dim}.${k} present but no advisories have that ${key}`)
      }
    }
  } else {
    err('coverage required')
  }

  if (!feed.disclosure_process || typeof feed.disclosure_process !== 'object') err('disclosure_process required')
  if (feed.release_review !== undefined) {
    if (!feed.release_review || typeof feed.release_review !== 'object' || Array.isArray(feed.release_review)) {
      err('release_review must be an object')
    } else {
      if (!Array.isArray(feed.release_review.reviewed_releases) || feed.release_review.reviewed_releases.length === 0) {
        err('release_review.reviewed_releases must be a non-empty array')
      }
      if (feed.release_review.reviewed_releases) {
        for (const r of feed.release_review.reviewed_releases) {
          if (!r || typeof r.tag !== 'string' || !r.tag) err('release_review entry requires tag')
          if (r && r.new_plugin_specific_cves !== undefined && r.new_plugin_specific_cves !== 0) {
            err(`release_review ${r.tag}: new_plugin_specific_cves must be 0 in this snapshot`)
          }
        }
      }
    }
  }
  if (!Array.isArray(feed.key_findings) || feed.key_findings.length === 0) err('key_findings required')
  if (!Array.isArray(feed.sources_used) || feed.sources_used.length === 0) err('sources_used required')
  if (!Array.isArray(feed.limitations) || feed.limitations.length === 0) err('limitations required')

  return errors
}
