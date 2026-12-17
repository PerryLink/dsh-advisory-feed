import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ROOT, loadJson } from './helpers.mjs'
import { compareVersions, parseGhsaRangeString } from '../lib/semver.mjs'

const feed = loadJson('advisories.json')
const raw = {
  nvd: loadJson('raw/nvd.json'),
  ghsa: loadJson('raw/ghsa.json'),
  osv: loadJson('raw/osv.json'),
  osvCoverage: loadJson('raw/osv-coverage.json'),
  discussions: loadJson('raw/discussions.json'),
  releases: loadJson('raw/releases.json'),
  metadata: loadJson('raw/metadata.json'),
}

const rawText = ['nvd.json', 'ghsa.json', 'osv.json', 'osv-coverage.json', 'discussions.json', 'releases.json', 'metadata.json']
  .map((f) => readFileSync(join(ROOT, 'raw', f), 'utf8'))
  .join('\n')

const nvdPrimary = (cve) => {
  const m = cve.metrics || {}
  return m.cvssMetricV31?.[0] || m.cvssMetricV40?.[0]
}

test('raw NVD snapshot covers all DSH CVEs and the feed reproduces raw facts', () => {
  const qByName = Object.fromEntries(raw.nvd.queries.map((q) => [q.name, q]))
  assert.equal(qByName['deepseek-harness'].total_results, 7)
  assert.equal(qByName['deepseek-harness'].matched_dsh_ids.length, 7)
  assert.equal(qByName['deepseek harness'].total_results, 7)
  assert.equal(qByName['deepseek'].total_results, 36)
  assert.equal(qByName['deepseek'].matched_dsh_ids.length, 14)

  const dshIds = [...new Set(raw.nvd.queries.flatMap((q) => q.matched_dsh_ids))].sort()
  assert.equal(dshIds.length, 14)
  assert.equal(raw.nvd.cves['CVE-2026-111497'].id, 'CVE-2026-111497')
  assert.equal(raw.nvd.cves['CVE-2026-115570'].id, 'CVE-2026-115570')
  assert.deepEqual(raw.nvd.direct.map((d) => d.id).sort(), ['CVE-2026-111497', 'CVE-2026-115570'])
  assert.equal(Object.keys(raw.nvd.cves).length, 16)

  const nvdEntries = feed.advisories.filter((a) => a.provenance?.nvd)
  assert.deepEqual(nvdEntries.map((a) => a.id).sort(), Object.keys(raw.nvd.cves).sort())

  for (const a of nvdEntries) {
    const cve = raw.nvd.cves[a.id]
    assert.ok(cve, `raw NVD missing ${a.id}`)
    assert.equal(a.discovered_date, cve.published.slice(0, 10), `${a.id}: discovered_date`)
    const primary = nvdPrimary(cve)
    assert.equal(a.severity, primary.cvssData.baseSeverity.toLowerCase(), `${a.id}: severity`)
    assert.equal(a.cvss.score, primary.cvssData.baseScore, `${a.id}: CVSS score`)
    assert.equal(a.cvss.vector, primary.cvssData.vectorString, `${a.id}: CVSS vector`)
    assert.ok(a.sources.some((s) => s.url === `https://nvd.nist.gov/vuln/detail/${a.id}`), `${a.id}: NVD URL`)
    const rawCwes = [...new Set((cve.weaknesses || []).flatMap((w) => (w.description || []).map((d) => d.value)))].sort()
    assert.deepEqual([...a.cwe].sort(), rawCwes, `${a.id}: CWE`)
    const mappedGhsas = Object.entries(raw.ghsa.advisories)
      .filter(([, g]) => g.cve_id === a.id)
      .map(([id]) => id)
      .sort()
    assert.deepEqual([...a.aliases].filter((x) => x.startsWith('GHSA-')).sort(), mappedGhsas, `${a.id}: GHSA aliases`)
    for (const gid of mappedGhsas) {
      assert.ok(a.sources.some((s) => s.url === `https://github.com/advisories/${gid}`), `${a.id}: GHSA source ${gid}`)
    }
  }

  // The 14 DSH CVEs are distinct from the runtime CVE.
  const feedDsh = nvdEntries.filter((a) => dshIds.includes(a.id))
  assert.equal(feedDsh.length, 14)
  assert.equal(feedDsh.every((a) => a.plugin_level === false), true)
  const feedRuntime = nvdEntries.filter((a) => raw.nvd.direct.some((d) => d.id === a.id))
  assert.equal(feedRuntime.length, 2)
  assert.equal(feedRuntime.every((a) => a.scope === 'runtime_dependency' && a.plugin_level === false), true)
})

test('GitHub-reviewed package advisory is reproduced from raw GHSA data', () => {
  const g = raw.ghsa.advisories['GHSA-8m2g-8cgm-3vcp']
  assert.ok(g)
  assert.equal(g.cve_id, 'CVE-2026-82533')
  assert.equal(g.severity, 'critical')
  assert.equal(g.cvss.score, 9.6)
  const v = g.vulnerabilities.find((x) => x.package?.name === '@deepseek-ai/dsh-client-connection')
  assert.ok(v)
  assert.equal(v.vulnerable_version_range, '< 0.1.2-alpha.1')
  assert.equal(v.first_patched_version, '0.1.2-alpha.1')
  assert.equal(raw.ghsa.discovery.reviewed['GHSA-8m2g-8cgm-3vcp'], true)
  assert.equal(feed.coverage.ghsa_reviewed_for_dsh_package.includes('GHSA-8m2g-8cgm-3vcp'), true)

  const a = feed.advisories.find((x) => x.id === 'CVE-2026-82533')
  assert.equal(a.fixed_version, '0.1.2-alpha.1')
  assert.deepEqual(a.affected_ranges, [{ introduced: '0.0.0', fixed: '0.1.2-alpha.1' }])
  assert.ok(a.sources.some((s) => s.url === 'https://osv.dev/vulnerability/GHSA-8m2g-8cgm-3vcp'))
})

test('dependency GHSA entries reproduce raw GHSA ranges, fixes, severity and dates', () => {
  const depEntries = feed.advisories.filter((a) => a.kind === 'dependency-advisory')
  assert.equal(depEntries.length, 14)
  for (const a of depEntries) {
    const g = raw.ghsa.advisories[a.id]
    assert.ok(g, `raw GHSA missing ${a.id}`)
    assert.equal(a.severity, g.severity.toLowerCase(), `${a.id}: severity`)
    assert.equal(a.discovered_date, g.published_at.slice(0, 10), `${a.id}: discovered_date`)
    const primary = a.package.name
    const matching = g.vulnerabilities.filter((v) => v.package?.name === primary && v.package?.ecosystem === 'npm')
    assert.ok(matching.length > 0, `${a.id}: primary package ${primary} not in GHSA`)
    const expectedRanges = matching.map((v) => parseGhsaRangeString(v.vulnerable_version_range))
    assert.deepEqual(a.affected_ranges, expectedRanges, `${a.id}: ranges`)
    const fixes = [...new Set(matching.map((v) => v.first_patched_version).filter(Boolean))].sort((x, y) => compareVersions(x, y))
    assert.deepEqual(a.fixed_versions, fixes, `${a.id}: fixed_versions`)
    assert.ok(fixes.includes(a.fixed_version), `${a.id}: fixed_version`)
    for (const v of matching) {
      const wanted = v.first_patched_version
      if (wanted) assert.ok(a.recall_advice.length > 0)
    }
    // Every dependency advisory is present in at least one OSV pinned query.
    const inOsv = raw.osv.pinned_queries.some((q) => q.advisories[a.id])
    assert.ok(inOsv, `${a.id}: not found in raw OSV pinned queries`)
    assert.ok(a.sources.some((s) => s.url === `https://osv.dev/vulnerability/${a.id}`), `${a.id}: OSV source`)
  }

  // Specific pinned-tree counts from the 2026-12-14 OSV snapshot.
  const counts = Object.fromEntries(
    raw.osv.pinned_queries.map((q) => [`${q.package}@${q.version}`, q.returned_ids.length]),
  )
  assert.equal(counts['undici@8.11.2'], 8)
  assert.equal(counts['zod@4.4.3'], 1)
  assert.equal(counts['@modelcontextprotocol/client@2.2.0'], 1)
  assert.equal(counts['fflate@0.8.2'], 1)
  assert.equal(counts['@modelcontextprotocol/server@2.2.0'], 3)
  assert.equal(counts['tar@7.5.24'], 22)
  assert.equal(counts['sharp@0.35.3'], 2)
  assert.equal(counts['undici@8.12.4'], 0)
  assert.equal(counts['zod@4.6.6'], 0)
  assert.equal(counts['electron@44.7.0'], 1)
  assert.equal(counts['electron@44.11.5'], 0)
  assert.equal(counts['@modelcontextprotocol/sdk@1.31.0'], 4)
  assert.equal(depEntries.filter((a) => a.package.name === 'tar').length, 2) // 2 of 22 seeded
  assert.equal(depEntries.filter((a) => a.package.name === 'undici').length, 3) // 3 of 8 seeded
  assert.equal(depEntries.filter((a) => a.package.name === '@modelcontextprotocol/sdk').length, 1)
})

test('OSV discovery snapshot matches coverage in the feed', () => {
  assert.equal(Object.keys(raw.osvCoverage.community).length, 23)
  assert.equal(Object.values(raw.osvCoverage.community).flat().length, 0)
  assert.equal(Object.keys(raw.osvCoverage.official).length, 9)
  const officialHits = Object.entries(raw.osvCoverage.official).filter(([, ids]) => ids.length > 0)
  assert.deepEqual(officialHits, [['@deepseek-ai/dsh-client-connection', ['GHSA-8m2g-8cgm-3vcp']]])

  assert.equal(feed.coverage.osv_plugin_coverage.community_packages_checked, 23)
  assert.equal(feed.coverage.osv_plugin_coverage.community_packages_with_advisories, 0)
  assert.equal(feed.coverage.osv_plugin_coverage.official_packages_checked, 9)
  assert.equal(feed.coverage.osv_plugin_coverage.official_packages_with_advisories, 1)
  assert.equal(feed.coverage.raw_snapshot.osv_pinned_queries, 12)
  assert.equal(feed.coverage.raw_snapshot.ghsa_records, 30)
  assert.equal(raw.ghsa.discovery.reviewed['GHSA-8m2g-8cgm-3vcp'], true)
  assert.equal(raw.metadata.sources.find((s) => s.id === 'ghsa').discovery_queries.every((q) => q.error === null), true)
})

test('discussion-derived entries match raw metadata and raw stores no Discussion bodies', () => {
  const disc = raw.discussions.discussions
  assert.equal(Object.keys(disc).length, 19)
  assert.equal(raw.metadata.sources.find((s) => s.id === 'discussions').bodies_persisted, false)
  for (const d of Object.values(disc)) {
    for (const key of ['body', 'bodyText', 'bodyHTML', 'bodyHtml']) assert.ok(!(key in d), `raw discussion #${d.number} leaks ${key}`)
  }
  const entryIds = ['DSH-DISC-587', 'DSH-DISC-9977', 'DSH-DISC-6004', 'DSH-DISC-12376', 'DSH-DISC-14801', 'DSH-DISC-15079']
  for (const id of entryIds) {
    const a = feed.advisories.find((x) => x.id === id)
    assert.ok(a, `missing ${id}`)
    const num = id.replace('DSH-DISC-', '')
    const d = disc[num]
    assert.ok(d, `raw discussion #${num} missing`)
    assert.equal(a.discovered_date, d.created_at.slice(0, 10), `${id}: discovered_date`)
    assert.ok(a.sources.some((s) => s.url === d.url), `${id}: discussion source`)
    assert.equal(a.plugin_level, ['plugin_runtime', 'plugin_ecosystem'].includes(a.scope), `${id}: plugin_level`)
  }
  assert.equal(feed.coverage.discussion_reports, 6)

  const obs = feed.disclosure_process.observed_repo_state
  const checks = raw.discussions.repo_state.checks
  const root = checks.find((c) => c.path.endsWith('/deepseek-harness/contents/SECURITY.md'))
  const org = checks.find((c) => c.path.endsWith('/.github/contents/SECURITY.md'))
  const pvr = checks.find((c) => c.path.endsWith('/private-vulnerability-reporting'))
  assert.equal(root.result, 'absent')
  assert.equal(org.result, 'absent')
  assert.equal(pvr.result.enabled, false)
  assert.equal(obs.security_md_root, 'absent')
  assert.equal(obs.security_md_org_github, 'absent')
  assert.equal(obs.private_vulnerability_reporting_enabled, false)

  const evidenceNums = obs.evidence_discussions.map((e) => e.number)
  assert.deepEqual(evidenceNums, [1932, 4661, 5001, 6471, 8645, 12690])
  for (const e of obs.evidence_discussions) {
    assert.equal(e.url, disc[String(e.number)].url)
    assert.equal(e.title, disc[String(e.number)].title)
  }
  assert.equal(feed.disclosure_process.recall_process_evidence[0].number, 14203)
  assert.equal(feed.disclosure_process.policy.coordinated_disclosure_days, 90)
  assert.equal(feed.disclosure_process.policy.author_response_window_days, 7)
  assert.equal(feed.disclosure_process.policy.no_unfixed_exploit_details, true)
  assert.equal(feed.disclosure_process.policy.no_safety_conclusion, true)
})

test('every source URL is verifiable from the raw snapshot or a canonical source URL', () => {
  const rawGhsaIds = new Set(Object.keys(raw.ghsa.advisories))
  const rawNvdIds = new Set(Object.keys(raw.nvd.cves))
  const rawDiscussions = new Set(Object.keys(raw.discussions.discussions))
  const rawOsvIds = new Set()
  for (const q of raw.osv.pinned_queries) for (const id of Object.keys(q.advisories)) rawOsvIds.add(id)
  for (const ids of Object.values(raw.osvCoverage.community)) for (const id of ids) rawOsvIds.add(id)
  for (const ids of Object.values(raw.osvCoverage.official)) for (const id of ids) rawOsvIds.add(id)

  for (const a of feed.advisories) {
    for (const s of a.sources) {
      let ok = false
      let m
      if ((m = s.url.match(/^https:\/\/nvd\.nist\.gov\/vuln\/detail\/(CVE-\d{4}-\d+)$/))) {
        ok = rawNvdIds.has(m[1]) || rawText.includes(m[1])
      } else if ((m = s.url.match(/^https:\/\/github\.com\/advisories\/(GHSA-[a-z0-9-]+)$/))) {
        ok = rawGhsaIds.has(m[1]) || rawText.includes(m[1])
      } else if ((m = s.url.match(/^https:\/\/osv\.dev\/vulnerability\/(GHSA-[a-z0-9-]+)$/))) {
        ok = rawOsvIds.has(m[1])
      } else if ((m = s.url.match(/^https:\/\/github\.com\/deepseek-ai\/deepseek-harness\/discussions\/(\d+)$/))) {
        ok = rawDiscussions.has(m[1])
      } else {
        ok = rawText.includes(s.url)
      }
      assert.ok(ok, `${a.id}: source URL not backed by raw snapshot: ${s.url}`)
    }
  }
})

test('feed snapshot metadata matches raw metadata', () => {
  assert.equal(feed.snapshot_date, raw.metadata.fetched_date)
  assert.equal(feed.generated_at, raw.metadata.fetched_at)
  assert.equal(feed.coverage.raw_snapshot.fetched_at, raw.metadata.fetched_at)
  assert.equal(feed.coverage.raw_snapshot.snapshot_date, raw.metadata.fetched_date)
  assert.equal(feed.coverage.raw_snapshot.discussion_threads, 19)
  assert.equal(feed.coverage.raw_snapshot.nvd_queries.length, 3)
  assert.equal(feed.coverage.raw_snapshot.release_reviews, 1)
  assert.equal(feed.coverage.raw_snapshot.runtime_desktop_tags, 38)
  assert.equal(feed.coverage.discussion_search.discussion_count, raw.discussions.discovery.discussion_count)
  const ghsaDiscovery = raw.ghsa.discovery.queries
  assert.equal(feed.coverage.ghsa_advisory_database_discovery.unique_paths, Object.keys(raw.ghsa.discovery.paths).length)
  assert.equal(feed.coverage.ghsa_advisory_database_discovery.queries.length, ghsaDiscovery.length)
})
