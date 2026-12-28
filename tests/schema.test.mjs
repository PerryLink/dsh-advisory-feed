import test from 'node:test'
import assert from 'node:assert/strict'
import { loadJson } from './helpers.mjs'
import { validateFeed } from '../lib/validate.mjs'

const feed = loadJson('advisories.json')
const schema = loadJson('schema/advisory-feed.schema.json')
const rawMeta = loadJson('raw/metadata.json')

test('advisories.json passes the rule-based validator', () => {
  assert.deepEqual(validateFeed(feed), [])
})

test('feed metadata and snapshot counts are internally consistent', () => {
  assert.equal(feed.schema_version, '0.1.0')
  assert.equal(feed.feed_id, 'dsh-advisory-feed')
  assert.equal(feed.snapshot_date, rawMeta.fetched_date)
  assert.equal(feed.generated_at, rawMeta.fetched_at)
  assert.match(feed.disclaimer, /not a security certification/i)
  assert.match(feed.disclaimer, /not evidence that a package or version is safe/i)
  assert.match(feed.scope_note, /plugin_level: false/)
  assert.ok(feed.advisories.length >= 10)

  const c = feed.coverage
  assert.equal(c.total_advisories, feed.advisories.length)
  assert.equal(c.total_advisories, 37)
  assert.deepEqual(c.by_scope, {
    plugin_runtime: 1,
    plugin_ecosystem: 1,
    bundled_package: 3,
    host: 16,
    dependency: 14,
    runtime_dependency: 2,
  })
  assert.deepEqual(c.by_severity, { critical: 3, high: 14, medium: 13, low: 3, unscored: 4 })
  assert.equal(c.plugin_level_entries, 2)
  assert.equal(c.plugin_mechanism_entries, 2)
  assert.equal(c.plugin_specific_entries, 0)
  assert.equal(c.nvd_dsh_cves_observed, 15)
  assert.equal(c.nvd_dsh_cves_in_feed, 15)
  assert.equal(c.nvd_runtime_cves_in_feed, 2)
  assert.equal(c.dependency_advisories, 14)
  assert.equal(c.discussion_reports, 6)
  assert.deepEqual(c.ghsa_reviewed_for_dsh_package, ['GHSA-8m2g-8cgm-3vcp'])
  assert.equal(c.osv_plugin_coverage.community_packages_checked, 23)
  assert.equal(c.osv_plugin_coverage.community_packages_with_advisories, 0)
  assert.equal(c.osv_plugin_coverage.official_packages_checked, 9)
  assert.equal(c.osv_plugin_coverage.official_packages_with_advisories, 1)
  assert.equal(c.release_review.releases_reviewed, 1)
  assert.equal(c.release_review.repo_security_advisories_published, 0)
  assert.equal(c.release_review.new_plugin_specific_cves, 0)
  assert.equal(c.release_review.lockfile_exposed_dependency_advisories, 8)
  assert.equal(c.release_review.lockfile_not_matched_dependency_advisories, 6)
  assert.equal(c.release_review.runtime_desktop_tags_checked, 44)
})

test('snapshot contains all 15 DSH NVD CVEs and the embedded Node/Electron runtime CVEs', () => {
  const dshCves = [
    'CVE-2026-82533',
    'CVE-2026-82033',
    'CVE-2026-95182',
    'CVE-2026-95183',
    'CVE-2026-101078',
    'CVE-2026-101102',
    'CVE-2026-101131',
    'CVE-2026-101132',
    'CVE-2026-108788',
    'CVE-2026-108789',
    'CVE-2026-116367',
    'CVE-2026-116368',
    'CVE-2026-142226',
    'CVE-2026-150619',
    'CVE-2026-155214',
  ]
  for (const id of [...dshCves, 'CVE-2026-111497', 'CVE-2026-115570']) {
    const a = feed.advisories.find((x) => x.id === id)
    assert.ok(a, `missing ${id}`)
    assert.equal(a.verification_status, 'authoritative-nvd')
    assert.ok(a.sources.some((s) => s.url === `https://nvd.nist.gov/vuln/detail/${id}`), `${id}: missing NVD source`)
    assert.ok(a.sources.some((s) => s.type === 'ghsa'), `${id}: expected mirrored GHSA source`)
  }
  const runtime = feed.advisories.find((x) => x.id === 'CVE-2026-111497')
  assert.equal(runtime.scope, 'runtime_dependency')
  assert.equal(runtime.kind, 'runtime-advisory')
  assert.equal(runtime.fixed_version, '24.22.1')
  assert.deepEqual(runtime.fixed_versions, ['22.23.4', '24.22.1', '26.12.1'])
  assert.equal(runtime.plugin_level, false)
  const electron = feed.advisories.find((x) => x.id === 'CVE-2026-115570')
  assert.equal(electron.scope, 'runtime_dependency')
  assert.equal(electron.kind, 'runtime-advisory')
  assert.equal(electron.verification_status, 'authoritative-nvd')
  assert.equal(electron.severity, 'high')
  assert.equal(electron.fixed_version, '44.9.1')
  assert.deepEqual(electron.fixed_versions, ['42.11.16', '43.8.1', '44.9.1', '45.0.0-beta.6'])
  assert.equal(electron.plugin_level, false)
  assert.ok(electron.aliases.includes('GHSA-jr5w-w6x2-84p9'))
  assert.equal(electron.dsh_exposure.verified_versions.length, 31)
  assert.equal(electron.dsh_exposure.verified_versions[0], '0.1.5-alpha.1')
  assert.equal(electron.dsh_exposure.verified_versions.at(-1), '0.2.3-alpha.1')
  assert.equal(electron.dsh_exposure.verified_fixed_versions[0], '0.2.3-alpha.2')
  assert.equal(electron.dsh_exposure.verified_fixed_versions.at(-1), '0.4.0-rc.1')
  assert.ok(runtime.dsh_exposure.verified_fixed_versions.includes('0.3.0-rc.3'))
})

test('plugin-level entries are explicitly marked and no third-party plugin CVE is claimed', () => {
  const pluginLevel = feed.advisories.filter((a) => a.plugin_level)
  assert.deepEqual(pluginLevel.map((a) => a.id).sort(), ['DSH-DISC-587', 'DSH-DISC-9977'])
  assert.deepEqual(pluginLevel.map((a) => a.scope).sort(), ['plugin_ecosystem', 'plugin_runtime'])
  assert.equal(feed.advisories.filter((a) => a.scope === 'plugin').length, 0)
  for (const a of feed.advisories) {
    if (a.scope === 'host' || a.scope === 'bundled_package' || a.scope === 'dependency' || a.scope === 'runtime_dependency') {
      assert.equal(a.plugin_level, false, `${a.id} must be marked non-plugin-level`)
    }
  }
  const cve2026 = feed.advisories.find((x) => x.id === 'CVE-2026-82533')
  assert.equal(cve2026.scope, 'bundled_package')
  assert.equal(cve2026.plugin_level, false)
  assert.equal(cve2026.fixed_version, '0.1.2-alpha.1')
  assert.ok(cve2026.aliases.includes('GHSA-8m2g-8cgm-3vcp'))
  const cve82033 = feed.advisories.find((x) => x.id === 'CVE-2026-82033')
  assert.equal(cve82033.fixed_version, '0.1.2-alpha.2')
  const sdk = feed.advisories.find((x) => x.id === 'GHSA-22jm-h49p-29qw')
  assert.ok(sdk)
  assert.equal(sdk.scope, 'dependency')
  assert.equal(sdk.plugin_level, false)
  assert.equal(sdk.fixed_version, '1.32.0')
  assert.deepEqual(sdk.affected_ranges, [{ introduced: '1.24.0', fixed: '1.32.0' }])
  assert.deepEqual(sdk.dsh_exposure.verified_versions, ['0.3.0-rc.3'])
  for (const id of ['CVE-2026-95182', 'CVE-2026-95183']) {
    const a = feed.advisories.find((x) => x.id === id)
    assert.equal(a.version_matching, 'commit-only')
    assert.deepEqual(a.affected_ranges, [])
    assert.equal(a.fixed_version, null)
  }
})

test('recall, replacement and no-yank fields are populated for every entry', () => {
  for (const a of feed.advisories) {
    assert.equal(a.yank_available, false, `${a.id}: yank_available must be false`)
    assert.equal(a.replacement, null, `${a.id}: replacement`)
    assert.ok(a.recall_advice.length >= 40, `${a.id}: recall_advice too short`)
    assert.ok(a.sources.length >= 1, `${a.id}: sources required`)
    assert.ok(a.sources.every((s) => s.url.startsWith('https://')), `${a.id}: https sources only`)
    assert.ok(a.discovered_date <= feed.snapshot_date, `${a.id}: discovered after snapshot`)
    assert.ok(a.verification_notes.length > 20, `${a.id}: verification notes`)
    assert.ok(a.disclosure_notes.length > 20, `${a.id}: disclosure notes`)
  }
})

test('advisory text contains no PoC code blocks or safety conclusions', () => {
  const banned = [/```/, /\/bin\/sh/, /child_process/, /require\(['"]node:/, /\b(?:is|are)\s+(?:safe|secure)\b/i]
  for (const a of feed.advisories) {
    const text = [a.title, a.summary, a.recall_advice, a.notes, a.verification_notes, a.disclosure_notes].join('\n')
    for (const re of banned) assert.doesNotMatch(text, re, `${a.id}: matched banned pattern ${re}`)
    for (const s of a.sources) {
      assert.doesNotMatch(s.url, /gist\.github\.com|\/poc(?:\/|$)|\/poc\b|exploit-db/i, `${a.id}: PoC/exploit link must not be surfaced: ${s.url}`)
    }
  }
  assert.match(feed.methodology.no_exploit_material, /omit PoC code/i)
  assert.match(feed.methodology.no_safety_conclusion, /never concludes.*safe/i)
})

test('machine-readable schema required fields match the generated feed', () => {
  for (const key of schema.required) assert.ok(key in feed, `feed missing schema-required key ${key}`)
  const requiredAdvisory = schema.$defs.advisory.required
  for (const a of feed.advisories) {
    for (const key of requiredAdvisory) assert.ok(key in a, `${a.id}: missing schema-required key ${key}`)
  }
  assert.equal(schema.properties.advisories.minItems, 5)
  assert.deepEqual(schema.$defs.advisory.properties.severity.enum, ['critical', 'high', 'medium', 'low', 'unscored'])
  assert.ok(schema.properties.release_review, 'schema must describe release_review')
  assert.ok(schema.$defs.advisory.properties.dsh_exposure.properties.verified_versions)
  assert.ok(schema.$defs.advisory.properties.dsh_exposure.properties.verified_fixed_versions)
})

test('validator rejects broken feeds (negative cases)', () => {
  const mutate = (fn) => {
    const copy = structuredClone(feed)
    fn(copy)
    return validateFeed(copy)
  }
  assert.ok(mutate((f) => { f.advisories[0].sources = [] }).some((e) => e.includes('sources required')))
  assert.ok(mutate((f) => { f.advisories[0].sources[0].url = 'http://example.com/x' }).some((e) => e.includes('https')))
  assert.ok(mutate((f) => { f.advisories[0].summary = 'This package is safe to install.' }).some((e) => e.includes('safe/secure')))
  assert.ok(mutate((f) => { f.coverage.total_advisories = 1 }).some((e) => e.includes('coverage.total_advisories')))
  assert.ok(mutate((f) => { f.advisories[0].plugin_level = !f.advisories[0].plugin_level }).some((e) => e.includes('plugin_level')))
  assert.ok(mutate((f) => { f.advisories[0].fixed_version = '9.9.9' }).some((e) => e.includes('fixed_versions must include')))
  assert.ok(mutate((f) => { f.advisories[0].recall_advice = '' }).some((e) => e.includes('recall_advice')))
  assert.ok(mutate((f) => { f.advisories[0].severity = 'severe' }).some((e) => e.includes('invalid severity')))
  assert.ok(mutate((f) => { f.advisories[0].dsh_exposure = { reported_versions: [], verified_versions: 'nope', status: 'x', sources: [] } }).some((e) => e.includes('verified_versions')))
  assert.ok(mutate((f) => { f.release_review = { reviewed_releases: [] } }).some((e) => e.includes('release_review.reviewed_releases')))
  assert.ok(mutate((f) => { f.release_review.reviewed_releases[0].new_plugin_specific_cves = 1 }).some((e) => e.includes('new_plugin_specific_cves')))
  assert.ok(
    mutate((f) => {
      const a = f.advisories.find((x) => x.id === 'CVE-2026-82533')
      a.sources = a.sources.filter((s) => !s.url.includes('nvd.nist.gov'))
    }).some((e) => e.includes('authoritative-nvd entry must cite nvd.nist.gov')),
  )
})
