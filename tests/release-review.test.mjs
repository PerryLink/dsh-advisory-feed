import test from 'node:test'
import assert from 'node:assert/strict'
import { loadJson } from './helpers.mjs'

const feed = loadJson('advisories.json')
const raw = loadJson('raw/releases.json')
const rawNvd = loadJson('raw/nvd.json')
const rawGhsa = loadJson('raw/ghsa.json')

const REVIEW_TAG = 'dsh-v0.3.0-rc.3'

test('raw release review captures DSH v0.3.0-rc.3 release, advisories and lockfile evidence', () => {
  const rev = raw.reviewed[REVIEW_TAG]
  assert.ok(rev, 'reviewed release missing')
  assert.equal(rev.package_json.version, '0.3.0-rc.3')
  assert.equal(rev.tag_commit, '181d6850adc0aee018af2e4d66def7f42f23e3be')
  assert.equal(rev.published_at, '2026-12-16T08:22:41Z')
  assert.match(rev.release_body, /Enabled the Computer Use \(CUA\) plugin by default/)
  assert.equal(raw.repo_security_advisories.status, 200)
  assert.equal(raw.repo_security_advisories.count, 0)
  assert.deepEqual(raw.repo_security_advisories.items, [])

  const lock = rev.lockfile
  assert.equal(lock.path, 'pnpm-lock.yaml')
  assert.equal(lock.size, 1493529)
  assert.equal(lock.sha256, 'e2566702685d96e83685703a4f8e2fc0c28c812199432428169f238a97335f62')
  assert.deepEqual(lock.tracked_packages, {
    undici: ['6.29.1', '7.30.2', '8.12.4'],
    zod: ['4.6.6'],
    tar: ['7.5.22'],
    sharp: ['0.35.5'],
    fflate: ['0.8.2', '0.8.3'],
    '@modelcontextprotocol/client': ['2.2.0'],
    '@modelcontextprotocol/server': ['2.2.0'],
    '@modelcontextprotocol/sdk': ['1.31.0'],
  })
  assert.deepEqual(lock.electron_versions, ['44.11.5'])
  assert.deepEqual(lock.osv['@modelcontextprotocol/sdk@1.31.0'].ids.sort(), [
    'GHSA-22jm-h49p-29qw',
    'GHSA-46jr-4wx8-v453',
    'GHSA-6prh-2h8m-c8cw',
    'GHSA-rvq5-wwqv-78pq',
  ])
  assert.equal(lock.osv['tar@7.5.22'].ids.length, 23)
  assert.equal(lock.osv['electron@44.11.5'], undefined) // electron is not a tracked dependency package in this lockfile object
})

test('runtime matrix maps DSH Desktop tags to Electron and bundled Node versions', () => {
  const matrix = raw.runtime_matrix
  assert.equal(matrix.tag_min, '0.1.5-alpha.1')
  assert.equal(matrix.tags.length, 44)
  assert.deepEqual(matrix.errors, [])
  for (const [version, data] of Object.entries({
    '44.0.0': '24.18.1',
    '44.7.0': '24.21.0',
    '44.11.5': '24.22.3',
  })) {
    assert.equal(matrix.electron_versions[version].node, data)
  }
  const byTag = Object.fromEntries(matrix.tags.map((t) => [t.tag, t]))
  assert.equal(byTag['dsh-v0.1.5-alpha.1'].electron_specifier, '^44.0.0')
  assert.equal(byTag['dsh-v0.1.5-alpha.1'].electron_version, '44.0.0')
  assert.equal(byTag['dsh-v0.1.5-alpha.1'].node_version, '24.18.1')
  assert.equal(byTag['dsh-v0.1.5-alpha.1'].electron_source, 'package.json specifier')
  assert.equal(byTag['dsh-v0.2.2-rc.5'].electron_source, 'lockfile')
  assert.equal(byTag['dsh-v0.2.2-rc.5'].electron_version, '44.7.0')
  assert.equal(byTag['dsh-v0.2.2-rc.5'].node_version, '24.21.0')
  assert.match(byTag['dsh-v0.2.2-rc.5'].lockfile_url, /dsh-v0\.2\.2-rc\.5\/pnpm-lock\.yaml$/)
  assert.equal(byTag['dsh-v0.2.3-alpha.2'].electron_source, 'lockfile')
  assert.equal(byTag['dsh-v0.2.3-alpha.2'].electron_version, '44.11.5')
  assert.equal(byTag['dsh-v0.2.3-alpha.2'].node_version, '24.22.3')
  assert.equal(byTag['dsh-v0.3.0-rc.3'].electron_source, 'lockfile')
  assert.equal(byTag['dsh-v0.3.0-rc.3'].electron_version, '44.11.5')
  assert.equal(byTag['dsh-v0.3.0-rc.3'].node_version, '24.22.3')
  assert.deepEqual(
    matrix.tags.filter((t) => t.electron_version === '44.11.5').map((t) => t.dsh_version),
    ['0.2.3-alpha.2', '0.2.3-alpha.3', '0.2.3-alpha.4', '0.3.0-alpha.1', '0.3.0-rc.1', '0.3.0-rc.2', '0.3.0-rc.3', '0.3.0-rc.4', '0.3.0-rc.5', '0.4.0-alpha.1', '0.4.0-alpha.2', '0.4.0-alpha.3', '0.4.0-rc.1'],
  )
})

test('feed release_review exposes lockfile matches and runtime verification without claiming safety', () => {
  const rr = feed.release_review
  assert.equal(feed.coverage.release_review.releases_reviewed, 1)
  assert.equal(rr.reviewed_releases.length, 1)
  const rev = rr.reviewed_releases[0]
  assert.equal(rev.tag, REVIEW_TAG)
  assert.equal(rev.repo_security_advisories.count, 0)
  assert.equal(rev.new_plugin_specific_cves, 0)
  assert.equal(rev.new_advisories_for_release, 0)
  assert.equal(rev.lockfile.sha256, raw.reviewed[REVIEW_TAG].lockfile.sha256)
  assert.equal(rev.lockfile.seeded_exposure.exposed.length, 8)
  assert.equal(rev.lockfile.seeded_exposure.not_matched.length, 6)
  const exposed = Object.fromEntries(rev.lockfile.seeded_exposure.exposed.map((x) => [x.advisory_id, x]))
  assert.deepEqual(
    exposed['GHSA-6prh-2h8m-c8cw'].matches.map((m) => `${m.package}@${m.version}`).sort(),
    ['@modelcontextprotocol/client@2.2.0', '@modelcontextprotocol/sdk@1.31.0'],
  )
  assert.deepEqual(exposed['GHSA-22jm-h49p-29qw'].matches.map((m) => `${m.package}@${m.version}`), ['@modelcontextprotocol/sdk@1.31.0'])
  assert.deepEqual(exposed['GHSA-px8p-9vwx-vf98'].matches.map((m) => `${m.package}@${m.version}`), ['fflate@0.8.2'])
  assert.ok(!rev.lockfile.seeded_exposure.not_matched.some((x) => x.advisory_id === 'GHSA-22jm-h49p-29qw'))
  assert.match(rr.policy, /does not conclude that a release is safe/)
  assert.doesNotMatch(rev.conclusion, /\bis safe\b/i)
  assert.match(rev.conclusion, /No new plugin-specific or host CVE\/GHSA\/OSV advisory was found/)
  assert.match(rev.release_notes_review, /No CVE, GHSA, vulnerability fix or exploit detail is named/)
  assert.equal(rev.runtime_verification['CVE-2026-115570'].affected_dsh_versions.length, 31)
  assert.equal(rev.runtime_verification['CVE-2026-115570'].fixed_dsh_versions.length, 13)
  assert.equal(rev.runtime_verification['CVE-2026-111497'].affected_dsh_versions.at(-1), '0.2.3-alpha.1')
  assert.equal(rev.runtime_verification['CVE-2026-111497'].fixed_dsh_versions[0], '0.2.3-alpha.2')
  assert.equal(rr.runtime_matrix.desktop_tags_checked, 44)
  assert.match(rr.runtime_matrix.note, /Shipped DSH Desktop binaries were not inspected/)
})

test('new runtime and dependency entries are grounded in raw NVD/GHSA/OSV data', () => {
  const electron = feed.advisories.find((a) => a.id === 'CVE-2026-115570')
  assert.ok(rawNvd.cves['CVE-2026-115570'])
  assert.equal(rawNvd.cves['CVE-2026-115570'].published.slice(0, 10), electron.discovered_date)
  assert.equal(rawGhsa.advisories['GHSA-jr5w-w6x2-84p9'].cve_id, 'CVE-2026-115570')
  assert.equal(rawGhsa.advisories['GHSA-jr5w-w6x2-84p9'].severity, electron.severity)
  assert.ok(electron.sources.some((s) => s.url === 'https://nvd.nist.gov/vuln/detail/CVE-2026-115570'))
  assert.ok(electron.sources.some((s) => s.url === 'https://github.com/advisories/GHSA-jr5w-w6x2-84p9'))
  assert.ok(electron.sources.some((s) => s.url === 'https://osv.dev/vulnerability/GHSA-jr5w-w6x2-84p9'))

  const sdk = feed.advisories.find((a) => a.id === 'GHSA-22jm-h49p-29qw')
  assert.equal(rawGhsa.advisories['GHSA-22jm-h49p-29qw'].cve_id, 'CVE-2026-111767')
  assert.equal(sdk.severity, 'high')
  assert.deepEqual(sdk.dsh_exposure.verified_fixed_versions, undefined)
  assert.deepEqual(sdk.dsh_exposure.verified_versions, ['0.3.0-rc.3'])
  assert.ok(sdk.sources.some((s) => s.url === 'https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.3/pnpm-lock.yaml'))

  // Plugin-specific CVE count remains zero; all new entries are non-plugin-level.
  assert.equal(feed.advisories.filter((a) => a.scope === 'plugin').length, 0)
  for (const id of ['CVE-2026-115570', 'GHSA-22jm-h49p-29qw', 'DSH-DISC-15079']) {
    const a = feed.advisories.find((x) => x.id === id)
    assert.ok(a, `missing ${id}`)
    assert.equal(a.plugin_level, false, `${id} must not be plugin-level`)
  }
  assert.ok(feed.key_findings.some((k) => k.includes('0.3.0-rc.3') && k.includes('No new plugin-specific CVE')))
})
