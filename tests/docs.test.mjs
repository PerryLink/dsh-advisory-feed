import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ROOT, loadJson } from './helpers.mjs'

const readme = readFileSync(join(ROOT, 'README.md'), 'utf8')
const securityMd = readFileSync(join(ROOT, 'SECURITY.md'), 'utf8')
const disclosureMd = readFileSync(join(ROOT, 'DISCLOSURE.md'), 'utf8')
const refreshYml = readFileSync(join(ROOT, '.github', 'workflows', 'refresh.yml'), 'utf8')

test('README covers required methodology, disclosure policy and safety discipline', () => {
  const required = [
    '90 天',
    '7 天',
    '作者回应窗口',
    '不写未修复 exploit',
    '不写「安全」结论',
    '方法学',
    '召回',
    '未找到',
    'plugin_level',
    'affected_ranges',
    'NVD',
    'GitHub Security Advisories',
    'OSV',
    'Discussions',
    '00-live/_key.mjs',
    'yank_available',
    '不是安全认证',
    'refresh.yml',
    '--since',
    'SECURITY.md',
    'DISCLOSURE.md',
    'release_review',
    'verified_versions',
  ]
  for (const phrase of required) assert.ok(readme.includes(phrase), `README missing required phrase: ${phrase}`)
  assert.match(readme, /没有找到任何第三方 DSH 插件专属的 CVE/)
  assert.match(readme, /不包含未修复 exploit 代码、PoC 步骤或复现脚本/)
  assert.match(readme, /T0 私密通知/)
  assert.match(readme, /第 7 天/)
  assert.match(readme, /第 90 天/)
  assert.match(readme, /node scripts\/diff\.mjs/)
  assert.match(readme, /release_review/)
  assert.match(readme, /0\.3\.0-rc\.3/)
})

test('README local links and referenced files exist', () => {
  const localLinks = [...readme.matchAll(/\]\(([^)]+)\)/g)]
    .map((m) => m[1])
    .filter((u) => !/^https?:\/\//.test(u) && !u.startsWith('#'))
    .map((u) => u.split('#')[0])
  assert.ok(localLinks.length > 0)
  for (const rel of localLinks) {
    assert.ok(existsSync(join(ROOT, rel)), `README link target missing: ${rel}`)
  }
  const expectedFiles = [
    'advisories.json',
    'query.mjs',
    'package.json',
    'lib/semver.mjs',
    'lib/feed.mjs',
    'lib/validate.mjs',
    'scripts/fetch.mjs',
    'scripts/build.mjs',
    'data/sources.mjs',
    'data/curation.mjs',
    'raw/nvd.json',
    'raw/ghsa.json',
    'raw/osv.json',
    'raw/osv-coverage.json',
    'raw/discussions.json',
    'raw/releases.json',
    'raw/metadata.json',
    'schema/advisory-feed.schema.json',
    'reports/advisories-2026-12-14.md',
    'reports/advisories-2026-12-15.md',
    'reports/advisories-2026-12-17.md',
    'reports/advisories-2026-12-28.md',
    'reports/changes-2026-12-15.md',
    'reports/changes-2026-12-17.md',
    'reports/changes-2026-12-28.md',
    'SECURITY.md',
    'DISCLOSURE.md',
    'scripts/diff.mjs',
    'scripts/report.mjs',
    '.github/workflows/refresh.yml',
  ]
  for (const f of expectedFiles) assert.ok(existsSync(join(ROOT, f)), `missing deliverable file: ${f}`)
  assert.ok(readdirSync(join(ROOT, 'tests')).filter((f) => f.endsWith('.test.mjs')).length >= 8)
})

test('deliverable has no hard-coded workspace absolute paths or real-user paths', () => {
  const feed = loadJson('advisories.json')
  const files = [
    'README.md',
    'advisories.json',
    'query.mjs',
    'package.json',
    'reports/advisories-2026-12-14.md',
    'scripts/fetch.mjs',
    'scripts/build.mjs',
    'data/curation.mjs',
    'data/sources.mjs',
    'raw/metadata.json',
    'raw/releases.json',
    'SECURITY.md',
    'DISCLOSURE.md',
    'reports/advisories-2026-12-15.md',
    'reports/advisories-2026-12-17.md',
    'reports/advisories-2026-12-28.md',
    'reports/changes-2026-12-15.md',
    'reports/changes-2026-12-17.md',
    'reports/changes-2026-12-28.md',
  ]
  for (const f of files) {
    const text = readFileSync(join(ROOT, f), 'utf8')
    assert.doesNotMatch(text, /\/mnt\/d\/Projects\/dsh\/deepseek-community-hub/, `${f} contains workspace absolute path`)
    assert.doesNotMatch(text, /\/home\/yy\/deepseek-harness/, `${f} contains host checkout path`)
  }
  // README's snapshot numbers should match the feed metadata.
  assert.ok(readme.includes(`共 **${feed.coverage.total_advisories} 条**`), 'README total entry count stale')
  assert.ok(readme.includes(`**插件专属 CVE 数：${feed.coverage.plugin_specific_entries}**`), 'README plugin-specific CVE count stale')
})

test('SECURITY.md and DISCLOSURE.md state scope, response window, no-exploit and no-safety-conclusion rules', () => {
  for (const [name, text] of [
    ['SECURITY.md', securityMd],
    ['DISCLOSURE.md', disclosureMd],
  ]) {
    for (const phrase of ['7 天', '90 天', '作者回应窗口', '不伪造', '不写「安全」结论']) {
      assert.ok(text.includes(phrase), `${name} missing required phrase: ${phrase}`)
    }
    assert.match(text, /不是.*官方|不代表.*官方/)
    assert.match(text, /SECURITY\.md|DISCLOSURE\.md/)
  }
  assert.match(securityMd, /Private vulnerability reporting/i)
  assert.match(securityMd, /enabled: false|未启用/)
  assert.match(disclosureMd, /不发布未修复 exploit/)
  assert.match(disclosureMd, /90 天协调披露/)
  assert.match(disclosureMd, /yank_available/)
})

test('refresh workflow is scheduled/manual, read-only and secret-free', () => {
  assert.match(refreshYml, /^on:\s*$/m)
  assert.match(refreshYml, /schedule:/)
  assert.match(refreshYml, /workflow_dispatch:/)
  assert.match(refreshYml, /permissions:\s*\n\s*contents:\s*read/)
  assert.match(refreshYml, /discussions:\s*read/)
  assert.doesNotMatch(refreshYml, /contents:\s*write|pull-requests:\s*write|issues:\s*write|packages:\s*write|id-token:\s*write/)
  assert.doesNotMatch(refreshYml, /secrets\./)
  assert.doesNotMatch(refreshYml, /npm publish|git push|create-pull-request|gh pr create|github-script/)
  assert.match(refreshYml, /GITHUB_TOKEN:\s*\$\{\{\s*github\.token\s*\}\}/)
  assert.match(refreshYml, /node scripts\/fetch\.mjs/)
  assert.match(refreshYml, /node scripts\/build\.mjs/)
  assert.match(refreshYml, /node scripts\/report\.mjs/)
  assert.match(refreshYml, /node scripts\/diff\.mjs/)
  assert.match(refreshYml, /npm test/)
  assert.match(refreshYml, /actions\/upload-artifact@(?:v4|[0-9a-f]{40})/)
  assert.match(refreshYml, /--fail-on-new/)
})
