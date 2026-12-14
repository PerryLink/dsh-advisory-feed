import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ROOT, loadJson } from './helpers.mjs'

const readme = readFileSync(join(ROOT, 'README.md'), 'utf8')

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
  ]
  for (const phrase of required) assert.ok(readme.includes(phrase), `README missing required phrase: ${phrase}`)
  assert.match(readme, /没有找到任何第三方 DSH 插件专属的 CVE/)
  assert.match(readme, /不包含未修复 exploit 代码、PoC 步骤或复现脚本/)
  assert.match(readme, /T0 私密通知/)
  assert.match(readme, /第 7 天/)
  assert.match(readme, /第 90 天/)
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
    'raw/metadata.json',
    'schema/advisory-feed.schema.json',
    'reports/advisories-2026-12-14.md',
  ]
  for (const f of expectedFiles) assert.ok(existsSync(join(ROOT, f)), `missing deliverable file: ${f}`)
  assert.ok(readdirSync(join(ROOT, 'tests')).filter((f) => f.endsWith('.test.mjs')).length >= 6)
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
