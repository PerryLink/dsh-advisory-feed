import test from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { ROOT, loadJson, runNode } from './helpers.mjs'

const SECRET_PATTERNS = [
  new RegExp('gh' + 'p_[A-Za-z0-9]{20,}'),
  new RegExp('github_' + 'pat_[A-Za-z0-9_]{20,}'),
  new RegExp('npm' + '_[A-Za-z0-9]{20,}'),
  new RegExp('glm' + '_[A-Za-z0-9]{20,}'),
]

function walk(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue
    const p = join(dir, entry.name)
    if (entry.isDirectory()) walk(p, out)
    else if (entry.isFile()) out.push(p)
  }
  return out
}

test('no token-like values are stored anywhere in the deliverable', () => {
  const files = walk(ROOT)
  assert.ok(files.length > 10)
  for (const p of files) {
    if (statSync(p).size > 5 * 1024 * 1024) continue
    const text = readFileSync(p, 'utf8')
    for (const re of SECRET_PATTERNS) {
      assert.doesNotMatch(text, re, `secret-like string found in ${relative(ROOT, p)}`)
    }
  }
})

test('raw metadata records auth mode/source but no credential values', () => {
  const meta = loadJson('raw/metadata.json')
  assert.equal(typeof meta.credentials.github.mode, 'string')
  assert.ok(['authenticated', 'anonymous'].includes(meta.credentials.github.mode))
  assert.ok(['environment:GH_TOKEN', 'environment:GITHUB_TOKEN', 'workspace:00-live/_key.mjs', 'none'].includes(meta.credentials.github.source))
  assert.equal(typeof meta.credentials.nvd_api_key, 'boolean')
  assert.deepEqual(Object.keys(meta.credentials.github).sort(), ['mode', 'source'])
  assert.match(meta.token_policy, /never printed/i)
  assert.match(meta.token_policy, /never.*persisted|never printed, echoed, or written/i)
})

test('fetch --dry-run is offline, prints no secrets, and does not modify raw snapshots', () => {
  const before = readFileSync(join(ROOT, 'raw', 'metadata.json'), 'utf8')
  const r = runNode('scripts/fetch.mjs', ['--dry-run'])
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /\[dry-run\] DSH advisory feed fetch plan/)
  assert.match(r.stdout, /NVD keyword queries: deepseek-harness, deepseek harness, deepseek/)
  assert.match(r.stdout, /NVD direct CVEs: CVE-2026-111497, CVE-2026-115570/)
  assert.match(r.stdout, /OSV pinned queries: 12/)
  assert.match(r.stdout, /GHSA IDs: 30/)
  assert.match(r.stdout, /DSH release reviews: dsh-v0\.3\.0-rc\.2/)
  assert.match(r.stdout, /DSH runtime lockfile tags: dsh-v0\.2\.2-rc\.5/)
  assert.match(r.stdout, /no network, no credentials loaded/)
  const after = readFileSync(join(ROOT, 'raw', 'metadata.json'), 'utf8')
  assert.equal(after, before, 'dry-run must not touch raw snapshots')
  for (const re of SECRET_PATTERNS) assert.doesNotMatch(r.stdout + r.stderr, re)
})

test('fetch --help documents sources and credential handling without secrets', () => {
  const r = runNode('scripts/fetch.mjs', ['--help'])
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /Credentials:/)
  assert.match(r.stdout, /never printed or written to disk/i)
  assert.match(r.stdout, /raw output/i)
  for (const re of SECRET_PATTERNS) assert.doesNotMatch(r.stdout + r.stderr, re)
})

test('fetch script loads workspace credentials only at runtime and never persists them', () => {
  const src = readFileSync(join(ROOT, 'scripts', 'fetch.mjs'), 'utf8')
  assert.match(src, /00-live['"], ['"]_key\.mjs|00-live', '_key\.mjs/)
  assert.match(src, /never printed, echoed, or written/i)
  assert.match(src, /bodies not persisted/i)
  // No literal token value or env dump.
  for (const re of SECRET_PATTERNS) assert.doesNotMatch(src, re)
  assert.doesNotMatch(src, /console\.(log|error)\([^\n]*\b(?:token|apiKey)\b/i)
})

test('raw discussions snapshot contains metadata only (no body text)', () => {
  const d = loadJson('raw/discussions.json')
  assert.equal(d.source.includes('metadata only'), true)
  for (const thread of Object.values(d.discussions)) {
    const keys = Object.keys(thread)
    for (const k of ['body', 'bodyText', 'bodyHTML', 'bodyHtml', 'excerpt']) assert.ok(!keys.includes(k), `thread #${thread.number} contains ${k}`)
    assert.ok(thread.url.startsWith('https://github.com/deepseek-ai/deepseek-harness/discussions/'))
    assert.ok(thread.title.length > 0)
  }
  assert.equal(d.discovery.sampled.every((s) => !('bodyText' in s)), true)
})

test('raw releases snapshot stores public release/lockfile evidence without credentials or Discussion bodies', () => {
  const rel = loadJson('raw/releases.json')
  assert.equal(rel.reviewed['dsh-v0.3.0-rc.2'].package_json.version, '0.3.0-rc.2')
  assert.equal(rel.repo_security_advisories.count, 0)
  assert.ok(rel.runtime_matrix.tags.length >= 30)
  const text = JSON.stringify(rel)
  for (const k of ['bodyText', 'bodyHTML', 'bodyHtml']) assert.ok(!text.includes(k), `raw releases leaks ${k}`)
  for (const re of SECRET_PATTERNS) assert.doesNotMatch(text, re)
})
