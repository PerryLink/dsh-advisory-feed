import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ROOT, loadJson, runNode, withTempDir } from './helpers.mjs'

const feed = loadJson('advisories.json')

function makeBaseline(dir) {
  const newIds = new Set(['CVE-2026-115570', 'GHSA-22jm-h49p-29qw', 'DSH-DISC-15079'])
  const base = structuredClone(feed)
  base.snapshot_date = '2026-12-14'
  base.generated_at = '2026-12-14T15:15:50.829Z'
  base.advisories = base.advisories.filter((a) => !newIds.has(a.id))
  const changed = base.advisories.find((a) => a.id === 'CVE-2026-82533')
  changed.notes = `${changed.notes} (baseline-only note)`
  base.advisories.push({
    id: 'CVE-2099-0001',
    scope: 'host',
    plugin_level: false,
    severity: 'low',
    discovered_date: '2026-12-01',
    fixed_version: null,
    title: 'Synthetic removed entry for diff test',
    sources: [{ type: 'nvd', url: 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001' }],
  })
  base.coverage.total_advisories = base.advisories.length
  const path = join(dir, 'base.json')
  writeFileSync(path, JSON.stringify(base, null, 2))
  return path
}

test('diff detects new, changed and removed entries with --json', () => {
  withTempDir((dir) => {
    const base = makeBaseline(dir)
    const r = runNode('scripts/diff.mjs', ['--base', base, '--head', join(ROOT, 'advisories.json'), '--json'])
    assert.equal(r.status, 0, r.stderr)
    const j = JSON.parse(r.stdout)
    assert.equal(j.summary.new, 3)
    assert.equal(j.summary.changed, 1)
    assert.equal(j.summary.removed, 1)
    assert.equal(j.summary.unchanged, feed.advisories.length - 3 - 1)
    assert.deepEqual(j.new_entries.map((x) => x.id).sort(), ['CVE-2026-115570', 'DSH-DISC-15079', 'GHSA-22jm-h49p-29qw'])
    assert.equal(j.changed_entries.length, 1)
    assert.equal(j.changed_entries[0].id, 'CVE-2026-82533')
    assert.deepEqual(j.changed_entries[0].changed_fields.map((f) => f.field), ['notes'])
    assert.deepEqual(j.removed_entries.map((x) => x.id), ['CVE-2099-0001'])
    assert.ok(j.metadata_changes.some((c) => c.field === 'snapshot_date'))
    assert.ok(j.metadata_changes.some((c) => c.field === 'coverage.total_advisories'))
  })
})

test('diff --since filters new entries by discovered_date and reports exclusions', () => {
  withTempDir((dir) => {
    const base = makeBaseline(dir)
    const r = runNode('scripts/diff.mjs', ['--base', base, '--since', '2026-12-01', '--json'])
    assert.equal(r.status, 0, r.stderr)
    const j = JSON.parse(r.stdout)
    assert.equal(j.summary.new, 1)
    assert.equal(j.summary.new_total, 3)
    assert.equal(j.new_entries[0].id, 'DSH-DISC-15079')
    assert.equal(j.new_entries_excluded_by_since, 2)
  })
})

test('diff Markdown output is written with --out and contains change details', () => {
  withTempDir((dir) => {
    const base = makeBaseline(dir)
    const out = join(dir, 'nested', 'changes.md')
    const r = runNode('scripts/diff.mjs', ['--base', base, '--base-label', 'synthetic baseline', '--head', join(ROOT, 'advisories.json'), '--out', out])
    assert.equal(r.status, 0, r.stderr)
    const md = readFileSync(out, 'utf8')
    assert.match(md, /^# DSH Advisory Feed — Change Report/m)
    assert.match(md, /synthetic baseline/)
    assert.match(md, /not a safety conclusion/)
    for (const id of ['CVE-2026-115570', 'GHSA-22jm-h49p-29qw', 'DSH-DISC-15079', 'CVE-2099-0001']) assert.ok(md.includes(id), `missing ${id}`)
    assert.match(md, /Material fields that differ/)
  })
})

test('diff gates exit 1 on new/changed entries and 0 when unchanged', () => {
  withTempDir((dir) => {
    const base = makeBaseline(dir)
    assert.equal(runNode('scripts/diff.mjs', ['--base', base, '--fail-on-new']).status, 1)
    assert.equal(runNode('scripts/diff.mjs', ['--base', base, '--fail-on-changes']).status, 1)
    const same = join(dir, 'same.json')
    writeFileSync(same, JSON.stringify(feed, null, 2))
    const clean = runNode('scripts/diff.mjs', ['--base', same, '--head', join(ROOT, 'advisories.json'), '--fail-on-new', '--fail-on-changes'])
    assert.equal(clean.status, 0, clean.stderr)
    assert.match(clean.stdout, /None\./)
  })
})

test('standalone --since works without a git baseline', () => {
  withTempDir((dir) => {
    const r = runNode('scripts/diff.mjs', ['--head', join(ROOT, 'advisories.json'), '--since', '2026-12-07', '--json'], { cwd: dir })
    assert.equal(r.status, 0, r.stderr)
    const j = JSON.parse(r.stdout)
    assert.equal(j.standalone, true)
    assert.equal(j.summary.changed, 0)
    assert.equal(j.summary.removed, 0)
    assert.ok(j.new_entries.some((a) => a.id === 'DSH-DISC-15079'))
    assert.ok(j.new_entries.every((a) => a.discovered_date >= '2026-12-07'))
  })
})

test('diff --base-ref reads the baseline snapshot from git', () => {
  withTempDir((dir) => {
    const base = makeBaseline(dir)
    writeFileSync(join(dir, 'advisories.json'), readFileSync(base, 'utf8'))
    const git = (args) => spawnSync('git', args, { cwd: dir, encoding: 'utf8' })
    assert.equal(git(['init', '-q']).status, 0)
    assert.equal(git(['add', 'advisories.json']).status, 0)
    assert.equal(git(['-c', 'user.email=test@example.com', '-c', 'user.name=test', 'commit', '-q', '-m', 'baseline']).status, 0)
    const r = runNode('scripts/diff.mjs', ['--base-ref', 'HEAD', '--head', join(ROOT, 'advisories.json'), '--json'], { cwd: dir })
    assert.equal(r.status, 0, r.stderr)
    const j = JSON.parse(r.stdout)
    assert.match(j.base, /^git:HEAD:advisories\.json$/)
    assert.equal(j.summary.new, 3)
    assert.equal(j.summary.changed, 1)
    assert.equal(j.summary.removed, 1)
  })
})

test('committed 2026-12-15 change report covers the three new entries', () => {
  const md = readFileSync(join(ROOT, 'reports', 'changes-2026-12-15.md'), 'utf8')
  for (const id of ['CVE-2026-115570', 'GHSA-22jm-h49p-29qw', 'DSH-DISC-15079']) assert.ok(md.includes(id), `change report missing ${id}`)
  assert.match(md, /New entries \| 3/)
  assert.match(md, /Changed entries \| 14/)
})

test('committed 2026-12-17 change report records the rc.3 refresh without new entries', () => {
  const md = readFileSync(join(ROOT, 'reports', 'changes-2026-12-17.md'), 'utf8')
  assert.match(md, /New entries \| 0/)
  assert.match(md, /Changed entries \| 18/)
  assert.match(md, /Removed entries \| 0/)
  assert.match(md, /not a safety conclusion/)
  for (const id of ['CVE-2026-111497', 'CVE-2026-115570', 'GHSA-22jm-h49p-29qw']) {
    assert.ok(md.includes(id), `change report missing ${id}`)
  }
})
