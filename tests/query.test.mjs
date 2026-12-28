import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ROOT, loadJson, runNode, withTempDir } from './helpers.mjs'

const feed = loadJson('advisories.json')
const rawMeta = loadJson('raw/metadata.json')

const ids = (items) => items.map((x) => (x.advisory ? x.advisory.id : x.id)).sort()
const check = (spec, extra = []) => {
  const r = runNode('query.mjs', ['check', spec, '--json', ...extra])
  assert.equal(r.status, 0, `check ${spec} failed: ${r.stderr}`)
  return JSON.parse(r.stdout)
}

test('list supports filters and JSON output', () => {
  const all = runNode('query.mjs', ['list', '--json'])
  assert.equal(all.status, 0)
  const parsed = JSON.parse(all.stdout)
  assert.equal(parsed.count, feed.advisories.length)
  assert.equal(parsed.advisories.length, 37)

  const host = JSON.parse(runNode('query.mjs', ['list', '--scope', 'host', '--json']).stdout)
  assert.equal(host.advisories.length, 16)
  assert.equal(host.advisories.every((a) => a.scope === 'host'), true)

  const plugin = JSON.parse(runNode('query.mjs', ['list', '--plugin-level', '--json']).stdout)
  assert.equal(plugin.count, 2)
  assert.deepEqual(IDS(plugin.advisories), ['DSH-DISC-587', 'DSH-DISC-9977'])

  const critical = JSON.parse(runNode('query.mjs', ['list', '--severity', 'critical', '--json']).stdout)
  assert.equal(critical.count, 3)
  assert.equal(critical.advisories.every((a) => a.severity === 'critical'), true)

  const text = runNode('query.mjs', ['list'])
  assert.equal(text.status, 0)
  assert.match(text.stdout, /Advisory-only: absence of an entry is not evidence of safety/)
  assert.match(text.stdout, new RegExp(`Snapshot ${rawMeta.fetched_date}`))
})

function IDS(list) {
  return list.map((a) => a.id).sort()
}

test('query searches by name, ID and keyword', () => {
  const sharp = JSON.parse(runNode('query.mjs', ['query', 'sharp', '--json']).stdout)
  assert.deepEqual(IDS(sharp.advisories), ['DSH-DISC-12376', 'GHSA-rgj7-g3m4-5g8c', 'GHSA-wq5f-xc86-pv6w'])

  // "zod" also appears in the title of the #10847 discussion linked from all
  // dependency entries, so a plain keyword search returns those too; the zod
  // advisory itself must be present, and an exact GHSA search must not.
  const zodKeyword = JSON.parse(runNode('query.mjs', ['query', 'zod', '--json']).stdout)
  assert.ok(IDS(zodKeyword.advisories).includes('GHSA-mrhx-c7xc-m3w5'))
  assert.equal(zodKeyword.advisories.every((a) => a.kind === 'dependency-advisory'), true)
  const zodId = JSON.parse(runNode('query.mjs', ['query', 'GHSA-mrhx-c7xc-m3w5', '--json']).stdout)
  assert.deepEqual(IDS(zodId.advisories), ['GHSA-mrhx-c7xc-m3w5'])

  const idq = JSON.parse(runNode('query.mjs', ['query', 'CVE-2026-82533', '--json']).stdout)
  assert.deepEqual(IDS(idq.advisories), ['CVE-2026-82533'])

  const disc = JSON.parse(runNode('query.mjs', ['query', '587', '--json']).stdout)
  assert.ok(IDS(disc.advisories).includes('DSH-DISC-587'))

  const empty = runNode('query.mjs', ['query', 'no-such-advisory-xyz'])
  assert.equal(empty.status, 0)
  assert.match(empty.stdout, /No matching advisories\. This is not evidence of safety/)
})

test('check detects affected versions and respects fixed boundaries', () => {
  const zodAff = check('zod@4.4.3')
  assert.deepEqual(ids(zodAff.groups.affected), ['GHSA-mrhx-c7xc-m3w5'])
  assert.equal(zodAff.groups.notMatched.length, 0)

  const zodFix = check('zod@4.6.6')
  assert.equal(zodFix.groups.affected.length, 0)
  assert.deepEqual(ids(zodFix.groups.notMatched), ['GHSA-mrhx-c7xc-m3w5'])

  const undiciAff = check('undici@8.11.2')
  assert.deepEqual(ids(undiciAff.groups.affected), ['GHSA-4qv8-2p9j-2685', 'GHSA-f72v-6w45-q472', 'GHSA-xjj6-f33q-929c'])
  const undiciFix = check('undici@8.12.2')
  assert.equal(undiciFix.groups.affected.length, 0)
  assert.equal(undiciFix.groups.notMatched.length, 3)

  const tarAff = check('tar@7.5.24')
  assert.deepEqual(ids(tarAff.groups.affected), ['GHSA-7c32-79xj-j3jp', 'GHSA-mhqm-9wj8-w7r4'])
  const tarFix = check('tar@8.0.2')
  assert.equal(tarFix.groups.affected.length, 0)
  assert.equal(tarFix.groups.notMatched.length, 2)
})

test('DSH version checks combine host ranges, commit/design undecidables and reported dep exposures', () => {
  const a = check('@deepseek-ai/dsh@0.1.1-rc.2')
  assert.equal(a.found, true)
  assert.deepEqual(ids(a.groups.affected), [
    'CVE-2026-101078',
    'CVE-2026-101131',
    'CVE-2026-101132',
    'CVE-2026-108788',
    'CVE-2026-108789',
    'CVE-2026-116368',
    'CVE-2026-142226',
    'CVE-2026-150619',
    'CVE-2026-155214',
    'CVE-2026-82033',
    'CVE-2026-82533',
  ])
  assert.deepEqual(ids(a.groups.notMatched), ['CVE-2026-101102', 'CVE-2026-116367', 'DSH-DISC-14801'])
  assert.deepEqual(ids(a.groups.undecidable), ['CVE-2026-95182', 'CVE-2026-95183', 'DSH-DISC-15079', 'DSH-DISC-587', 'DSH-DISC-9977'])
  assert.equal(a.dependencyExposures.length, 0)

  const b = check('@deepseek-ai/dsh@0.1.2-alpha.1')
  assert.ok(!ids(b.groups.affected).includes('CVE-2026-82533')) // fixed
  assert.ok(ids(b.groups.notMatched).includes('CVE-2026-82533'))
  assert.ok(ids(b.groups.affected).includes('CVE-2026-82033')) // fixed in alpha.2

  const c = check('@deepseek-ai/dsh@0.3.0-rc.1')
  assert.equal(c.groups.affected.length, 1)
  assert.deepEqual(ids(c.groups.affected), ['CVE-2026-155214'])
  assert.equal(c.groups.notMatched.length, 13)
  assert.deepEqual(ids(c.groups.undecidable), ['CVE-2026-95182', 'CVE-2026-95183', 'DSH-DISC-15079', 'DSH-DISC-587', 'DSH-DISC-9977'])
  assert.deepEqual(
    c.dependencyExposures.map((x) => x.id).sort(),
    ['GHSA-46jr-4wx8-v453', 'GHSA-7c32-79xj-j3jp', 'GHSA-jm63-cq47-j5jp', 'GHSA-mhqm-9wj8-w7r4', 'GHSA-rvq5-wwqv-78pq'],
  )

  const d = check('@deepseek-ai/dsh@0.2.1-rc.2')
  assert.deepEqual(ids(d.groups.affected), ['CVE-2026-142226', 'CVE-2026-150619', 'CVE-2026-155214', 'DSH-DISC-14801'])
  assert.deepEqual(
    d.dependencyExposures.map((x) => x.id).sort(),
    [
      'CVE-2026-111497',
      'CVE-2026-115570',
      'GHSA-4qv8-2p9j-2685',
      'GHSA-6prh-2h8m-c8cw',
      'GHSA-f72v-6w45-q472',
      'GHSA-mrhx-c7xc-m3w5',
      'GHSA-px8p-9vwx-vf98',
      'GHSA-xjj6-f33q-929c',
    ],
  )

  const e = check('@deepseek-ai/dsh@0.3.0-rc.3')
  assert.equal(e.groups.affected.length, 1)
  assert.deepEqual(ids(e.groups.affected), ['CVE-2026-155214'])
  assert.equal(e.groups.notMatched.length, 13)
  assert.equal(e.dependencyExposures.length, 8)
  assert.deepEqual(
    e.dependencyExposures.map((x) => x.id).sort(),
    [
      'GHSA-22jm-h49p-29qw',
      'GHSA-46jr-4wx8-v453',
      'GHSA-6prh-2h8m-c8cw',
      'GHSA-7c32-79xj-j3jp',
      'GHSA-jm63-cq47-j5jp',
      'GHSA-mhqm-9wj8-w7r4',
      'GHSA-px8p-9vwx-vf98',
      'GHSA-rvq5-wwqv-78pq',
    ],
  )
  assert.equal(e.groups.undecidable.length, 5)
})

test('prerelease boundary versions are classified correctly', () => {
  const at = (v) => check(`@deepseek-ai/dsh@${v}`)
  // CVE-2026-142226: last_affected 0.2.3-alpha.3; CVE-2026-150619: last_affected 0.2.3-alpha.4
  assert.ok(ids(at('0.2.3-alpha.3').groups.affected).includes('CVE-2026-142226'))
  assert.ok(ids(at('0.2.3-alpha.4').groups.affected).includes('CVE-2026-150619'))
  assert.ok(ids(at('0.2.3-alpha.4').groups.notMatched).includes('CVE-2026-142226'))
  assert.ok(ids(at('0.2.3-alpha.5').groups.notMatched).includes('CVE-2026-150619'))
  // CVE-2026-82033 fixed in 0.1.2-alpha.2
  assert.ok(ids(at('0.1.2-alpha.2').groups.notMatched).includes('CVE-2026-82033'))
})

test('published package names and aliases work with check', () => {
  const conn = check('@deepseek-ai/dsh-client-connection@0.1.1-rc.2')
  assert.deepEqual(ids(conn.groups.affected), ['CVE-2026-82533'])
  const connFix = check('@deepseek-ai/dsh-client-connection@0.1.2-alpha.1')
  assert.deepEqual(ids(connFix.groups.notMatched), ['CVE-2026-82533'])

  const short = check('dsh@0.1.1-rc.2')
  assert.equal(short.package, '@deepseek-ai/dsh')
  assert.ok(ids(short.groups.affected).includes('CVE-2026-82533'))

  const storage = check('@deepseek-ai/dsh-storage-json@0.1.5-alpha.1')
  assert.deepEqual(ids(storage.groups.affected), ['DSH-DISC-6004'])

  const attach = check('@deepseek-ai/dsh-attachment-local@0.2.2-rc.1')
  assert.deepEqual(ids(attach.groups.undecidable), ['DSH-DISC-12376'])

  const nodeAff = check('node@24.21.0')
  assert.deepEqual(ids(nodeAff.groups.affected), ['CVE-2026-111497'])
  const nodeFix = check('node@24.22.1')
  assert.deepEqual(ids(nodeFix.groups.notMatched), ['CVE-2026-111497'])
  assert.deepEqual(ids(check('node@22.23.3').groups.affected), ['CVE-2026-111497'])
  assert.deepEqual(ids(check('node@22.23.4').groups.notMatched), ['CVE-2026-111497'])
  assert.deepEqual(ids(check('node@26.12.0').groups.affected), ['CVE-2026-111497'])
})

test('text output includes disclaimer and undecidable explanations', () => {
  const r = runNode('query.mjs', ['check', '@deepseek-ai/dsh@0.3.0-rc.1'])
  assert.equal(r.status, 0)
  assert.match(r.stdout, /not a security certification/i)
  assert.match(r.stdout, /Version-matched advisories \(AFFECTED\): 1/)
  assert.match(r.stdout, /Cannot be decided from version alone/)
  assert.match(r.stdout, /commit-only range in public source/)
  assert.match(r.stdout, /not evidence that a package or version is safe/)
  assert.match(r.stdout, /Dependency\/runtime advisories reported or release-verified for exactly DSH 0\.3\.0-rc\.1: 5/)
  assert.match(r.stdout, /\[AFFECTED\] CVE-2026-155214/)
})

test('unknown packages and --fail-on-affected exit codes behave as documented', () => {
  const unknown = runNode('query.mjs', ['check', 'does-not-exist@1.0.0'])
  assert.equal(unknown.status, 0)
  assert.match(unknown.stdout, /No advisory records were found/)
  assert.match(unknown.stdout, /not evidence of safety/)
  const unknownJson = check('does-not-exist@1.0.0')
  assert.equal(unknownJson.found, false)

  const affected = runNode('query.mjs', ['check', 'zod@4.4.3', '--fail-on-affected'])
  assert.equal(affected.status, 1)
  const notAffected = runNode('query.mjs', ['check', 'zod@4.6.6', '--fail-on-affected'])
  assert.equal(notAffected.status, 0)
  const exposed = runNode('query.mjs', ['check', '@deepseek-ai/dsh@0.3.0-rc.1', '--fail-on-affected'])
  assert.equal(exposed.status, 1)
  const exposedRc3 = runNode('query.mjs', ['check', '@deepseek-ai/dsh@0.3.0-rc.3', '--fail-on-affected'])
  assert.equal(exposedRc3.status, 1)
  const clean = runNode('query.mjs', ['check', '@deepseek-ai/dsh@9.9.9', '--fail-on-affected'])
  assert.equal(clean.status, 0)
})

test('usage errors exit 2; help and version exit 0', () => {
  assert.equal(runNode('query.mjs', ['--help']).status, 0)
  assert.match(runNode('query.mjs', ['--help']).stdout, /Usage:/)
  assert.equal(runNode('query.mjs', ['--version']).status, 0)
  assert.equal(runNode('query.mjs', ['check']).status, 2)
  assert.equal(runNode('query.mjs', ['check', 'zod@']).status, 2)
  assert.equal(runNode('query.mjs', ['bogus-command']).status, 2)
  assert.equal(runNode('query.mjs', ['list', '--scope', 'not-a-scope']).status, 2)
  assert.equal(runNode('query.mjs', ['list', '--severity', 'severe']).status, 2)
  assert.equal(runNode('query.mjs', ['list', '--unknown-flag']).status, 2)
})

test('stats, report and --feed alternate path work', () => {
  const stats = runNode('query.mjs', ['stats'])
  assert.equal(stats.status, 0)
  const s = JSON.parse(stats.stdout)
  assert.equal(s.coverage.total_advisories, 37)
  assert.equal(s.coverage.plugin_specific_entries, 0)
  assert.ok(s.key_findings.length >= 9)

  const report = runNode('query.mjs', ['report'])
  assert.equal(report.status, 0)
  assert.match(report.stdout, /^# DSH Plugin-Level CVE \/ Advisory \/ Recall Feed — Seed Report/m)
  for (const a of feed.advisories) assert.ok(report.stdout.includes(a.id), `report missing ${a.id}`)
  assert.match(report.stdout, /Coordinated disclosure: \*\*90 days\*\*/)
  assert.match(report.stdout, /Author-response window: \*\*7 days\*\*/)
  assert.match(report.stdout, /not a security certification/i)
  assert.match(report.stdout, /SECURITY\.md` at repository root: \*\*absent\*\*/)
  assert.match(report.stdout, /private vulnerability reporting enabled: \*\*false\*\*/)
  assert.match(report.stdout, /No plugin-level yank\/recall mechanism/)
  assert.doesNotMatch(report.stdout, /\/bin\/sh|child_process/)

  const generated = runNode('query.mjs', ['report'])
  const committed = readFileSync(join(ROOT, 'reports', `advisories-${feed.snapshot_date}.md`), 'utf8')
  assert.equal(committed, generated.stdout, 'committed report is stale; run: node scripts/report.mjs')

  withTempDir((dir) => {
    const out = join(dir, 'nested', 'report.md')
    const r = runNode('query.mjs', ['report', '--out', out])
    assert.equal(r.status, 0)
    assert.equal(readFileSync(out, 'utf8'), generated.stdout)

    const altFeed = join(dir, 'one.json')
    const one = { ...feed, advisories: [feed.advisories[0]] }
    writeFileSync(altFeed, JSON.stringify(one))
    const alt = runNode('query.mjs', ['list', '--feed', altFeed, '--json'])
    assert.equal(alt.status, 0)
    assert.equal(JSON.parse(alt.stdout).count, 1)
  })
})
