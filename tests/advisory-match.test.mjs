import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ROOT } from './helpers.mjs'
import {
  checkSpecs,
  parseNameAtVersion,
  parseNdjLine,
  parseNdjText,
} from '../lib/advisory-check.mjs'
import { isValidExactVersion, isValidRange, satisfies } from '../lib/semver.mjs'

const RECORDS = [
  {
    id: 'PADB-2026-0001',
    status: 'confirmed',
    subject: { name: '@example/plugin-a' },
    severity: 'high',
    category: 'supply_chain',
    title: 'Example confirmed advisory A',
    affected: [{ range: '>=1.0.0 <1.2.3' }],
    fixed: ['1.2.3'],
  },
  {
    id: 'PADB-2026-0002',
    status: 'confirmed',
    subject: { name: '@example/plugin-b' },
    severity: 'medium',
    category: 'injection',
    title: 'Example confirmed advisory B',
    affected: [{ range: '>=0.4.0 <0.7.0' }],
    fixed: [],
  },
  {
    id: 'PADB-2026-0003',
    status: 'draft',
    subject: { name: '@example/plugin-a' },
    severity: 'low',
    category: 'supply_chain',
    title: 'Private draft must not be matched',
    affected: [{ range: '*' }],
    fixed: [],
  },
  {
    id: 'PADB-2026-0004',
    status: 'retracted',
    subject: { name: '@example/plugin-a' },
    severity: 'high',
    category: 'supply_chain',
    title: 'Retracted advisory must not be matched',
    affected: [{ range: '*' }],
    fixed: [],
  },
  {
    id: 'PADB-2026-0005',
    status: 'confirmed',
    subject: { name: '@example/plugin-a' },
    severity: 'low',
    category: 'supply_chain',
    title: 'Advisory with an invalid range is ignored',
    affected: [{ range: 'not a range' }],
    fixed: [],
  },
  {
    id: 'FIXTURE-0001',
    status: 'fixture',
    subject: { name: '@example/plugin-c' },
    severity: 'low',
    category: 'malicious_package',
    title: 'Synthetic fixture record',
    affected: [{ range: '>=2.0.0 <2.1.1' }],
    fixed: ['2.1.1'],
  },
]

test('PADB matcher parses name@version and NDJSON input', () => {
  assert.deepEqual(parseNameAtVersion('@scope/pkg@1.2.3'), { name: '@scope/pkg', version: '1.2.3' })
  assert.deepEqual(parseNameAtVersion('pkg@1.2.3-beta.1'), { name: 'pkg', version: '1.2.3-beta.1' })
  assert.throws(() => parseNameAtVersion('pkg'), /name@version/)
  assert.throws(() => parseNameAtVersion('pkg@v1.2.3'), /exact semver/)
  assert.throws(() => parseNameAtVersion('@scope/pkg@latest'), /exact semver/)
  assert.throws(() => parseNdjLine('{"name":"pkg"}'), /version must be an exact semver version/)
  assert.deepEqual(parseNdjText('{"name":"pkg","version":"1.2.3"}\n\n'), [
    { name: 'pkg', version: '1.2.3' },
  ])
})

test('PADB matcher only matches active records and affected versions', () => {
  const specs = [
    { name: '@example/plugin-a', version: '1.1.0' },
    { name: '@example/plugin-a', version: '1.2.3' },
    { name: '@example/plugin-a', version: '1.2.3-beta.1' },
    { name: '@example/plugin-a', version: '1.2.4' },
    { name: '@example/plugin-b', version: '0.6.9' },
    { name: '@example/plugin-b', version: '0.6.9-rc.1' },
    { name: '@example/plugin-c', version: '2.0.5' },
    { name: '@example/plugin-other', version: '1.1.0' },
  ]
  const result = checkSpecs(RECORDS, specs)
  assert.equal(result.checked, 8)
  assert.equal(result.hit_advisories, 2)
  assert.deepEqual(
    result.hits.map((hit) => `${hit.name}@${hit.version}:${hit.advisories.map((a) => a.id).join(',')}`),
    ['@example/plugin-a@1.1.0:PADB-2026-0001', '@example/plugin-b@0.6.9:PADB-2026-0002'],
  )
  // Fixed and out-of-range versions, prereleases, drafts, retracted records,
  // invalid ranges, unknown packages and fixtures are not false positives.
  assert.equal(
    result.hits.some((hit) => ['1.2.3', '1.2.3-beta.1', '1.2.4', '0.6.9-rc.1'].includes(hit.version)),
    false,
  )
  const withFixtures = checkSpecs(RECORDS, [{ name: '@example/plugin-c', version: '2.0.5' }], {
    includeFixtures: true,
  })
  assert.equal(withFixtures.hits.length, 1)
  assert.equal(withFixtures.hits[0].advisories[0].id, 'FIXTURE-0001')

  // A fixture ID is never eligible even if its status claims to be confirmed.
  const promotedFixture = { ...RECORDS[5], status: 'confirmed' }
  assert.equal(checkSpecs([promotedFixture], [{ name: '@example/plugin-c', version: '2.0.5' }]).hits.length, 0)
})

test('npm range matching used by PADB follows semver boundaries', () => {
  assert.equal(isValidExactVersion('1.0.0'), true)
  assert.equal(isValidExactVersion('v1.0.0'), false)
  assert.equal(isValidExactVersion('1.0.0+build'), false)
  assert.equal(isValidRange('>=1.0.0 <1.2.3'), true)
  assert.equal(isValidRange('^1.2.3'), true)
  assert.equal(isValidRange('not a range'), false)

  assert.equal(satisfies('1.2.2', '>=1.0.0 <1.2.3'), true)
  assert.equal(satisfies('1.2.3', '>=1.0.0 <1.2.3'), false)
  assert.equal(satisfies('1.2.3-beta.1', '>=1.0.0 <1.2.3'), false)
  assert.equal(satisfies('1.2.3-beta.2', '>=1.2.3-beta.1 <1.2.3'), true)
  assert.equal(satisfies('1.2.4-beta.1', '>=1.2.3-beta.1 <1.2.4'), false)
  assert.equal(satisfies('1.5.0', '^1.0.0'), true)
  assert.equal(satisfies('2.0.0', '^1.0.0'), false)
  assert.equal(satisfies('1.2.9', '~1.2.0'), true)
  assert.equal(satisfies('1.3.0', '~1.2.0'), false)
  assert.equal(satisfies('1.2.9', '1.2.x'), true)
  assert.equal(satisfies('1.3.0', '1.2.x'), false)
  assert.equal(satisfies('2.0.0', '1.2.3 - 2.0.0'), true)
  assert.equal(satisfies('2.0.1', '1.2.3 - 2.0.0'), false)
  assert.equal(satisfies('2.0.5', '<1.0.0 || >=2.0.0 <2.1.0'), true)
  assert.equal(satisfies('1.0.0', '<1.0.0 || >=2.0.0 <2.1.0'), false)
  assert.equal(satisfies('1.2.3-beta.1', '*'), false)
  assert.equal(satisfies('1.2.3', '*'), true)
  assert.throws(() => satisfies('v1.2.3', '*'), /invalid exact semver version/)
})

test('PADB schemas and governance documents are retained in the feed', () => {
  const advisorySchema = JSON.parse(readFileSync(join(ROOT, 'schema', 'advisory.schema.json'), 'utf8'))
  const feedSchema = JSON.parse(readFileSync(join(ROOT, 'schema', 'feed.schema.json'), 'utf8'))
  assert.equal(advisorySchema.$schema, 'https://json-schema.org/draft/2020-12/schema')
  assert.equal(feedSchema.$schema, 'https://json-schema.org/draft/2020-12/schema')
  assert.ok(advisorySchema.required.includes('tombstone'))
  assert.ok(advisorySchema.properties.status.enum.includes('fixture'))
  assert.deepEqual(feedSchema.properties.advisories.items, { $ref: 'advisory.schema.json' })
  for (const name of ['DISCLOSURE.md', 'GOVERNANCE.md', 'REVIEW.md']) {
    const file = join(ROOT, 'docs', name)
    assert.ok(existsSync(file), `missing merged PADB document docs/${name}`)
    const text = readFileSync(file, 'utf8')
    assert.match(text, /Merged from \[`plugin-advisory-db`\]/)
    assert.match(text, /archived\/read-only|retained/)
  }
})
