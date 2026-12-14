import test from 'node:test'
import assert from 'node:assert/strict'
import {
  compareVersions,
  evaluateRanges,
  formatRange,
  parseGhsaRangeString,
  parseVersion,
  rangesToText,
  satisfiesRange,
} from '../lib/semver.mjs'

test('parseVersion handles prerelease and build metadata', () => {
  assert.deepEqual(parseVersion('v0.2.3-alpha.4+build.5'), {
    raw: 'v0.2.3-alpha.4+build.5',
    major: 0,
    minor: 2,
    patch: 3,
    prerelease: ['alpha', '4'],
  })
  assert.equal(parseVersion('0.1'), null)
  assert.equal(parseVersion('not-a-version'), null)
  assert.equal(parseVersion(''), null)
})

test('SemVer precedence including prereleases', () => {
  const ordered = [
    '0.1.0-rc.5',
    '0.1.0-rc.7',
    '0.1.0',
    '0.1.2-alpha.1',
    '0.1.2-alpha.2',
    '0.1.2',
    '0.1.7-rc.2',
    '0.2.0-0',
    '0.2.0-rc.2',
    '0.2.0-rc.5',
    '0.2.0',
    '0.2.1-alpha.5',
    '0.2.1-rc.2',
    '0.2.3-alpha.3',
    '0.2.3-alpha.4',
    '0.3.0-alpha.1',
    '0.3.0-rc.1',
    '0.3.0-rc.2',
    '8.11.2',
    '8.12.2',
    '24.21.0',
    '24.22.1',
  ]
  for (let i = 0; i < ordered.length; i++) {
    for (let j = i + 1; j < ordered.length; j++) {
      assert.ok(compareVersions(ordered[i], ordered[j]) < 0, `${ordered[i]} should sort before ${ordered[j]}`)
      assert.ok(compareVersions(ordered[j], ordered[i]) > 0, `${ordered[j]} should sort after ${ordered[i]}`)
    }
  }
  assert.equal(compareVersions('1.2.3', '1.2.3+build'), 0)
  assert.throws(() => compareVersions('x', '1.0.0'))
})

test('satisfiesRange respects introduced/fixed/last_affected boundaries', () => {
  const fixedRange = { introduced: '0.0.0', fixed: '0.1.2-alpha.1' }
  assert.equal(satisfiesRange('0.1.1-rc.2', fixedRange), true)
  assert.equal(satisfiesRange('0.1.2-alpha.1', fixedRange), false) // fixed is exclusive
  assert.equal(satisfiesRange('0.1.2-alpha.2', fixedRange), false)
  assert.equal(satisfiesRange('0.0.1', fixedRange), true)

  const lastAffected = { introduced: '0.0.0', last_affected: '0.2.3-alpha.4' }
  assert.equal(satisfiesRange('0.2.3-alpha.4', lastAffected), true) // inclusive
  assert.equal(satisfiesRange('0.2.3-alpha.5', lastAffected), false)
  assert.equal(satisfiesRange('0.3.0-rc.2', lastAffected), false)

  const branch = { introduced: '23.0.0', fixed: '24.22.1' }
  assert.equal(satisfiesRange('24.21.0', branch), true)
  assert.equal(satisfiesRange('24.22.1', branch), false)
  assert.equal(satisfiesRange('22.23.3', branch), false)
  assert.equal(satisfiesRange('22.23.4', { introduced: '0.0.0', fixed: '22.23.4' }), false)

  assert.equal(satisfiesRange('bad', fixedRange), null)
  assert.throws(() => satisfiesRange('1.0.0', { introduced: '0.0.0' })) // no upper bound
})

test('evaluateRanges returns undecidable for empty ranges and invalid versions', () => {
  const ranges = [{ introduced: '0.0.0', last_affected: '0.1.0-rc.5' }]
  assert.equal(evaluateRanges('0.1.0-rc.5', ranges).matched, true)
  assert.equal(evaluateRanges('0.1.1-rc.2', ranges).matched, false)
  assert.deepEqual(evaluateRanges('0.1.0-rc.5', []), { matched: null, reason: 'no-version-range', matchedRanges: [] })
  assert.deepEqual(evaluateRanges('nope', ranges), { matched: null, reason: 'invalid-version', matchedRanges: [] })
})

test('parseGhsaRangeString parses the range forms used by GitHub advisories', () => {
  assert.deepEqual(parseGhsaRangeString('< 0.1.2-alpha.1'), { introduced: '0', fixed: '0.1.2-alpha.1' })
  assert.deepEqual(parseGhsaRangeString('>= 8.0.0, < 8.12.2'), { introduced: '8.0.0', fixed: '8.12.2' })
  assert.deepEqual(parseGhsaRangeString('>= 6.23.0, < 6.29.1'), { introduced: '6.23.0', fixed: '6.29.1' })
  assert.deepEqual(parseGhsaRangeString('<= 1.2.3'), { introduced: '0', last_affected: '1.2.3' })
  assert.throws(() => parseGhsaRangeString('> 1.0.0, < 2.0.0'), /exclusive lower bound/)
  assert.throws(() => parseGhsaRangeString('>= 1.0.0'), /no upper bound/)
  assert.throws(() => parseGhsaRangeString(''), /empty GHSA range/)
})

test('range formatting helpers', () => {
  assert.equal(formatRange({ introduced: '0', fixed: '0.1.2-alpha.1' }), '< 0.1.2-alpha.1')
  assert.equal(formatRange({ introduced: '8.0.0', fixed: '8.12.2' }), '>= 8.0.0, < 8.12.2')
  assert.equal(formatRange({ introduced: '0', last_affected: '0.2.3-alpha.4' }), '<= 0.2.3-alpha.4')
  assert.equal(
    rangesToText([
      { introduced: '6.23.0', fixed: '6.29.1' },
      { introduced: '8.0.0', fixed: '8.12.2' },
    ]),
    '>= 6.23.0, < 6.29.1; >= 8.0.0, < 8.12.2',
  )
})
