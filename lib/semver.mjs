// Minimal SemVer comparator and range evaluator (no dependencies).
//
// Supports x.y.z with optional pre-release identifiers, using SemVer 2.0
// precedence (pre-release < release; numeric identifiers < alphanumeric;
// shorter pre-release list < longer). Build metadata is ignored.
//
// Range model used by advisories.json:
//   { introduced?: string, fixed?: string, last_affected?: string }
//   - introduced: inclusive lower bound ("0" or "0.0.0" means all versions)
//   - fixed: exclusive upper bound (the first fixed version)
//   - last_affected: inclusive upper bound (when no fixed version is stated)
// A range must have at least one upper bound; introduced is optional.
//
// GitHub advisory range strings (as returned by the GHSA API) are parsed by
// parseGhsaRangeString(). Only the clause forms present in this feed are
// supported; unsupported forms throw loudly so the build fails rather than
// silently misclassifying versions.

const VERSION_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/

export function parseVersion(input) {
  if (typeof input !== 'string') return null
  const raw = input.trim()
  if (!raw) return null
  const m = raw.match(VERSION_RE)
  if (!m) return null
  return {
    raw,
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split('.') : [],
  }
}

function comparePrerelease(a, b) {
  if (a.length === 0 && b.length === 0) return 0
  if (a.length === 0) return 1 // release > pre-release
  if (b.length === 0) return -1
  const len = Math.max(a.length, b.length)
  for (let i = 0; i < len; i++) {
    const x = a[i]
    const y = b[i]
    if (x === undefined) return -1
    if (y === undefined) return 1
    const xn = /^\d+$/.test(x)
    const yn = /^\d+$/.test(y)
    if (xn && yn) {
      const d = Number(x) - Number(y)
      if (d !== 0) return d < 0 ? -1 : 1
    } else if (xn) {
      return -1
    } else if (yn) {
      return 1
    } else if (x !== y) {
      return x < y ? -1 : 1
    }
  }
  return 0
}

function compareParsed(a, b) {
  for (const key of ['major', 'minor', 'patch']) {
    if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1
  }
  return comparePrerelease(a.prerelease, b.prerelease)
}

export function compareVersions(a, b) {
  const pa = typeof a === 'string' ? parseVersion(a) : a
  const pb = typeof b === 'string' ? parseVersion(b) : b
  if (!pa || !pb) throw new Error(`invalid version comparison: ${JSON.stringify(a)} vs ${JSON.stringify(b)}`)
  return compareParsed(pa, pb)
}

export function isZeroBound(v) {
  return v === undefined || v === null || v === '' || v === '0' || v === '0.0.0'
}

function compareToBound(parsed, bound) {
  const b = parseVersion(bound)
  if (!b) throw new Error(`invalid range bound: ${JSON.stringify(bound)}`)
  return compareParsed(parsed, b)
}

export function satisfiesRange(version, range) {
  const parsed = typeof version === 'string' ? parseVersion(version) : version
  if (!parsed) return null
  if (!range || typeof range !== 'object') throw new Error('invalid range object')
  const { introduced, fixed, last_affected: lastAffected } = range
  if (!isZeroBound(introduced) && compareToBound(parsed, introduced) < 0) return false
  if (fixed !== undefined && fixed !== null) {
    if (compareToBound(parsed, fixed) >= 0) return false
  }
  if (lastAffected !== undefined && lastAffected !== null) {
    if (compareToBound(parsed, lastAffected) > 0) return false
  }
  if ((fixed === undefined || fixed === null) && (lastAffected === undefined || lastAffected === null)) {
    throw new Error(`range has no upper bound: ${JSON.stringify(range)}`)
  }
  return true
}

/**
 * Evaluate a version against a list of ranges.
 * Returns { matched: true|false|null, reason?, matchedRanges }.
 * matched === null means the feed cannot decide from version alone
 * (empty ranges, commit-only/design advisory, or an unparseable user version).
 */
export function evaluateRanges(version, ranges) {
  if (!Array.isArray(ranges)) throw new Error('ranges must be an array')
  const parsed = parseVersion(version)
  if (!parsed) return { matched: null, reason: 'invalid-version', matchedRanges: [] }
  if (ranges.length === 0) return { matched: null, reason: 'no-version-range', matchedRanges: [] }
  const matchedRanges = ranges.filter((r) => satisfiesRange(parsed, r) === true)
  return { matched: matchedRanges.length > 0, matchedRanges }
}

export function formatRange(range) {
  const parts = []
  if (!isZeroBound(range.introduced)) parts.push(`>= ${range.introduced}`)
  if (range.fixed !== undefined && range.fixed !== null) parts.push(`< ${range.fixed}`)
  if (range.last_affected !== undefined && range.last_affected !== null) parts.push(`<= ${range.last_affected}`)
  return parts.join(', ')
}

export function rangesToText(ranges) {
  return ranges.map(formatRange).filter(Boolean).join('; ')
}

/**
 * Parse a GitHub advisory vulnerable_version_range string into our range
 * model. Supported clause forms: ">= x", "< x", "<= x", "= x", combined with
 * commas. Throws on unsupported forms so new advisory shapes are reviewed.
 */
export function parseGhsaRangeString(input) {
  if (typeof input !== 'string' || !input.trim()) throw new Error(`empty GHSA range: ${JSON.stringify(input)}`)
  const out = { introduced: '0' }
  let sawUpper = false
  for (const rawClause of input.split(',')) {
    const clause = rawClause.trim()
    if (!clause) continue
    const m = clause.match(/^(>=|<=|>|<|=)\s*(\S+)$/)
    if (!m) throw new Error(`unsupported GHSA range clause: ${JSON.stringify(input)}`)
    const [, op, ver] = m
    if (!parseVersion(ver)) throw new Error(`invalid version in GHSA range: ${JSON.stringify(input)}`)
    if (op === '>=') out.introduced = ver
    else if (op === '<') {
      out.fixed = ver
      sawUpper = true
    } else if (op === '<=') {
      out.last_affected = ver
      sawUpper = true
    } else if (op === '=') {
      out.introduced = ver
      out.last_affected = ver
      sawUpper = true
    } else if (op === '>') {
      throw new Error(`exclusive lower bound ">" is not supported by this feed's range model: ${JSON.stringify(input)}`)
    }
  }
  if (!sawUpper) throw new Error(`GHSA range has no upper bound: ${JSON.stringify(input)}`)
  return out
}
