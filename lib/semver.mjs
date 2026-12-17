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

// ---------------------------------------------------------------------------
// npm-style semver ranges (used by the merged plugin-advisory-db matcher).
//
// The feed's own advisory data is expressed as range objects and evaluated by
// satisfiesRange()/evaluateRanges(). PADB records store npm range strings
// (">=1.0.0 <1.2.3", "^1.2.3", "~1.2", "1.2.x", hyphen ranges, "||" union)
// and match them with semver's includePrerelease:false semantics. The parser
// below implements that grammar without adding a runtime dependency. It
// rejects malformed ranges loudly, like parseGhsaRangeString().
// ---------------------------------------------------------------------------

const EXACT_VERSION_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/
const PARTIAL_VERSION_RE =
  /^v?(\d+|x|X|\*)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/

function isValidPrerelease(prerelease) {
  if (!prerelease) return true
  return prerelease.split('.').every((identifier) => {
    if (!/^[0-9A-Za-z-]+$/.test(identifier)) return false
    return !(/^\d+$/.test(identifier) && identifier.length > 1 && identifier.startsWith('0'))
  })
}

/**
 * Strict exact semver check, matching semver.valid(v, { loose: false }) === v:
 * no leading "v", whitespace, build metadata or numeric prerelease leading
 * zeroes. This is the form accepted by parseNameAtVersion()/checkSpecs().
 */
export function isValidExactVersion(version) {
  if (typeof version !== 'string') return false
  const m = version.match(EXACT_VERSION_RE)
  if (!m) return false
  return isValidPrerelease(m[4])
}

function parsePartialVersion(input) {
  const raw = String(input)
  if (raw === '') return { major: null, minor: null, patch: null, prerelease: [] }
  const m = raw.match(PARTIAL_VERSION_RE)
  if (!m) throw new Error(`invalid npm semver version or partial: ${JSON.stringify(input)}`)
  const read = (part) => {
    if (part === undefined || /^[xX*]$/.test(part)) return null
    if (!/^(0|[1-9]\d*)$/.test(part)) throw new Error(`invalid numeric component in ${JSON.stringify(input)}`)
    return Number(part)
  }
  const major = read(m[1])
  const minor = read(m[2])
  const patch = read(m[3])
  const prerelease = m[4] ? m[4].split('.') : []
  if (!isValidPrerelease(m[4])) throw new Error(`invalid prerelease in ${JSON.stringify(input)}`)
  if ((major === null && (minor !== null || patch !== null || prerelease.length)) || (minor === null && (patch !== null || prerelease.length)) || (patch === null && prerelease.length)) {
    throw new Error(`wildcard/partial version cannot carry later components: ${JSON.stringify(input)}`)
  }
  return { major, minor, patch, prerelease }
}

const zero = (v) => (v === null || v === undefined ? 0 : v)
const version = (major, minor, patch, prerelease = []) => ({ major, minor, patch, prerelease })
const comparator = (op, v) => ({ op, version: v })

function exactVersion(p, pre = p.prerelease) {
  return version(zero(p.major), zero(p.minor), zero(p.patch), pre)
}

function xRange(p) {
  if (p.major === null) return []
  if (p.minor === null) {
    return [comparator('>=', version(p.major, 0, 0)), comparator('<', version(p.major + 1, 0, 0, ['0']))]
  }
  if (p.patch === null) {
    return [
      comparator('>=', version(p.major, p.minor, 0)),
      comparator('<', version(p.major, p.minor + 1, 0, ['0'])),
    ]
  }
  return [comparator('=', version(p.major, p.minor, p.patch, p.prerelease))]
}

function tildeRange(p) {
  if (p.major === null) return []
  if (p.minor === null) {
    return [comparator('>=', version(p.major, 0, 0)), comparator('<', version(p.major + 1, 0, 0, ['0']))]
  }
  return [
    comparator('>=', version(p.major, p.minor, zero(p.patch), p.prerelease)),
    comparator('<', version(p.major, p.minor + 1, 0, ['0'])),
  ]
}

function caretRange(p) {
  if (p.major === null) return []
  const lower = comparator('>=', version(p.major, zero(p.minor), zero(p.patch), p.prerelease))
  if (p.minor === null) {
    return [lower, comparator('<', version(p.major + 1, 0, 0, ['0']))]
  }
  let upper
  if (p.major > 0) upper = version(p.major + 1, 0, 0, ['0'])
  else if (p.patch === null || p.minor > 0) upper = version(0, p.minor + 1, 0, ['0'])
  else upper = version(0, 0, p.patch + 1, ['0'])
  return [lower, comparator('<', upper)]
}

function primitiveRange(op, p) {
  if (p.major === null) {
    if (op === '>=' || op === '<=' || op === '=') return []
    throw new Error('wildcard version cannot be combined with this comparator')
  }
  if (p.minor === null || p.patch === null) {
    switch (op) {
      case '<':
        return [comparator('<', p.minor === null ? version(p.major, 0, 0, ['0']) : version(p.major, p.minor, 0, ['0']))]
      case '<=':
        return [
          comparator(
            '<',
            p.minor === null ? version(p.major + 1, 0, 0, ['0']) : version(p.major, p.minor + 1, 0, ['0']),
          ),
        ]
      case '>':
        return [
          comparator(
            '>=',
            p.minor === null ? version(p.major + 1, 0, 0) : version(p.major, p.minor + 1, 0),
          ),
        ]
      case '>=':
        return [comparator('>=', p.minor === null ? version(p.major, 0, 0) : version(p.major, p.minor, 0))]
      case '=':
        return xRange(p)
      default:
        throw new Error(`unsupported comparator ${op}`)
    }
  }
  return [comparator(op, version(p.major, p.minor, p.patch, p.prerelease))]
}

function parseComparatorToken(token) {
  const m = token.match(/^(\^|~|>=|<=|>|<|=)?(.*)$/)
  if (!m || !m[2]) throw new Error(`invalid comparator: ${JSON.stringify(token)}`)
  const [, op, rest] = m
  const p = parsePartialVersion(rest)
  if (op === '^') return caretRange(p)
  if (op === '~') return tildeRange(p)
  return primitiveRange(op || '=', p)
}

function parseComparatorSet(input) {
  const raw = input.trim()
  if (raw === '') return []
  const hyphen = raw.match(/^(\S+)\s+-\s+(\S+)$/)
  if (hyphen) {
    const left = parsePartialVersion(hyphen[1])
    const right = parsePartialVersion(hyphen[2])
    const set = []
    if (left.major !== null) {
      set.push(comparator('>=', version(left.major, zero(left.minor), zero(left.patch), left.prerelease)))
    }
    if (right.major !== null) {
      if (right.minor === null) set.push(comparator('<', version(right.major + 1, 0, 0, ['0'])))
      else if (right.patch === null) set.push(comparator('<', version(right.major, right.minor + 1, 0, ['0'])))
      else set.push(comparator('<=', version(right.major, right.minor, right.patch, right.prerelease)))
    }
    return set
  }
  const normalized = raw.replace(/(>=|<=|>|<|=|\^|~)\s+/g, '$1')
  const tokens = normalized.split(/\s+/).filter(Boolean)
  const set = []
  for (const token of tokens) set.push(...parseComparatorToken(token))
  return set
}

/**
 * Parse an npm semver range string into a union of comparator sets.
 * Throws on malformed input so callers can distinguish "invalid range" from
 * "not affected".
 */
export function parseNpmRange(input) {
  if (typeof input !== 'string') throw new Error('npm range must be a string')
  const raw = input.trim()
  if (raw === '') return [[]]
  return raw.split('||').map((part) => parseComparatorSet(part))
}

export function isValidRange(range) {
  try {
    parseNpmRange(range)
    return true
  } catch {
    return false
  }
}

function matchesComparator(v, c) {
  const cmp = compareParsed(v, c.version)
  switch (c.op) {
    case '>':
      return cmp > 0
    case '>=':
      return cmp >= 0
    case '<':
      return cmp < 0
    case '<=':
      return cmp <= 0
    case '=':
      return cmp === 0
    default:
      throw new Error(`unknown comparator ${c.op}`)
  }
}

function comparatorSetSatisfies(v, set) {
  if (!set.every((c) => matchesComparator(v, c))) return false
  if (v.prerelease.length === 0) return true
  // npm semver (includePrerelease:false): a prerelease version only matches
  // when a comparator in the set names a prerelease of the same tuple.
  return set.some(
    (c) =>
      c.version.prerelease.length > 0 &&
      c.version.major === v.major &&
      c.version.minor === v.minor &&
      c.version.patch === v.patch,
  )
}

/**
 * npm semver string matching with includePrerelease:false, reusing the same
 * parsed-version representation as satisfiesRange().
 */
export function satisfies(versionInput, range) {
  if (!isValidExactVersion(versionInput)) {
    throw new TypeError(`invalid exact semver version: ${String(versionInput)}`)
  }
  const v = parseVersion(versionInput)
  const sets = parseNpmRange(range)
  return sets.some((set) => comparatorSetSatisfies(v, set))
}
