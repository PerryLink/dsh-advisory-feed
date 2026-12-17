// PADB name@version matcher, merged from plugin-advisory-db (v0.1.0).
//
// The record schema and governance documents live in schema/advisory.schema.json,
// schema/feed.schema.json and docs/{DISCLOSURE,GOVERNANCE,REVIEW}.md. This
// module only keeps the matching logic; it reuses the feed's lib/semver.mjs
// instead of depending on the npm `semver` package.
//
// checkSpecs() only considers active, publishable advisories: confirmed public
// records and, when explicitly requested, synthetic fixture records. Draft,
// retracted and unknown statuses never produce a hit.

import { isValidExactVersion, isValidRange, satisfies } from './semver.mjs'

const FIXTURE_ID_PATTERN = /^FIXTURE-[0-9]{4}$/

function isFixtureId(id) {
  return typeof id === 'string' && FIXTURE_ID_PATTERN.test(id)
}

export function parseNameAtVersion(spec) {
  if (typeof spec !== 'string' || spec.length === 0) {
    throw new Error('expected name@version')
  }
  const at = spec.lastIndexOf('@')
  if (at <= 0) throw new Error(`invalid input "${spec}": expected name@version`)
  const name = spec.slice(0, at)
  const version = spec.slice(at + 1)
  if (!name) throw new Error(`invalid input "${spec}": empty package name`)
  if (name.indexOf('@', 1) !== -1 || /\s/.test(name)) {
    throw new Error(`invalid input "${spec}": malformed package name`)
  }
  if (!isValidExactVersion(version)) {
    throw new Error(`invalid input "${spec}": version must be an exact semver version`)
  }
  return { name, version }
}

export function parseNdjLine(line, lineNumber = 1) {
  let value
  try {
    value = JSON.parse(line)
  } catch (error) {
    throw new Error(`stdin line ${lineNumber}: invalid JSON (${error.message})`)
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`stdin line ${lineNumber}: expected a JSON object {name, version}`)
  }
  if (typeof value.name !== 'string' || value.name.length === 0) {
    throw new Error(`stdin line ${lineNumber}: name must be a non-empty string`)
  }
  if (!isValidExactVersion(value.version)) {
    throw new Error(`stdin line ${lineNumber}: version must be an exact semver version`)
  }
  return { name: value.name, version: value.version }
}

export function parseNdjText(text) {
  const specs = []
  const lines = text.split(/\r?\n/)
  for (const [index, line] of lines.entries()) {
    const trimmed = line.trim()
    if (!trimmed) continue
    specs.push(parseNdjLine(trimmed, index + 1))
  }
  return specs
}

export function checkSpecs(records, specs, options = {}) {
  const { includeFixtures = false } = options
  if (!Array.isArray(records)) throw new TypeError('records must be an array')
  if (!Array.isArray(specs)) throw new TypeError('specs must be an array')

  const eligible = records.filter((record) => {
    if (!record || typeof record !== 'object') return false
    if (record.status === 'fixture') return includeFixtures && isFixtureId(record.id)
    if (record.status !== 'confirmed') return false
    return !isFixtureId(record.id)
  })

  const hits = []
  let hitAdvisories = 0
  for (const spec of specs) {
    const advisories = eligible
      .filter((record) => {
        if (record.subject?.name !== spec.name) return false
        const ranges = Array.isArray(record.affected) ? record.affected : []
        return ranges.some((entry) => {
          const range = entry?.range
          return isValidRange(range) && satisfies(spec.version, range)
        })
      })
      .map((record) => ({
        id: record.id,
        status: record.status,
        severity: record.severity,
        category: record.category,
        title: record.title,
        fixed: Array.isArray(record.fixed) ? record.fixed : [],
      }))
      .sort((a, b) => String(a.id).localeCompare(String(b.id)))
    if (advisories.length > 0) {
      hits.push({ name: spec.name, version: spec.version, advisories })
      hitAdvisories += advisories.length
    }
  }
  return { checked: specs.length, hit_advisories: hitAdvisories, hits }
}
