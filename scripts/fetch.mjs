#!/usr/bin/env node
// Fetch the public raw evidence used to build advisories.json.
//
// Credentials:
//   - GitHub token: read from GH_TOKEN / GITHUB_TOKEN, or loaded at runtime from
//     the workspace credential loader (00-live/_key.mjs). Values are never
//     printed, logged, or written to disk by this script.
//   - NVD API key (optional): NVD_API_KEY environment variable, sent as a
//     header. Never printed or persisted.
//
// Usage:
//   node scripts/fetch.mjs            # refresh raw/*.json from public APIs
//   node scripts/fetch.mjs --dry-run  # print the plan; no network, no creds
//   node scripts/fetch.mjs --help
//
// Raw snapshots intentionally do NOT persist full Discussion bodies (some
// security threads contain proof-of-concept exploit material). Only metadata
// (number, title, URL, timestamps, category, author, comment count) is kept.

import { existsSync, mkdirSync, renameSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as S from '../data/sources.mjs'
import { compareVersions } from '../lib/semver.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RAW_DIR = join(ROOT, 'raw')
const FETCHED_AT = new Date().toISOString()
const FETCHED_DATE = FETCHED_AT.slice(0, 10)
const TIMEOUT_MS = 45_000

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const log = (...a) => console.log('[fetch]', ...a)
const warn = (...a) => console.warn('[fetch][warn]', ...a)

const args = process.argv.slice(2)
const flags = new Set(args.filter((a) => a.startsWith('-')))
if (flags.has('--help') || flags.has('-h')) {
  printHelp()
  process.exit(0)
}
const DRY_RUN = flags.has('--dry-run')

if (DRY_RUN) {
  printPlan()
  process.exit(0)
}

function printHelp() {
  console.log(`DSH advisory feed — fetch raw public evidence

Usage:
  node scripts/fetch.mjs            Fetch NVD, OSV, GHSA, Discussions, repo checks into raw/
  node scripts/fetch.mjs --dry-run  Print the fetch plan without network or credentials
  node scripts/fetch.mjs --help     Show this help

Sources:
  - NVD API 2.0: ${S.NVD_API_BASE}
  - OSV API: ${S.OSV_API_URL}
  - GitHub Security Advisories REST API + github/advisory-database
  - GitHub Discussions GraphQL (${S.UPSTREAM_REPO})
  - GitHub repository security-channel checks
  - DSH Releases / repository security advisories / release-tag lockfiles
    (${S.DSH_REPO}) and Electron release metadata for runtime verification

Credentials:
  GH_TOKEN (or workspace 00-live/_key.mjs) for GitHub API/GraphQL.
  Optional NVD_API_KEY for faster NVD polling.
  Tokens are loaded at runtime and never printed or written to disk.

Raw output (raw/):
  nvd.json, osv.json, osv-coverage.json, ghsa.json, discussions.json,
  releases.json, metadata.json
`)
}

function printPlan() {
  console.log('[dry-run] DSH advisory feed fetch plan (no network, no credentials loaded)')
  console.log(`  NVD keyword queries: ${S.NVD_KEYWORD_QUERIES.map((q) => q.name).join(', ')}`)
  console.log(`  NVD direct CVEs: ${S.NVD_DIRECT_CVES.map((c) => c.id).join(', ')}`)
  console.log(`  OSV pinned queries: ${S.OSV_PINNED_QUERIES.length}`)
  console.log(
    `  OSV package coverage: ${S.OSV_COMMUNITY_PACKAGES.length} community + ${S.OSV_OFFICIAL_PACKAGES.length} official`,
  )
  console.log(`  GHSA IDs: ${S.GHSA_IDS.length}`)
  console.log(`  GHSA discovery queries: ${S.GHSA_DISCOVERY_QUERIES.length}`)
  console.log(`  Discussions: ${S.DISCUSSION_NUMBERS.join(', ')}`)
  console.log(`  Discussion search: ${S.DISCUSSION_SEARCH_QUERY}`)
  console.log(`  Repo security checks: ${S.REPO_CHECKS.map((c) => c.path).join(', ')}`)
  console.log(`  DSH release reviews: ${S.DSH_RELEASE_REVIEWS.map((r) => r.tag).join(', ')}`)
  console.log(`  DSH runtime lockfile tags: ${S.DSH_RUNTIME_LOCKFILE_TAGS.join(', ')}`)
  console.log(`  DSH lockfile tracked packages: ${S.DSH_LOCKFILE_TRACKED_PACKAGES.join(', ')}`)
  console.log('[dry-run] done')
}

// ---------------------------------------------------------------------------
// Credentials (never logged or persisted)
// ---------------------------------------------------------------------------
async function loadGitHubAuth() {
  if (process.env.GH_TOKEN) {
    return { token: process.env.GH_TOKEN, source: 'environment:GH_TOKEN' }
  }
  if (process.env.GITHUB_TOKEN) {
    return { token: process.env.GITHUB_TOKEN, source: 'environment:GITHUB_TOKEN' }
  }
  const loaderPath = resolve(ROOT, '../../..', '00-live', '_key.mjs')
  if (existsSync(loaderPath)) {
    try {
      await import(pathToFileURL(loaderPath).href)
      const token = process.env.GH_TOKEN || process.env.GITHUB_TOKEN || null
      if (token) return { token, source: 'workspace:00-live/_key.mjs' }
    } catch {
      warn('workspace credential loader was present but did not yield a token; continuing without GitHub auth')
    }
  }
  return { token: null, source: 'none' }
}

function ghHeaders(auth, extra = {}) {
  const headers = {
    'User-Agent': 'dsh-advisory-feed/0.1 (public-source CVE feed)',
    Accept: 'application/vnd.github+json',
    ...extra,
  }
  if (auth.token) headers.Authorization = `Bearer ${auth.token}`
  return headers
}

// ---------------------------------------------------------------------------
// Small HTTP helper
// ---------------------------------------------------------------------------
async function requestText(url, { method = 'GET', headers = {}, body, timeout = TIMEOUT_MS, retries = 1 } = {}) {
  let lastErr
  for (let attempt = 1; attempt <= retries + 1; attempt++) {
    try {
      const res = await fetch(url, {
        method,
        headers,
        body,
        signal: AbortSignal.timeout(timeout),
      })
      const text = await res.text()
      return { status: res.status, ok: res.ok, text, headers: res.headers }
    } catch (err) {
      lastErr = err
      if (attempt > retries) break
      await sleep(1500 * attempt)
    }
  }
  throw new Error(`request failed for ${url}: ${lastErr?.message || lastErr}`)
}

async function requestJson(url, opts = {}) {
  const res = await requestText(url, opts)
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} for ${url}: ${res.text.slice(0, 200).replace(/\s+/g, ' ')}`)
  }
  try {
    return JSON.parse(res.text)
  } catch {
    throw new Error(`invalid JSON from ${url}`)
  }
}

function writeJson(name, value) {
  mkdirSync(RAW_DIR, { recursive: true })
  const target = join(RAW_DIR, name)
  const tmp = `${target}.tmp`
  const payload = `${JSON.stringify(value, null, 2)}\n`
  writeFileSync(tmp, payload)
  renameSync(tmp, target)
  log(`wrote raw/${name} (${(Buffer.byteLength(payload) / 1024).toFixed(1)} KiB)`)
}

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length)
  let next = 0
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (true) {
      const i = next++
      if (i >= items.length) return
      out[i] = await fn(items[i], i)
    }
  })
  await Promise.all(workers)
  return out
}

// ---------------------------------------------------------------------------
// NVD
// ---------------------------------------------------------------------------
let nvdLastAt = 0

async function nvdRequest(params) {
  const minGap = process.env.NVD_API_KEY ? 1500 : 6500
  const wait = Math.max(0, minGap - (Date.now() - nvdLastAt))
  if (wait > 0) await sleep(wait)
  nvdLastAt = Date.now()
  const url = new URL(S.NVD_API_BASE)
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, String(v))
  const headers = { 'User-Agent': 'dsh-advisory-feed/0.1', Accept: 'application/json' }
  if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY
  let lastErr
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await requestText(url.toString(), { headers, timeout: 60_000 })
      if (res.status === 429 || res.status === 403 || res.status >= 500) {
        lastErr = new Error(`NVD HTTP ${res.status}`)
        await sleep(6500 * attempt)
        continue
      }
      if (!res.ok) throw new Error(`NVD HTTP ${res.status}: ${res.text.slice(0, 160)}`)
      return JSON.parse(res.text)
    } catch (err) {
      lastErr = err
      if (attempt === 3) break
      await sleep(6500 * attempt)
    }
  }
  throw new Error(`NVD request failed (${JSON.stringify(params)}): ${lastErr?.message || lastErr}`)
}

function isDshCve(cve) {
  const desc = (cve.descriptions || []).find((d) => d.lang === 'en')?.value || ''
  const refs = (cve.references || []).map((r) => r.url || '').join(' ')
  return /deepseek[\s-]?harness|deepseek-ai\/deepseek-harness|deepseek-ai\s+deepseek-harness|\bdsh\b/i.test(
    `${desc} ${refs}`,
  )
}

async function fetchNvd() {
  const queries = []
  const found = new Map()
  for (const q of S.NVD_KEYWORD_QUERIES) {
    const json = await nvdRequest(q.params)
    const matched = []
    for (const item of json.vulnerabilities || []) {
      const cve = item.cve
      if (isDshCve(cve)) {
        matched.push(cve.id)
        found.set(cve.id, cve)
      }
    }
    matched.sort()
    queries.push({
      name: q.name,
      params: q.params,
      total_results: json.totalResults ?? null,
      matched_dsh_ids: matched,
    })
    log(`NVD query "${q.name}": total=${json.totalResults ?? '?'} dsh-matched=${matched.length}`)
  }

  const direct = []
  for (const item of S.NVD_DIRECT_CVES) {
    const json = await nvdRequest({ cveId: item.id })
    const cve = json.vulnerabilities?.[0]?.cve
    if (!cve) throw new Error(`NVD returned no record for direct CVE ${item.id}`)
    found.set(cve.id, cve)
    direct.push({ id: item.id, reason: item.reason })
    log(`NVD direct ${item.id}: ok`)
  }

  const nvd = {
    fetched_at: FETCHED_AT,
    source: 'NIST NVD API 2.0',
    api_base: S.NVD_API_BASE,
    queries,
    direct,
    cves: Object.fromEntries([...found.entries()].sort(([a], [b]) => a.localeCompare(b))),
  }
  writeJson('nvd.json', nvd)
  return nvd
}

// ---------------------------------------------------------------------------
// OSV
// ---------------------------------------------------------------------------
async function osvQuery(pkg, version) {
  const body = { package: { name: pkg, ecosystem: 'npm' } }
  if (version) body.version = version
  const res = await requestText(S.OSV_API_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': 'dsh-advisory-feed/0.1' },
    body: JSON.stringify(body),
    timeout: 30_000,
    retries: 2,
  })
  if (!res.ok) throw new Error(`OSV HTTP ${res.status} for ${pkg}@${version || '*'}: ${res.text.slice(0, 160)}`)
  return JSON.parse(res.text)
}

function normalizeOsvVuln(v) {
  return {
    id: v.id,
    aliases: v.aliases || [],
    summary: v.summary || '',
    published: v.published || null,
    modified: v.modified || null,
    severity: v.severity || [],
    affected: (v.affected || []).map((a) => ({
      package: a.package || null,
      ranges: (a.ranges || []).map((r) => ({ type: r.type, events: r.events || [] })),
      ...(a.versions ? { versions: a.versions } : {}),
    })),
    references: (v.references || []).map((r) => ({ type: r.type || null, url: r.url || null })),
    ...(v.database_specific ? { database_specific: v.database_specific } : {}),
  }
}

async function fetchOsv() {
  const pinned = []
  for (const q of S.OSV_PINNED_QUERIES) {
    const json = await osvQuery(q.package, q.version)
    const advisories = {}
    for (const v of json.vulns || []) advisories[v.id] = normalizeOsvVuln(v)
    pinned.push({
      package: q.package,
      version: q.version,
      context: q.context,
      returned_ids: Object.keys(advisories).sort(),
      advisories,
    })
    log(`OSV ${q.package}@${q.version}: ${Object.keys(advisories).length} advisories`)
  }

  const osv = {
    fetched_at: FETCHED_AT,
    source: 'OSV API v1',
    api_url: S.OSV_API_URL,
    pinned_queries: pinned,
  }
  writeJson('osv.json', osv)

  const communityEntries = await mapLimit(S.OSV_COMMUNITY_PACKAGES, 5, async (pkg) => {
    const json = await osvQuery(pkg)
    return [pkg, (json.vulns || []).map((v) => v.id).sort()]
  })
  const officialEntries = await mapLimit(S.OSV_OFFICIAL_PACKAGES, 5, async (pkg) => {
    const json = await osvQuery(pkg)
    return [pkg, (json.vulns || []).map((v) => v.id).sort()]
  })
  const coverage = {
    fetched_at: FETCHED_AT,
    source: 'OSV API v1 (package name query, no version)',
    note: 'Community packages are third-party DSH plugins/ecosystem tools; official packages are @deepseek-ai/dsh-* packages (not third-party plugins).',
    community: Object.fromEntries(communityEntries),
    official: Object.fromEntries(officialEntries),
  }
  writeJson('osv-coverage.json', coverage)
  const communityWith = Object.entries(coverage.community).filter(([, ids]) => ids.length > 0)
  const officialWith = Object.entries(coverage.official).filter(([, ids]) => ids.length > 0)
  log(`OSV coverage: community ${Object.keys(coverage.community).length} packages / ${communityWith.length} with advisories; official ${Object.keys(coverage.official).length} / ${officialWith.length} with advisories`)
  return { osv, coverage }
}

// ---------------------------------------------------------------------------
// GitHub Security Advisories
// ---------------------------------------------------------------------------
function normalizeGhsa(j, id) {
  return {
    ghsa_id: j.ghsa_id || id,
    cve_id: j.cve_id || null,
    summary: j.summary || '',
    description: j.description || '',
    severity: j.severity || null,
    cvss: j.cvss || null,
    cwe_ids: j.cwe_ids || [],
    published_at: j.published_at || null,
    updated_at: j.updated_at || null,
    withdrawn_at: j.withdrawn_at || null,
    vulnerabilities: (j.vulnerabilities || []).map((v) => ({
      package: v.package || null,
      vulnerable_version_range: v.vulnerable_version_range || null,
      first_patched_version: v.first_patched_version || null,
    })),
    references: j.references || [],
    html_url: j.html_url || `https://github.com/advisories/${id}`,
  }
}

async function fetchGhsa(auth) {
  const advisories = {}
  for (const id of S.GHSA_IDS) {
    const j = await requestJson(`https://api.github.com/advisories/${id}`, {
      headers: ghHeaders(auth),
      timeout: 30_000,
      retries: 2,
    })
    advisories[id] = normalizeGhsa(j, id)
  }
  log(`GHSA: fetched ${Object.keys(advisories).length} advisories`)

  // Discovery + review-state hints from github/advisory-database code search.
  // Failure here is non-fatal: curated GHSA IDs above are still fetched.
  const discovery = { queries: [], paths: {}, reviewed: { ...S.GHSA_REVIEWED_HINTS } }
  if (auth.token) {
    for (const q of S.GHSA_DISCOVERY_QUERIES) {
      const url = `https://api.github.com/search/code?q=${encodeURIComponent(q)}&per_page=100`
      let j = null
      let lastErr = null
      for (let attempt = 1; attempt <= 4; attempt += 1) {
        try {
          j = await requestJson(url, { headers: ghHeaders(auth), timeout: 30_000, retries: 1 })
          break
        } catch (err) {
          lastErr = err
          const message = String(err.message || err)
          const retryAfter = /try again in ([0-9.]+)s/.exec(message)
          if (attempt === 4 || !/HTTP 429/.test(message)) break
          const waitMs = retryAfter ? Math.min(60_000, Math.ceil(Number(retryAfter[1]) * 1000) + 1500) : 15_000 * attempt
          warn(`GHSA discovery rate-limited; retry ${attempt}/3 in ${Math.ceil(waitMs / 1000)}s: ${q}`)
          await sleep(waitMs)
        }
      }
      try {
        if (j === null) throw lastErr
        const paths = (j.items || []).map((i) => i.path)
        discovery.queries.push({ query: q, total_count: j.total_count ?? null, paths })
        for (const p of paths) {
          discovery.paths[p] = { reviewed: p.includes('/github-reviewed/') }
          const m = p.match(/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\//)
          if (m) discovery.reviewed[m[1]] = p.includes('/github-reviewed/')
        }
        await sleep(2200)
      } catch (err) {
        discovery.queries.push({ query: q, error: String(err.message || err).slice(0, 240) })
        warn(`GHSA discovery query failed (non-fatal): ${q}`)
        await sleep(2200)
      }
    }
  } else {
    warn('no GitHub token: skipping github/advisory-database code-search discovery')
  }

  const ghsa = {
    fetched_at: FETCHED_AT,
    source: 'GitHub Security Advisories REST API + github/advisory-database code search',
    api_base: 'https://api.github.com/advisories',
    advisories,
    discovery,
  }
  writeJson('ghsa.json', ghsa)
  return ghsa
}

// ---------------------------------------------------------------------------
// GitHub Discussions + repository security-channel checks
// ---------------------------------------------------------------------------
async function gql(auth, query, variables = {}) {
  const res = await requestText('https://api.github.com/graphql', {
    method: 'POST',
    headers: ghHeaders(auth, { 'content-type': 'application/json' }),
    body: JSON.stringify({ query, variables }),
    timeout: 30_000,
    retries: 2,
  })
  if (!res.ok) throw new Error(`GitHub GraphQL HTTP ${res.status}: ${res.text.slice(0, 200)}`)
  let json
  try {
    json = JSON.parse(res.text)
  } catch {
    throw new Error('GitHub GraphQL returned invalid JSON')
  }
  if (json.errors?.length) {
    throw new Error(`GitHub GraphQL error: ${JSON.stringify(json.errors).slice(0, 300)}`)
  }
  return json.data
}

async function fetchRepoChecks(auth) {
  const checks = []
  for (const c of S.REPO_CHECKS) {
    try {
      const res = await requestText(`https://api.github.com${c.path}`, {
        headers: ghHeaders(auth),
        timeout: 20_000,
        retries: 1,
      })
      let parsed = null
      try {
        parsed = JSON.parse(res.text)
      } catch {
        parsed = null
      }
      let result
      if (c.kind === 'private_reporting') {
        result = res.status === 200 && parsed && typeof parsed.enabled === 'boolean' ? { enabled: parsed.enabled } : { status: res.status }
      } else if (c.kind === 'security_md') {
        result = res.status === 200 ? 'present' : res.status === 404 ? 'absent' : `http-${res.status}`
      } else {
        result = res.status
      }
      checks.push({ name: c.name, method: c.method, path: c.path, status: res.status, kind: c.kind, result })
    } catch (err) {
      checks.push({ name: c.name, method: c.method, path: c.path, kind: c.kind, error: String(err.message || err).slice(0, 200) })
    }
  }
  return { checked_at: FETCHED_AT, checks }
}

// ---------------------------------------------------------------------------
// DSH releases, repository security advisories, tag lockfiles and runtime matrix
// ---------------------------------------------------------------------------
const lockfileCache = new Map()

function compareVersionSafe(a, b) {
  try {
    return compareVersions(a, b)
  } catch {
    return null
  }
}

async function githubContents(auth, path, ref) {
  const encoded = path.split('/').map(encodeURIComponent).join('/')
  const url = `https://api.github.com/repos/${S.DSH_REPO}/contents/${encoded}?ref=${encodeURIComponent(ref)}`
  const res = await requestText(url, { headers: ghHeaders(auth), timeout: 30_000, retries: 2 })
  if (res.status === 404) return null
  if (!res.ok) {
    throw new Error(`GitHub contents HTTP ${res.status} for ${path}@${ref}: ${res.text.slice(0, 160).replace(/\s+/g, ' ')}`)
  }
  return JSON.parse(res.text)
}

function parseLockfileTracked(text) {
  const out = {}
  for (const pkg of S.DSH_LOCKFILE_TRACKED_PACKAGES) {
    const esc = pkg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const re = new RegExp(`^  ['"]?${esc}@([0-9][^:'"\\s()]*)`, 'gm')
    const versions = [...new Set([...text.matchAll(re)].map((m) => m[1]))]
    versions.sort((a, b) => compareVersionSafe(a, b) ?? a.localeCompare(b))
    out[pkg] = versions
  }
  return out
}

function parseElectronVersions(text) {
  const versions = [...new Set([...text.matchAll(/^  ['"]?electron@([0-9][^:'"\s()]*)/gm)].map((m) => m[1]))]
  versions.sort((a, b) => compareVersionSafe(a, b) ?? a.localeCompare(b))
  return versions
}

function parseElectronSpecifier(spec) {
  const m = String(spec || '').match(/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/)
  return m ? m[1] : null
}

async function getLockfile(auth, tag) {
  if (lockfileCache.has(tag)) return lockfileCache.get(tag)
  const meta = await githubContents(auth, 'pnpm-lock.yaml', tag)
  if (!meta) throw new Error(`pnpm-lock.yaml not found at ${tag}`)
  let text
  if (meta.content && meta.encoding === 'base64') {
    text = Buffer.from(meta.content, 'base64').toString('utf8')
  } else {
    const blobUrl = `https://api.github.com/repos/${S.DSH_REPO}/git/blobs/${meta.sha}`
    const res = await requestText(blobUrl, {
      headers: ghHeaders(auth, { Accept: 'application/vnd.github.raw' }),
      timeout: 60_000,
      retries: 2,
    })
    if (!res.ok) throw new Error(`GitHub blob HTTP ${res.status} for pnpm-lock.yaml@${tag}`)
    text = res.text
  }
  const value = {
    meta: {
      path: 'pnpm-lock.yaml',
      url: meta.html_url || `https://github.com/${S.DSH_REPO}/blob/${tag}/pnpm-lock.yaml`,
      blob_sha: meta.sha,
      size: meta.size ?? null,
      sha256: createHash('sha256').update(text).digest('hex'),
    },
    text,
    tracked_packages: parseLockfileTracked(text),
    electron_versions: parseElectronVersions(text),
  }
  lockfileCache.set(tag, value)
  return value
}

async function fetchReleases(auth) {
  const errors = []

  // Recent releases (metadata only; reviewed release bodies are stored below).
  let recent = []
  try {
    const list = await requestJson(`${S.DSH_RELEASES_API}?per_page=10`, {
      headers: ghHeaders(auth),
      timeout: 30_000,
      retries: 2,
    })
    recent = (Array.isArray(list) ? list : []).map((r) => ({
      tag_name: r.tag_name,
      name: r.name || null,
      html_url: r.html_url,
      published_at: r.published_at || r.created_at || null,
      prerelease: Boolean(r.prerelease),
      draft: Boolean(r.draft),
    }))
  } catch (err) {
    errors.push({ step: 'recent_releases', error: String(err.message || err).slice(0, 240) })
    warn(`recent DSH releases fetch failed (non-fatal): ${String(err.message || err).slice(0, 200)}`)
  }

  // Published repository security advisories (empty list on a clean repo).
  let repoAdvisories = { status: null, url: S.DSH_ADVISORIES_API, count: 0, items: [], errors: [] }
  try {
    const res = await requestText(`${S.DSH_ADVISORIES_API}?per_page=100`, {
      headers: ghHeaders(auth),
      timeout: 30_000,
      retries: 2,
    })
    repoAdvisories.status = res.status
    if (res.ok) {
      const parsed = JSON.parse(res.text)
      const items = (Array.isArray(parsed) ? parsed : []).map((a) => ({
        ghsa_id: a.ghsa_id || null,
        cve_id: a.cve_id || null,
        summary: a.summary || '',
        severity: a.severity || null,
        published_at: a.published_at || null,
        html_url: a.html_url || null,
        vulnerabilities: (a.vulnerabilities || []).map((v) => ({
          package: v.package || null,
          vulnerable_version_range: v.vulnerable_version_range || null,
          first_patched_version: v.first_patched_version || null,
        })),
      }))
      repoAdvisories = { ...repoAdvisories, count: items.length, items }
    } else {
      repoAdvisories.errors.push(`HTTP ${res.status}: ${res.text.slice(0, 160).replace(/\s+/g, ' ')}`)
      warn(`repository security-advisories endpoint returned HTTP ${res.status} (non-fatal)`)
    }
  } catch (err) {
    repoAdvisories.errors.push(String(err.message || err).slice(0, 240))
    warn('repository security-advisories fetch failed (non-fatal)')
  }

  // Reviewed releases: release notes, tag commit, package.json, lockfile + OSV.
  const reviewed = {}
  for (const { tag } of S.DSH_RELEASE_REVIEWS) {
    let release
    try {
      release = await requestJson(`${S.DSH_RELEASES_API}/tags/${encodeURIComponent(tag)}`, {
        headers: ghHeaders(auth),
        timeout: 30_000,
        retries: 2,
      })
    } catch (err) {
      const fallback = recent.find((r) => r.tag_name === tag)
      if (!fallback) throw new Error(`reviewed DSH release ${tag} not found: ${String(err.message || err).slice(0, 200)}`)
      release = fallback
    }
    const reviewErrors = []
    let tagCommit = null
    try {
      const ref = await requestJson(`https://api.github.com/repos/${S.DSH_REPO}/git/ref/tags/${encodeURIComponent(tag)}`, {
        headers: ghHeaders(auth),
        timeout: 30_000,
        retries: 2,
      })
      if (ref?.object?.type === 'tag') {
        const annotated = await requestJson(`https://api.github.com/repos/${S.DSH_REPO}/git/tags/${ref.object.sha}`, {
          headers: ghHeaders(auth),
          timeout: 30_000,
          retries: 2,
        })
        tagCommit = annotated?.object?.sha || null
      } else {
        tagCommit = ref?.object?.sha || null
      }
    } catch (err) {
      reviewErrors.push({ step: 'tag_ref', error: String(err.message || err).slice(0, 200) })
    }

    let packageJson = null
    try {
      const pkgMeta = await githubContents(auth, 'package.json', tag)
      if (pkgMeta?.content) {
        const parsed = JSON.parse(Buffer.from(pkgMeta.content, 'base64').toString('utf8'))
        packageJson = {
          version: parsed.version || null,
          engines: parsed.engines || null,
          url: pkgMeta.html_url || `https://github.com/${S.DSH_REPO}/blob/${tag}/package.json`,
        }
      }
    } catch (err) {
      reviewErrors.push({ step: 'package_json', error: String(err.message || err).slice(0, 200) })
    }

    let lock = null
    try {
      const lf = await getLockfile(auth, tag)
      const keys = Object.entries(lf.tracked_packages).flatMap(([pkg, versions]) =>
        versions.map((version) => ({ pkg, version })),
      )
      const osvEntries = await mapLimit(keys, 4, async ({ pkg, version }) => {
        const key = `${pkg}@${version}`
        try {
          const json = await osvQuery(pkg, version)
          return [key, { package: pkg, version, ids: [...new Set((json.vulns || []).map((v) => v.id))].sort() }]
        } catch (err) {
          return [key, { package: pkg, version, error: String(err.message || err).slice(0, 200) }]
        }
      })
      lock = {
        ...lf.meta,
        tracked_packages: lf.tracked_packages,
        electron_versions: lf.electron_versions,
        osv: Object.fromEntries(osvEntries.sort(([a], [b]) => a.localeCompare(b))),
      }
    } catch (err) {
      throw new Error(`reviewed DSH release ${tag}: lockfile verification failed: ${String(err.message || err).slice(0, 240)}`)
    }

    reviewed[tag] = {
      tag,
      name: release.name || null,
      html_url: release.html_url || `https://github.com/${S.DSH_REPO}/releases/tag/${tag}`,
      published_at: release.published_at || null,
      created_at: release.created_at || null,
      prerelease: Boolean(release.prerelease),
      tag_commit: tagCommit,
      commit_url: tagCommit ? `https://github.com/${S.DSH_REPO}/commit/${tagCommit}` : null,
      release_body: release.body || '',
      package_json: packageJson,
      lockfile: lock,
      errors: reviewErrors,
    }
    log(
      `DSH release ${tag}: reviewed ${Object.keys(lock.tracked_packages).length} tracked lockfile packages; repository advisories=${repoAdvisories.count}`,
    )
  }

  // Runtime matrix: Electron/Node version for each DSH release tag with a
  // Desktop app (published tag package.json + key-tag lockfiles + Electron
  // release metadata).
  const runtimeVersions = []
  const matrixErrors = []
  try {
    const seen = new Set()
    for (let page = 1; page <= 3; page++) {
      const tags = await requestJson(`${S.DSH_TAGS_API}?per_page=100&page=${page}`, {
        headers: ghHeaders(auth),
        timeout: 30_000,
        retries: 2,
      })
      if (!Array.isArray(tags) || tags.length === 0) break
      for (const t of tags) {
        if (!t?.name || !t.name.startsWith('dsh-v') || seen.has(t.name)) continue
        seen.add(t.name)
        const version = t.name.slice('dsh-v'.length)
        const cmp = compareVersionSafe(version, S.DSH_RUNTIME_TAG_MIN)
        if (cmp === null || cmp < 0) continue
        runtimeVersions.push(version)
      }
      if (tags.length < 100) break
    }
  } catch (err) {
    matrixErrors.push({ step: 'tags_list', error: String(err.message || err).slice(0, 240) })
    warn('DSH tags list fetch failed (runtime matrix may be incomplete)')
  }
  runtimeVersions.sort((a, b) => compareVersionSafe(a, b) ?? a.localeCompare(b))

  const desktopEntries = []
  for (const version of runtimeVersions) {
    const tag = `dsh-v${version}`
    try {
      const meta = await githubContents(auth, 'apps/desktop/package.json', tag)
      if (!meta?.content) continue
      const pkg = JSON.parse(Buffer.from(meta.content, 'base64').toString('utf8'))
      const spec = pkg.devDependencies?.electron ?? pkg.dependencies?.electron ?? null
      if (typeof spec !== 'string') continue
      desktopEntries.push({
        tag,
        dsh_version: version,
        release_url: `https://github.com/${S.DSH_REPO}/releases/tag/${tag}`,
        electron_specifier: spec,
      })
    } catch (err) {
      matrixErrors.push({ step: `desktop_package:${tag}`, error: String(err.message || err).slice(0, 200) })
    }
  }

  // Electron release metadata -> bundled Node.js version.
  const electronMeta = { source: S.ELECTRON_RELEASES_URL, versions: {}, errors: [] }
  try {
    const list = await requestJson(S.ELECTRON_RELEASES_URL, {
      headers: { 'User-Agent': 'dsh-advisory-feed/0.1', Accept: 'application/json' },
      timeout: 60_000,
      retries: 2,
    })
    const wanted = new Set(desktopEntries.map((e) => parseElectronSpecifier(e.electron_specifier)).filter(Boolean))
    for (const entry of Array.isArray(list) ? list : []) {
      if (wanted.has(entry.version)) {
        electronMeta.versions[entry.version] = {
          date: entry.date || null,
          node: entry.node || null,
          chrome: entry.chrome || null,
        }
      }
    }
  } catch (err) {
    electronMeta.errors.push(String(err.message || err).slice(0, 240))
    warn('Electron release metadata fetch failed (Node mapping may be incomplete)')
  }

  const lockfileTagSet = new Set(S.DSH_RUNTIME_LOCKFILE_TAGS)
  for (const entry of desktopEntries) {
    if (reviewed[entry.tag]?.lockfile?.electron_versions?.length) {
      entry.electron_versions = reviewed[entry.tag].lockfile.electron_versions
      entry.electron_source = 'lockfile'
      entry.lockfile_url = reviewed[entry.tag].lockfile.url
    } else if (lockfileTagSet.has(entry.tag)) {
      try {
        const lf = await getLockfile(auth, entry.tag)
        entry.electron_versions = lf.electron_versions
        entry.electron_source = 'lockfile'
        entry.lockfile_url = lf.meta.url
      } catch (err) {
        matrixErrors.push({ step: `runtime_lockfile:${entry.tag}`, error: String(err.message || err).slice(0, 200) })
      }
    }
    if (!entry.electron_versions?.length) {
      const specVersion = parseElectronSpecifier(entry.electron_specifier)
      entry.electron_versions = specVersion ? [specVersion] : []
      entry.electron_source = 'package.json specifier'
    }
    entry.electron_version = entry.electron_versions[entry.electron_versions.length - 1] || null
    entry.node_version = entry.electron_version ? electronMeta.versions[entry.electron_version]?.node || null : null
  }

  const out = {
    fetched_at: FETCHED_AT,
    source:
      'GitHub Releases API + repository security advisories + release-tag package.json/pnpm-lock.yaml + Electron release metadata',
    repo: S.DSH_REPO,
    releases: recent,
    repo_security_advisories: repoAdvisories,
    reviewed,
    runtime_matrix: {
      tags_api: S.DSH_TAGS_API,
      tag_min: S.DSH_RUNTIME_TAG_MIN,
      electron_releases_url: S.ELECTRON_RELEASES_URL,
      electron_versions: electronMeta.versions,
      electron_errors: electronMeta.errors,
      tags: desktopEntries,
      errors: matrixErrors,
    },
    errors,
  }
  writeJson('releases.json', out)
  const electronBeforeFix = desktopEntries.filter((e) => {
    const cmp = e.electron_version ? compareVersionSafe(e.electron_version, '44.9.1') : null
    return cmp !== null && cmp < 0
  }).length
  log(
    `DSH runtime matrix: ${desktopEntries.length} Desktop release tags (${electronBeforeFix} with Electron < 44.9.1); reviewed releases: ${Object.keys(reviewed).length}`,
  )
  return out
}

async function fetchDiscussions(auth, repoChecks) {
  if (!auth.token) {
    throw new Error(
      'GitHub Discussions GraphQL requires a token. Set GH_TOKEN/GITHUB_TOKEN or ensure 00-live/_key.mjs can load the workspace PAT.',
    )
  }
  const fields = `
    number
    title
    url
    createdAt
    updatedAt
    category { name }
    author { login }
    comments(first: 20) {
      totalCount
      nodes { createdAt author { login } }
    }
  `
  const aliases = S.DISCUSSION_NUMBERS.map((n) => `d${n}: discussion(number: ${n}) { ${fields} }`).join('\n')
  const query = `query { repository(owner: "deepseek-ai", name: "deepseek-harness") { ${aliases} } }`
  const data = await gql(auth, query)
  const repo = data.repository
  const discussions = {}
  for (const n of S.DISCUSSION_NUMBERS) {
    const d = repo[`d${n}`]
    if (!d) throw new Error(`Discussion #${n} not found or inaccessible`)
    const commentNodes = d.comments?.nodes || []
    const lastComment =
      commentNodes.length > 0
        ? [...commentNodes].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))[0]
        : null
    discussions[String(n)] = {
      number: d.number,
      title: d.title,
      url: d.url,
      created_at: d.createdAt,
      updated_at: d.updatedAt,
      category: d.category?.name || null,
      author: d.author?.login || null,
      comments: {
        total_count: d.comments?.totalCount ?? 0,
        last_comment_at: lastComment?.createdAt || null,
        last_comment_author: lastComment?.author?.login || null,
      },
    }
  }
  log(`Discussions: fetched ${Object.keys(discussions).length} threads (metadata only; bodies not persisted)`)

  let discovery = null
  try {
    const q = `query($q: String!) {
      search(query: $q, type: DISCUSSION, first: 50) {
        discussionCount
        nodes { ... on Discussion { number title url createdAt category { name } } }
      }
    }`
    const s = await gql(auth, q, { q: S.DISCUSSION_SEARCH_QUERY })
    discovery = {
      query: S.DISCUSSION_SEARCH_QUERY,
      discussion_count: s.search.discussionCount,
      sampled: (s.search.nodes || []).map((d) => ({
        number: d.number,
        title: d.title,
        url: d.url,
        created_at: d.createdAt,
        category: d.category?.name || null,
      })),
    }
  } catch (err) {
    discovery = { query: S.DISCUSSION_SEARCH_QUERY, error: String(err.message || err).slice(0, 240) }
    warn('discussion search failed (non-fatal)')
  }

  const out = {
    fetched_at: FETCHED_AT,
    source: 'GitHub Discussions GraphQL (metadata only; bodies not persisted)',
    repo: S.UPSTREAM_REPO,
    repo_state: repoChecks,
    discovery,
    discussions,
  }
  writeJson('discussions.json', out)
  return out
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
async function main() {
  mkdirSync(RAW_DIR, { recursive: true })
  const auth = await loadGitHubAuth()
  log(`GitHub auth: ${auth.token ? 'authenticated' : 'anonymous'} (source: ${auth.source})`)
  if (!auth.token) {
    warn('GitHub token unavailable: GraphQL Discussions fetch will fail; REST endpoints use anonymous rate limits')
  }

  const nvd = await fetchNvd()
  const { osv, coverage } = await fetchOsv()
  const ghsa = await fetchGhsa(auth)
  const repoChecks = await fetchRepoChecks(auth)
  const discussions = await fetchDiscussions(auth, repoChecks)
  const releases = await fetchReleases(auth)

  const metadata = {
    fetched_at: FETCHED_AT,
    fetched_date: FETCHED_DATE,
    feed_version: S.FEED_VERSION,
    tool: 'cve-feed/scripts/fetch.mjs',
    node_version: process.version,
    sources: [
      {
        id: 'nvd',
        name: 'NIST NVD API 2.0',
        endpoint: S.NVD_API_BASE,
        queries: nvd.queries.map((q) => ({ name: q.name, total_results: q.total_results })),
        direct_cves: nvd.direct.map((d) => d.id),
        cve_count: Object.keys(nvd.cves).length,
      },
      {
        id: 'ghsa',
        name: 'GitHub Security Advisories REST API + github/advisory-database code search',
        endpoint: 'https://api.github.com/advisories/{ghsa_id}',
        advisory_db: 'github/advisory-database',
        ghsa_count: Object.keys(ghsa.advisories).length,
        discovery_queries: ghsa.discovery.queries.map((q) => ({ query: q.query, total_count: q.total_count ?? null, error: q.error || null })),
      },
      {
        id: 'osv',
        name: 'OSV API',
        endpoint: S.OSV_API_URL,
        pinned_query_count: osv.pinned_queries.length,
        community_packages_checked: Object.keys(coverage.community).length,
        official_packages_checked: Object.keys(coverage.official).length,
      },
      {
        id: 'discussions',
        name: 'GitHub Discussions GraphQL',
        endpoint: 'https://api.github.com/graphql',
        repo: S.UPSTREAM_REPO,
        thread_count: Object.keys(discussions.discussions).length,
        search_query: S.DISCUSSION_SEARCH_QUERY,
        search_discussion_count: discussions.discovery?.discussion_count ?? null,
        bodies_persisted: false,
      },
      {
        id: 'releases',
        name: 'GitHub Releases + repository security advisories + release-tag package.json/pnpm-lock.yaml + Electron release metadata',
        endpoint: S.DSH_RELEASES_API,
        repo: S.DSH_REPO,
        reviewed_releases: Object.keys(releases.reviewed),
        repo_security_advisories_count: releases.repo_security_advisories.count ?? null,
        repo_security_advisories_status: releases.repo_security_advisories.status ?? null,
        runtime_desktop_tags: releases.runtime_matrix.tags.length,
        runtime_lockfile_tags: S.DSH_RUNTIME_LOCKFILE_TAGS,
        lockfile_tracked_packages: S.DSH_LOCKFILE_TRACKED_PACKAGES,
        electron_releases_url: S.ELECTRON_RELEASES_URL,
        errors: [
          ...(releases.errors || []).map((e) => e.step),
          ...(releases.runtime_matrix.errors || []).map((e) => e.step),
          ...(releases.runtime_matrix.electron_errors || []).map(() => 'electron_releases'),
        ],
      },
    ],
    credentials: {
      github: { mode: auth.token ? 'authenticated' : 'anonymous', source: auth.source },
      nvd_api_key: Boolean(process.env.NVD_API_KEY),
    },
    token_policy:
      'Credentials are loaded at runtime only. Values are never printed, echoed, or written to raw/, advisories.json, reports, or tests.',
  }
  writeJson('metadata.json', metadata)
  log(`done at ${FETCHED_AT} (snapshot date ${FETCHED_DATE})`)
  log('next: node scripts/build.mjs')
}

main().catch((err) => {
  console.error('[fetch][error]', err?.message || err)
  process.exit(1)
})
