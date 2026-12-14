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
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as S from '../data/sources.mjs'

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

Credentials:
  GH_TOKEN (or workspace 00-live/_key.mjs) for GitHub API/GraphQL.
  Optional NVD_API_KEY for faster NVD polling.
  Tokens are loaded at runtime and never printed or written to disk.

Raw output (raw/):
  nvd.json, osv.json, osv-coverage.json, ghsa.json, discussions.json, metadata.json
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
      try {
        const url = `https://api.github.com/search/code?q=${encodeURIComponent(q)}&per_page=100`
        const j = await requestJson(url, { headers: ghHeaders(auth), timeout: 30_000, retries: 1 })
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
