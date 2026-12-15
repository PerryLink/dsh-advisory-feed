#!/usr/bin/env node
// DSH plugin-level advisory feed — query CLI.
//
// Usage:
//   node query.mjs list [--scope <scope>] [--severity <severity>] [--plugin-level] [--json]
//   node query.mjs query <term> [--scope ...] [--severity ...] [--plugin-level] [--json]
//   node query.mjs check <package>[@<version>] [--json] [--fail-on-affected]
//   node query.mjs report [--out <file>]
//   node query.mjs stats
//   node query.mjs --help
//
// Global options: --feed <path> (default: ./advisories.json), --json.
// Exit codes: 0 success; 1 affected with --fail-on-affected; 2 usage/errors.

import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import {
  FEED_PATH,
  loadFeed,
  findAdvisories,
  checkPackage,
  filterAdvisories,
  renderCheckText,
  renderListText,
  renderMarkdownReport,
} from './lib/feed.mjs'
import { SCOPES, SEVERITIES } from './lib/validate.mjs'

const HELP = `DSH plugin-level CVE / advisory / recall feed — query CLI

Usage:
  node query.mjs list [--scope <scope>] [--severity <severity>] [--plugin-level] [--json]
  node query.mjs query <term> [--scope ...] [--severity ...] [--plugin-level] [--json]
  node query.mjs check <package>[@<version>] [--json] [--fail-on-affected]
  node query.mjs report [--out <file>]
  node query.mjs stats
  node query.mjs --help

Commands:
  list     List advisories in the feed (optionally filtered)
  query    Search advisories by package/plugin name, CVE/GHSA ID, title, keyword
  check    Check a package (and optional version) against published affected ranges.
           For @deepseek-ai/dsh, also lists dependency/runtime advisories whose
           public reports or release-tag verification name that exact DSH version.
  report   Render the full Markdown report (stdout, or --out <file>)
  stats    Print snapshot coverage JSON

Options:
  --scope <scope>        Filter by scope: ${SCOPES.join(', ')}
  --severity <severity>  Filter by severity: ${SEVERITIES.join(', ')}
  --plugin-level         Only plugin-level entries (plugin / plugin_runtime / plugin_ecosystem)
  --out <file>           report: write Markdown to file
  --json                 Machine-readable JSON output (list / query / check)
  --fail-on-affected     check: exit 1 when the version is affected or exposed
  --feed <file>          Use an alternate advisories.json (default: ./advisories.json)
  -h, --help             Show this help

Examples:
  node query.mjs list --scope plugin_runtime
  node query.mjs query sharp
  node query.mjs check @deepseek-ai/dsh@0.3.0-rc.1
  node query.mjs check @deepseek-ai/dsh@0.3.0-rc.2
  node query.mjs check @deepseek-ai/dsh@0.1.1-rc.2
  node query.mjs check zod@4.4.3
  node query.mjs check zod@4.6.6
  node query.mjs report --out reports/advisories-2026-12-15.md

Note: the feed is advisory-only. "not-matched" does not mean a version is safe,
and absence of an entry is not a security conclusion.
`

const options = {
  json: { type: 'boolean', default: false },
  out: { type: 'string' },
  scope: { type: 'string' },
  severity: { type: 'string' },
  'plugin-level': { type: 'boolean', default: false },
  'fail-on-affected': { type: 'boolean', default: false },
  feed: { type: 'string' },
  help: { type: 'boolean', short: 'h', default: false },
  version: { type: 'boolean', default: false },
}

function parseCli(argv) {
  return parseArgs({ args: argv, options, allowPositionals: true })
}

function fail(msg, code = 2) {
  console.error(`query: ${msg}`)
  process.exit(code)
}

function validateFilters(values) {
  if (values.scope && !SCOPES.includes(values.scope)) fail(`invalid --scope "${values.scope}" (allowed: ${SCOPES.join(', ')})`)
  if (values.severity && !SEVERITIES.includes(values.severity)) fail(`invalid --severity "${values.severity}" (allowed: ${SEVERITIES.join(', ')})`)
}

function main() {
  let parsed
  try {
    parsed = parseCli(process.argv.slice(2))
  } catch (err) {
    console.error(`query: ${err.message}`)
    console.error('Run "node query.mjs --help" for usage.')
    process.exit(2)
  }
  const { values, positionals } = parsed

  if (values.help || positionals[0] === 'help') {
    process.stdout.write(HELP)
    return
  }
  if (values.version) {
    console.log('dsh-advisory-feed 0.1.0')
    return
  }

  const command = positionals[0]
  const feedPath = values.feed ? resolve(values.feed) : process.env.DSH_ADVISORY_FEED ? resolve(process.env.DSH_ADVISORY_FEED) : FEED_PATH
  let feed
  try {
    feed = loadFeed(feedPath)
  } catch (err) {
    fail(`cannot load feed at ${feedPath}: ${err.message}`)
  }

  if (!command) {
    process.stdout.write(HELP)
    return
  }

  validateFilters(values)
  const filters = {
    ...(values.scope ? { scope: values.scope } : {}),
    ...(values.severity ? { severity: values.severity } : {}),
    ...(values['plugin-level'] ? { pluginLevel: true } : {}),
  }

  if (command === 'list') {
    const list = filterAdvisories(feed, filters)
    if (values.json) {
      process.stdout.write(`${JSON.stringify({ snapshot_date: feed.snapshot_date, generated_at: feed.generated_at, count: list.length, advisories: list }, null, 2)}\n`)
    } else {
      console.log(`Snapshot ${feed.snapshot_date} — ${feed.title}`)
      console.log(renderListText(list, 'Advisories'))
      console.log('')
      console.log('Advisory-only: absence of an entry is not evidence of safety; see README.md for methodology.')
    }
    return
  }

  if (command === 'query') {
    const term = positionals.slice(1).join(' ')
    if (!term) fail('query requires a search term, e.g. "node query.mjs query sharp"')
    const list = findAdvisories(feed, term, filters)
    if (values.json) {
      process.stdout.write(`${JSON.stringify({ query: term, snapshot_date: feed.snapshot_date, count: list.length, advisories: list }, null, 2)}\n`)
    } else {
      console.log(`Query: "${term}" — snapshot ${feed.snapshot_date}`)
      console.log(renderListText(list, 'Matches'))
      if (list.length === 0) console.log('No matching advisories. This is not evidence of safety; the feed is a seed snapshot of reviewed public sources.')
    }
    return
  }

  if (command === 'check') {
    const spec = positionals[1]
    if (!spec) fail('check requires <package>[@<version>], e.g. "node query.mjs check @deepseek-ai/dsh@0.3.0-rc.2"')
    let result
    try {
      result = checkPackage(feed, spec)
    } catch (err) {
      fail(err.message)
    }
    if (values.json) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    } else {
      process.stdout.write(`${renderCheckText(result)}\n`)
    }
    if (values['fail-on-affected'] && result.version !== null) {
      const affected = result.groups.affected.length + result.dependencyExposures.length
      if (affected > 0) process.exit(1)
    }
    return
  }

  if (command === 'report') {
    const md = renderMarkdownReport(feed)
    if (values.out) {
      const outPath = resolve(values.out)
      mkdirSync(dirname(outPath), { recursive: true })
      writeFileSync(outPath, md)
      console.log(`wrote Markdown report: ${outPath} (${Buffer.byteLength(md)} bytes)`)
    } else {
      process.stdout.write(md)
    }
    return
  }

  if (command === 'stats') {
    process.stdout.write(`${JSON.stringify({ snapshot_date: feed.snapshot_date, generated_at: feed.generated_at, coverage: feed.coverage, key_findings: feed.key_findings }, null, 2)}\n`)
    return
  }

  fail(`unknown command "${command}". Run "node query.mjs --help" for usage.`)
}

main()
