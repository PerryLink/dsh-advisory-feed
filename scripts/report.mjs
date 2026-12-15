#!/usr/bin/env node
// Write the dated Markdown report for the current feed:
//   reports/advisories-<snapshot_date>.md
//
// Usage:
//   node scripts/report.mjs [--feed advisories.json] [--out <file>] [--help]

import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { loadFeed, renderMarkdownReport } from '../lib/feed.mjs'

const HELP = `DSH advisory feed — write dated Markdown report

Usage:
  node scripts/report.mjs [options]

Options:
  --feed <file>  Feed JSON (default: advisories.json)
  --out <file>   Output path (default: reports/advisories-<snapshot_date>.md)
  -h, --help     Show this help
`

const { values } = parseArgs({
  args: process.argv.slice(2),
  options: {
    feed: { type: 'string', default: 'advisories.json' },
    out: { type: 'string' },
    help: { type: 'boolean', short: 'h', default: false },
  },
  allowPositionals: false,
})

if (values.help) {
  process.stdout.write(HELP)
  process.exit(0)
}

const feedPath = resolve(values.feed)
const feed = loadFeed(feedPath)
const outPath = values.out ? resolve(values.out) : resolve('reports', `advisories-${feed.snapshot_date}.md`)
const markdown = renderMarkdownReport(feed)
mkdirSync(dirname(outPath), { recursive: true })
writeFileSync(outPath, markdown)
console.log(`wrote Markdown report: ${outPath} (${Buffer.byteLength(markdown)} bytes, ${feed.advisories.length} entries, snapshot ${feed.snapshot_date})`)
