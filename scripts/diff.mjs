#!/usr/bin/env node
// Compare two advisory feed snapshots and report new, changed and removed
// entries. Intended for monthly/refresh reviews and CI change summaries.
//
// Usage:
//   node scripts/diff.mjs --base old.json --head advisories.json
//   node scripts/diff.mjs --base-ref HEAD --head advisories.json
//   node scripts/diff.mjs --since 2026-12-01 --head advisories.json   # standalone summary
//   node scripts/diff.mjs --base old.json --head advisories.json --out reports/changes.md
//
// Exit codes: 0 success; 1 gate failed (--fail-on-new / --fail-on-changes); 2 error.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { dirname, resolve } from 'node:path'
import { parseArgs } from 'node:util'

const HELP = `DSH advisory feed — snapshot diff

Usage:
  node scripts/diff.mjs [options]

Options:
  --base <file>         Baseline feed JSON (e.g. an archived advisories.json)
  --base-label <text>   Human-readable label for the baseline in the report
  --base-ref <rev>      Baseline from git (git show <rev>:advisories.json)
                        Default: HEAD when neither --base nor --base-ref is set
  --head <file>         Current feed JSON (default: advisories.json)
  --since <YYYY-MM-DD>  For new entries, only list those with discovered_date >= date.
                        With no readable baseline, lists entries discovered since date.
  --out <file>          Write the Markdown change report to a file
  --json                Print machine-readable JSON instead of Markdown
  --fail-on-new         Exit 1 when new entries are found
  --fail-on-changes     Exit 1 when new/changed/removed entries are found
  -h, --help            Show this help

Comparison semantics:
  - New: present in --head but not in --base.
  - Changed: present in both, with any material advisory field differing
    (snapshot timestamps and OSV-fetch wording are not advisory fields).
  - Removed: present in --base but not in --head.
  - --since filters new entries by discovered_date; changed/removed entries are
    always listed because they are changes against the baseline.
  - This report is a change summary, not a safety conclusion.
`

const options = {
  base: { type: 'string' },
  'base-label': { type: 'string' },
  'base-ref': { type: 'string' },
  head: { type: 'string', default: 'advisories.json' },
  since: { type: 'string' },
  out: { type: 'string' },
  json: { type: 'boolean', default: false },
  'fail-on-new': { type: 'boolean', default: false },
  'fail-on-changes': { type: 'boolean', default: false },
  help: { type: 'boolean', short: 'h', default: false },
}

const DIFF_FIELDS = [
  'title',
  'summary',
  'kind',
  'scope',
  'plugin_level',
  'target_plugin',
  'package',
  'affected_versions',
  'affected_ranges',
  'version_matching',
  'fixed_version',
  'fixed_versions',
  'severity',
  'cvss',
  'cwe',
  'sources',
  'discovered_date',
  'verification_status',
  'verification_notes',
  'disclosure_status',
  'disclosure_notes',
  'vendor_response',
  'recall_advice',
  'replacement',
  'yank_available',
  'dsh_exposure',
  'related_ids',
  'notes',
]

function fail(msg) {
  console.error(`diff: ${msg}`)
  process.exit(2)
}

function parse() {
  try {
    return parseArgs({ args: process.argv.slice(2), options, allowPositionals: false })
  } catch (err) {
    console.error(`diff: ${err.message}`)
    console.error('Run "node scripts/diff.mjs --help" for usage.')
    process.exit(2)
  }
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    fail(`cannot read feed ${path}: ${err.message}`)
  }
}

function gitShowFeed(ref) {
  const r = spawnSync('git', ['show', `${ref}:advisories.json`], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, windowsHide: true })
  if (r.status !== 0) return null
  try {
    return JSON.parse(r.stdout)
  } catch {
    return null
  }
}

function stable(value) {
  return JSON.stringify(value ?? null)
}

function short(value, max = 180) {
  const text = typeof value === 'string' ? value : JSON.stringify(value)
  if (text === undefined) return 'undefined'
  return text.length > max ? `${text.slice(0, max - 1)}…` : text
}

function stringChange(before, after, max = 200) {
  if (typeof before !== 'string' || typeof after !== 'string') return `${short(before, max)} -> ${short(after, max)}`
  let start = 0
  while (start < before.length && start < after.length && before[start] === after[start]) start++
  let end = 0
  while (
    end < before.length - start &&
    end < after.length - start &&
    before[before.length - 1 - end] === after[after.length - 1 - end]
  ) {
    end++
  }
  const removed = before.slice(start, before.length - end)
  const added = after.slice(start, after.length - end)
  const contextBefore = before.slice(Math.max(0, start - 36), start)
  const contextAfter = before.slice(before.length - end, before.length - end + 36)
  return short(`…${contextBefore}[-${removed || '∅'}+${added || '∅'}]${contextAfter}…`, max)
}

function describeChange(field, before, after) {
  if (field === 'sources' && Array.isArray(before) && Array.isArray(after)) {
    const beforeUrls = new Set(before.map((s) => s.url))
    const afterUrls = new Set(after.map((s) => s.url))
    const added = [...afterUrls].filter((u) => !beforeUrls.has(u))
    const removed = [...beforeUrls].filter((u) => !afterUrls.has(u))
    const parts = []
    if (added.length) parts.push(`+ ${added.join(', ')}`)
    if (removed.length) parts.push(`- ${removed.join(', ')}`)
    return short(parts.join('; ') || `${before.length} -> ${after.length} sources`)
  }
  if (field === 'dsh_exposure' && before && after && typeof before === 'object' && typeof after === 'object') {
    const parts = []
    for (const key of ['status', 'reported_versions', 'verified_versions', 'verified_fixed_versions', 'pinned_version', 'pinned_in', 'sources']) {
      if (stable(before[key]) !== stable(after[key])) {
        if (typeof before[key] === 'string' || typeof after[key] === 'string') {
          parts.push(`${key}: ${stringChange(before[key], after[key], 180)}`)
        } else {
          parts.push(`${key}: ${short(before[key], 70)} -> ${short(after[key], 70)}`)
        }
      }
    }
    return short(parts.join('; ') || 'exposure metadata changed', 360)
  }
  if (field === 'package' && before && after && typeof before === 'object') {
    const keys = new Set([...Object.keys(before), ...Object.keys(after)])
    const parts = []
    for (const k of keys) {
      if (stable(before[k]) === stable(after[k])) continue
      if (typeof before[k] === 'string' || typeof after[k] === 'string') parts.push(`${k}: ${stringChange(before[k], after[k], 160)}`)
      else parts.push(`${k}: ${short(before[k], 60)} -> ${short(after[k], 60)}`)
    }
    return short(parts.join('; ') || 'package metadata changed', 320)
  }
  if (typeof before === 'string' || typeof after === 'string') return stringChange(before, after)
  return `${short(before)} -> ${short(after)}`
}

function diffFeeds(base, head, since) {
  const baseById = new Map((base?.advisories || []).map((a) => [a.id, a]))
  const headById = new Map((head.advisories || []).map((a) => [a.id, a]))
  const newAll = (head.advisories || []).filter((a) => !baseById.has(a.id))
  const newEntries = since ? newAll.filter((a) => a.discovered_date >= since) : newAll
  const removed = (base.advisories || []).filter((a) => !headById.has(a.id))

  const changed = []
  let unchanged = 0
  for (const a of head.advisories || []) {
    const b = baseById.get(a.id)
    if (!b) continue
    const changedFields = []
    for (const field of DIFF_FIELDS) {
      if (stable(a[field]) !== stable(b[field])) {
        changedFields.push({ field, before: b[field], after: a[field], description: describeChange(field, b[field], a[field]) })
      }
    }
    if (changedFields.length > 0) changed.push({ id: a.id, scope: a.scope, changed_fields: changedFields })
    else unchanged++
  }
  changed.sort((x, y) => x.id.localeCompare(y.id))
  removed.sort((x, y) => x.id.localeCompare(y.id))

  const compact = (a) => ({
    id: a.id,
    scope: a.scope,
    plugin_level: a.plugin_level,
    severity: a.severity,
    discovered_date: a.discovered_date,
    fixed_version: a.fixed_version,
    title: a.title,
    source_count: a.sources?.length ?? 0,
  })

  return {
    summary: {
      new: newEntries.length,
      new_total: newAll.length,
      changed: changed.length,
      removed: removed.length,
      unchanged,
    },
    new_entries: newEntries.map(compact),
    new_entries_excluded_by_since: newAll.length - newEntries.length,
    changed_entries: changed,
    removed_entries: removed.map(compact),
    unchanged_count: unchanged,
  }
}

function metadataDiff(base, head) {
  const out = []
  if (!base) return out
  if (base.snapshot_date !== head.snapshot_date) out.push({ field: 'snapshot_date', before: base.snapshot_date, after: head.snapshot_date })
  if (base.generated_at !== head.generated_at) out.push({ field: 'generated_at', before: base.generated_at, after: head.generated_at })
  for (const key of ['total_advisories', 'plugin_level_entries', 'plugin_specific_entries', 'nvd_dsh_cves_observed', 'dependency_advisories', 'discussion_reports']) {
    const b = base.coverage?.[key]
    const a = head.coverage?.[key]
    if (stable(b) !== stable(a)) out.push({ field: `coverage.${key}`, before: b, after: a })
  }
  for (const dim of ['by_scope', 'by_severity', 'by_kind']) {
    if (stable(base.coverage?.[dim]) !== stable(head.coverage?.[dim])) {
      out.push({ field: `coverage.${dim}`, before: base.coverage?.[dim], after: head.coverage?.[dim] })
    }
  }
  const baseReleases = (base.release_review?.reviewed_releases || []).map((r) => r.tag)
  const headReleases = (head.release_review?.reviewed_releases || []).map((r) => r.tag)
  if (stable(baseReleases) !== stable(headReleases)) out.push({ field: 'release_review.reviewed_releases', before: baseReleases, after: headReleases })
  if (base.key_findings?.length !== head.key_findings?.length) {
    out.push({ field: 'key_findings.length', before: base.key_findings?.length, after: head.key_findings?.length })
  }
  return out
}

function renderMarkdown(result) {
  const { baseLabel, headLabel, head, since, diff, metadataChanges, standalone } = result
  const L = []
  L.push('# DSH Advisory Feed — Change Report')
  L.push('')
  L.push(`> **Head:** ${head.feed_id || 'dsh-advisory-feed'} ${head.feed_version || ''} · snapshot \`${head.snapshot_date}\` · ${head.advisories?.length ?? 0} entries`)
  L.push(`> **Baseline:** ${baseLabel || '(none — standalone --since summary)'}`)
  if (since) L.push(`> **Since filter:** new entries with \`discovered_date >= ${since}\``)
  L.push('>')
  L.push('> This is a change summary, not a safety conclusion. Absence of a change is not evidence of safety.')
  L.push('')
  L.push('## Summary')
  L.push('')
  L.push('| Change | Count |')
  L.push('|---|---|')
  L.push(`| New entries | ${diff.summary.new}${since && diff.summary.new_total !== diff.summary.new ? ` (of ${diff.summary.new_total} new; ${diff.new_entries_excluded_by_since} excluded by --since)` : ''} |`)
  L.push(`| Changed entries | ${diff.summary.changed} |`)
  L.push(`| Removed entries | ${diff.summary.removed} |`)
  L.push(`| Unchanged entries | ${diff.summary.unchanged} |`)
  L.push('')

  if (diff.new_entries.length > 0) {
    L.push('## New entries')
    L.push('')
    if (standalone) {
      L.push(`Entries in this snapshot with \`discovered_date >= ${since}\`: ${diff.new_entries.length}.`)
      L.push('')
    }
    L.push('| ID | Scope | `plugin_level` | Severity | Discovered | Fixed | Title |')
    L.push('|---|---|---|---|---|---|---|')
    for (const a of diff.new_entries) {
      L.push(`| ${a.id} | \`${a.scope}\` | ${a.plugin_level ? 'true' : 'false'} | ${a.severity} | ${a.discovered_date} | ${a.fixed_version ?? '—'} | ${String(a.title).replace(/\|/g, '\\|')} |`)
    }
    L.push('')
  } else {
    L.push('## New entries')
    L.push('')
    L.push('None.')
    L.push('')
  }

  if (diff.changed_entries.length > 0) {
    L.push('## Changed entries')
    L.push('')
    L.push('Material fields that differ between baseline and head. Snapshot timestamps are listed separately under metadata.')
    L.push('')
    for (const entry of diff.changed_entries) {
      L.push(`### ${entry.id} (${entry.scope})`)
      L.push('')
      for (const c of entry.changed_fields) {
        L.push(`- \`${c.field}\`: ${c.description}`)
      }
      L.push('')
    }
  } else {
    L.push('## Changed entries')
    L.push('')
    L.push('None.')
    L.push('')
  }

  if (diff.removed_entries.length > 0) {
    L.push('## Removed entries')
    L.push('')
    L.push('| ID | Scope | Severity | Discovered | Title |')
    L.push('|---|---|---|---|---|')
    for (const a of diff.removed_entries) {
      L.push(`| ${a.id} | \`${a.scope}\` | ${a.severity} | ${a.discovered_date} | ${String(a.title).replace(/\|/g, '\\|')} |`)
    }
    L.push('')
  }

  L.push('## Metadata changes')
  L.push('')
  if (metadataChanges.length === 0) {
    L.push('None.')
  } else {
    for (const c of metadataChanges) {
      L.push(`- \`${c.field}\`: ${short(c.before, 120)} -> ${short(c.after, 120)}`)
    }
  }
  L.push('')
  L.push('## Next steps')
  L.push('')
  L.push('- Review new/changed entries against the raw sources before promoting a refreshed snapshot.')
  L.push('- Update `data/curation.mjs`, README counts and snapshot-coupled tests when entries are added or changed.')
  L.push('- Run `node scripts/build.mjs --check && npm test` before committing.')
  L.push('')
  return `${L.join('\n')}\n`
}

function main() {
  const parsed = parse()
  const values = parsed.values
  if (values.help) {
    process.stdout.write(HELP)
    return
  }
  if (values.since && !/^\d{4}-\d{2}-\d{2}$/.test(values.since)) fail('--since must be YYYY-MM-DD')
  if (values.base && values['base-ref']) fail('use either --base or --base-ref, not both')

  const headPath = resolve(values.head)
  const head = readJson(headPath)
  if (!head || !Array.isArray(head.advisories)) fail(`head feed ${headPath} has no advisories array`)

  let base = null
  let baseLabel = null
  let standalone = false
  if (values.base) {
    const basePath = resolve(values.base)
    base = readJson(basePath)
    if (!base || !Array.isArray(base.advisories)) fail(`baseline feed ${basePath} has no advisories array`)
    baseLabel = values['base-label'] || basePath
  } else if (values['base-ref']) {
    base = gitShowFeed(values['base-ref'])
    if (!base) fail(`cannot read advisories.json at git ref ${values['base-ref']}`)
    baseLabel = values['base-label'] || `git:${values['base-ref']}:advisories.json`
  } else {
    base = gitShowFeed('HEAD')
    if (base) baseLabel = values['base-label'] || 'git:HEAD:advisories.json'
    else if (values.since) {
      standalone = true
      baseLabel = null
      base = { advisories: [], snapshot_date: null, generated_at: null }
    } else {
      fail('no baseline found (pass --base <file> or --base-ref <rev>, or use --since for a standalone summary)')
    }
  }

  const diff = standalone
    ? diffFeeds({ advisories: [] }, head, values.since)
    : diffFeeds(base, head, values.since)
  const metadataChanges = standalone ? [] : metadataDiff(base, head)
  const result = { baseLabel, headLabel: headPath, head, since: values.since || null, diff, metadataChanges, standalone }
  const markdown = renderMarkdown(result)

  if (values.json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          base: baseLabel,
          head: headPath,
          since: values.since || null,
          standalone,
          head_snapshot_date: head.snapshot_date,
          summary: diff.summary,
          new_entries: diff.new_entries,
          new_entries_excluded_by_since: diff.new_entries_excluded_by_since,
          changed_entries: diff.changed_entries,
          removed_entries: diff.removed_entries,
          metadata_changes: metadataChanges,
        },
        null,
        2,
      )}\n`,
    )
  } else if (values.out) {
    const outPath = resolve(values.out)
    mkdirSync(dirname(outPath), { recursive: true })
    writeFileSync(outPath, markdown)
    console.log(
      `wrote change report: ${outPath} (new ${diff.summary.new}, changed ${diff.summary.changed}, removed ${diff.summary.removed})`,
    )
  } else {
    process.stdout.write(markdown)
  }

  if (values['fail-on-new'] && diff.summary.new > 0) process.exit(1)
  if (values['fail-on-changes'] && diff.summary.new + diff.summary.changed + diff.summary.removed > 0) process.exit(1)
}

main()
