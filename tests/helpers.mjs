import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const FEED_PATH = join(ROOT, 'advisories.json')

export function loadJson(relPath) {
  return JSON.parse(readFileSync(join(ROOT, relPath), 'utf8'))
}

export function runNode(scriptRel, args = [], options = {}) {
  return spawnSync(process.execPath, [join(ROOT, scriptRel), ...args], {
    cwd: options.cwd || ROOT,
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, ...(options.env || {}) },
  })
}

export function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-cve-feed-'))
  if (!resolve(dir).startsWith(resolve(tmpdir()))) {
    throw new Error('unsafe temp directory')
  }
  try {
    return fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
