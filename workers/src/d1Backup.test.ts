import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import path from 'node:path'

const run = (...args: string[]) => spawnSync(process.execPath, ['scripts/d1/backup.mjs', ...args], { cwd: process.cwd(), encoding: 'utf8' })

test('d1:backup refuses before touching Cloudflare: no target, production without the flag, no --out, or --out inside the repo', () => {
  const inRepo = path.resolve(process.cwd(), 'backup-should-not-exist')
  const cases: string[][] = [
    [],
    ['production', '--out', 'C:/elsewhere'],
    ['staging'],
    ['staging', '--out', inRepo],
    ['staging', '--out', './here'],
    ['staging', '--out', inRepo.replace(/^[a-z]:/i, (d) => (d === d.toUpperCase() ? d.toLowerCase() : d.toUpperCase()))],
  ]
  for (const c of cases) {
    const r = run(...c)
    assert.equal(r.status, 2, c.join(' '))
    assert.match(r.stderr, /^REFUSED:/)
  }
  assert.equal(existsSync(inRepo), false)
})
