import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { SafeCatchupError, errorLine, registerCleanup } from './catchupSafe'

test('exit and signal handlers remove the folder', () => {
  for (const ev of ['exit', 'SIGINT', 'SIGTERM']) {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'catchup-safe-'))
    writeFileSync(path.join(dir, 'up.sql'), 'x')
    const handlers = new Map<string, () => void>()
    const exits: (number | undefined)[] = []
    registerCleanup(dir, { on: (e, cb) => { handlers.set(e, cb as () => void) }, exit: (c) => { exits.push(c) } })
    assert.ok(existsSync(dir))
    handlers.get(ev)!()
    assert.equal(existsSync(dir), false)
    if (ev !== 'exit') assert.deepEqual(exits, [130])
  }
})

test('only a SafeCatchupError message is printed', () => {
  assert.equal(errorLine(new SafeCatchupError('catalog changed: t1')), 'ERROR: catchup stopped: catalog changed: t1')
  const line = errorLine(new Error('connect postgres://user:pw@host/db failed'))
  assert.equal(line, 'ERROR: catchup stopped (Error)')
  assert.doesNotMatch(line, /postgres|pw/)
})
