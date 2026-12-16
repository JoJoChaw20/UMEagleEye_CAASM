import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { SafeCatchupError, errorLine, failureClass, isSwitched, registerCleanup, sqlstateSuffix, switchedTableQuery } from './catchupSafe'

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

test('isSwitched fails closed', () => {
  assert.equal(isSwitched([{ n: 1 }]), true)
  assert.equal(isSwitched([{ n: 0 }]), false)
  assert.equal(isSwitched(null), true)
  assert.equal(isSwitched([]), true)
  assert.equal(isSwitched([{ n: 'x' }]), true)
  assert.match(switchedTableQuery, /d1_switch_done/)
})

test('failureClass returns only whitelisted constants', () => {
  assert.equal(failureClass("UNIQUE constraint failed: users.email 'CANARY'"), 'UNIQUE')
  assert.equal(failureClass('foreign key constraint failed'), 'FOREIGN KEY')
  assert.equal(failureClass('NOT NULL constraint failed: t.c'), 'NOT NULL')
  assert.equal(failureClass('CHECK constraint failed: x'), 'CHECK')
  assert.equal(failureClass('something CANARY'), 'OTHER')
})

test('failureClass checks syntax and missing objects before timeout and limit', () => {
  assert.equal(failureClass('syntax error near time limit'), 'SYNTAX')
  assert.equal(failureClass('no such table: timeout'), 'NOSUCH')
  assert.equal(failureClass('statement too big'), 'TOOBIG')
})

test('a postgres error prints its SQLSTATE and a fixed hint, never its message', () => {
  const pgErr = (code: string) => Object.assign(new Error('row CANARY-SECRET-123 broke it'), { name: 'error', code })
  assert.equal(errorLine(pgErr('25P03')), 'ERROR: catchup stopped: postgres error 25P03 (idle-in-transaction timeout on Neon)')
  assert.equal(errorLine(pgErr('57014')), 'ERROR: catchup stopped: postgres error 57014 (statement timeout)')
  assert.equal(errorLine(pgErr('23505')), 'ERROR: catchup stopped: postgres error 23505')
  assert.equal(errorLine(pgErr('bad code CANARY')), 'ERROR: catchup stopped: postgres error')
  for (const c of ['25P03', 'x']) assert.doesNotMatch(errorLine(pgErr(c)), /CANARY/)
  assert.equal(errorLine(Object.assign(new Error('boom CANARY'), { code: 'EPIPE' })), 'ERROR: catchup stopped (Error)')
})

test('sqlstateSuffix gives only a validated code and fixed hint', () => {
  assert.equal(sqlstateSuffix({ code: '25P03', message: 'CANARY' }), ' 25P03 (idle-in-transaction timeout on Neon)')
  assert.equal(sqlstateSuffix({ code: '23505' }), ' 23505')
  assert.equal(sqlstateSuffix({ code: 'bad CANARY' }), '')
  assert.equal(sqlstateSuffix(null), '')
  assert.equal(sqlstateSuffix(new Error('CANARY')), '')
})
