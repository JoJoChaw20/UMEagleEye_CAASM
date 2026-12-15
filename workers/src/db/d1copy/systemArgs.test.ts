import test from 'node:test'
import assert from 'node:assert/strict'
import { parseSystemArgs } from './systemArgs'

test('no write flag means build only, never a write (what deploy:staging runs)', () => {
  assert.deepEqual(parseSystemArgs(['staging']), { ok: true, mode: 'build-only' })
})

test('each write mode needs its own flag', () => {
  assert.deepEqual(parseSystemArgs(['staging', '--dry-run']), { ok: true, mode: 'dry-run' })
  assert.deepEqual(parseSystemArgs(['staging', '--dry-run', '--show=x']), { ok: true, mode: 'dry-run', show: 'x' })
  assert.deepEqual(parseSystemArgs(['staging', '--remote-write']), { ok: true, mode: 'remote' })
  assert.deepEqual(parseSystemArgs(['staging', '--local', '--persist-to', 'd']), { ok: true, mode: 'local', persistDir: 'd' })
  assert.deepEqual(parseSystemArgs(['--local', '--persist-to', 'd', 'staging']), { ok: true, mode: 'local', persistDir: 'd' })
})

test('typos, production, a missing target, odd flag combinations and a missing --persist-to value fail', () => {
  for (const a of [['production'], ['production', '--remote-write'], [], ['--remote-write'], ['staging', '--remote-writ'], ['staging', '--remote'], ['staging', '--remote-write=1'],
    ['staging', '--local'], ['staging', '--persist-to', 'd'], ['staging', '--local', '--persist-to'], ['staging', '--local', '--persist-to', '--dry-run'],
    ['staging', '--local', '--persist-to', 'd', '--remote-write'], ['staging', '--dry-run', '--remote-write'], ['staging', '--dry-run', '--local', '--persist-to', 'd']]) {
    assert.equal(parseSystemArgs(a).ok, false, a.join(' '))
  }
})
