import test from 'node:test'
import assert from 'node:assert/strict'
import { parseSystemArgs, SYSTEM_D1 } from './systemArgs'

test('no write flag means build only, never a write', () => {
  assert.deepEqual(parseSystemArgs(['staging']), { ok: true, target: 'staging', mode: 'build-only' })
  assert.deepEqual(parseSystemArgs(['production']), { ok: true, target: 'production', mode: 'build-only' })
})

test('each write mode needs its own flag', () => {
  assert.deepEqual(parseSystemArgs(['staging', '--dry-run']), { ok: true, target: 'staging', mode: 'dry-run' })
  assert.deepEqual(parseSystemArgs(['staging', '--dry-run', '--show=x']), { ok: true, target: 'staging', mode: 'dry-run', show: 'x' })
  assert.deepEqual(parseSystemArgs(['staging', '--remote-write']), { ok: true, target: 'staging', mode: 'remote' })
  assert.deepEqual(parseSystemArgs(['production', '--remote-write']), { ok: true, target: 'production', mode: 'remote' })
  assert.deepEqual(parseSystemArgs(['staging', '--local', '--persist-to', 'd']), { ok: true, target: 'staging', mode: 'local', persistDir: 'd' })
  assert.deepEqual(parseSystemArgs(['--local', '--persist-to', 'd', 'staging']), { ok: true, target: 'staging', mode: 'local', persistDir: 'd' })
})

test('each target names its own database', () => {
  assert.deepEqual(SYSTEM_D1, { staging: 'umeagleeye-staging', production: 'umeagleeye-prod' })
})

test('typos, other targets, a missing target, odd flag combinations and a missing --persist-to value fail', () => {
  for (const a of [['prod'], ['Production'], ['dev', '--remote-write'], [], ['--remote-write'], ['staging', '--remote-writ'], ['staging', '--remote'], ['staging', '--remote-write=1'],
    ['staging', '--local'], ['staging', '--persist-to', 'd'], ['staging', '--local', '--persist-to'], ['staging', '--local', '--persist-to', '--dry-run'],
    ['staging', '--local', '--persist-to', 'd', '--remote-write'], ['staging', '--dry-run', '--remote-write'], ['staging', '--dry-run', '--local', '--persist-to', 'd'],
    ['production', '--dry-run', '--remote-write']]) {
    assert.equal(parseSystemArgs(a).ok, false, a.join(' '))
  }
})
