import test from 'node:test'
import assert from 'node:assert/strict'
import { parseD1Json, wranglerEnv } from './wrangler'

test('wranglerEnv turns off wrangler log files and prompts', () => {
  const env = wranglerEnv({ PATH: 'p', WRANGLER_WRITE_LOGS: 'true' })
  assert.equal(env.WRANGLER_WRITE_LOGS, 'false')
  assert.equal(env.CI, '1')
  assert.equal(env.PATH, 'p')
})

test('parseD1Json returns the rows of a successful --json result', () =>
  assert.deepEqual(parseD1Json('noise\n[{"results":[{"n":1}],"success":true}]'), [{ n: 1 }]))

test('parseD1Json returns null, never throws, on output that is not JSON', () => {
  assert.equal(parseD1Json(`[{"results":[{"lit":"'secret'"}],"succ`), null)
  assert.equal(parseD1Json('no json here'), null)
  assert.equal(parseD1Json('[{"results":[],"success":false}]'), null)
})
