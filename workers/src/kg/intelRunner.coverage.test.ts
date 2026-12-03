import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { coverageRunner } from './intelRunner'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'
const RESULT = { counts: { no_owner: 3 }, networks: [{ subnet: '10.1.0.0/24', gap: 'no_agent', assets: 4, last_full_scan_at: null }], confirmed: { count: 1, total: 2, percent: 50 }, register_connected: false }
const analyst = { userId: 'u', role: 'tenant_user', tenantId: A, actions: ['asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] }
const viewer = { userId: 'u', role: 'tenant_user', tenantId: A, actions: ['asset.view'] }

test('coverageRunner: the user\'s own company, never a picked one; analysts see the uncovered networks', async () => {
  const asked: (string | undefined)[] = []
  const run = coverageRunner({} as Env, analyst as any, B, async (_e, t) => { asked.push(t); return RESULT as any })
  const r = await run() as typeof RESULT
  assert.deepEqual(asked, [A])
  assert.equal(r.networks.length, 1)
})

test('coverageRunner: a role without analyst access gets the counts only', async () => {
  const r = await coverageRunner({} as Env, viewer as any, null, async () => RESULT as any)() as Record<string, unknown>
  assert.equal('networks' in r, false)
  assert.deepEqual(r.counts, { no_owner: 3 })
})

test('coverageRunner: a failure is a plain error for the model, not a thrown one', async () => {
  const r = await coverageRunner({} as Env, analyst as any, null, async () => { throw new Error('db down: secret detail') })() as { error: string }
  assert.equal(r.error, 'Coverage failed; answer without it.')
})
