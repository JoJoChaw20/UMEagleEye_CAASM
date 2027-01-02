// get_overview in chat (kg/intelRunner.ts overviewRunner) follows dashboard.view, as the dashboard does
// (docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md).
import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { overviewRunner } from './intelRunner'
import type { OverviewScope } from './overview'

const A = '11111111-1111-4111-8111-111111111111'

test('overviewRunner: dashboard.view gives detail (top priorities); without it, a refusal; the superadmin gets counts only', async () => {
  const scopes: OverviewScope[] = []
  const load = async (_e: Env, s: OverviewScope) => { scopes.push(s); return { ok: true } }
  await overviewRunner({} as Env, { userId: 'u', role: 'tenant_user', tenantId: A, actions: ['dashboard.view'] }, null, load)()
  await overviewRunner({} as Env, { userId: 'u', role: 'superadmin', tenantId: null, actions: [] }, A, load)()
  assert.deepEqual(scopes, [{ tenantId: A, detail: true }, { tenantId: A, detail: false }])
  const no = await overviewRunner({} as Env, { userId: 'u', role: 'tenant_user', tenantId: A, actions: ['asset.view'] }, null, load)() as { error: string }
  assert.match(String(no.error), /View dashboard/)
  assert.equal(scopes.length, 2, 'a refused user causes no load')
})
