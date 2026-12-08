import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { sectionsRunner, slaTargets, integrationSummary, type SectionLoaders } from './sections'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'
const ALL = ['alert.view', 'report.view', 'cti.view', 'network.view']
const tenantUser = { userId: 'u', role: 'tenant_user', tenantId: A, actions: ALL }
const tenantAdmin = { userId: 'u', role: 'tenant_superadmin', tenantId: A, actions: [] as string[] }
const platform = { userId: 'u', role: 'superadmin', tenantId: null, actions: [] as string[] }

function fakes(asked: (string | undefined)[] = []): SectionLoaders {
  const rec = (r: unknown) => async (t: string | undefined) => { asked.push(t); return r }
  return {
    alert_rules: rec({ targets_hours: {}, custom: [] }),
    report_history: rec({ weeks: [] }),
    integrations: rec({ integrations: [{ name: 'x' }] }),
    threat_feed: async (t, v) => { asked.push(t); return v ? { total: 1, by_type: {}, by_source: {}, match: null } : { total: 1, by_type: {}, by_source: {} } },
    public_addresses: async (t) => { asked.push(t); return t ? { items: [{ ip: '1.2.3.4', status: 'ours' }] } : { counts: { by_status: { ours: 1 } } } },
  }
}

test('a tenant user cannot pick another tenant', async () => {
  const asked: (string | undefined)[] = []
  await sectionsRunner({} as Env, tenantUser, B, fakes(asked))('report_history', {})
  assert.deepEqual(asked, [A])
})

test('platform superadmin without a picked tenant gets counts only', async () => {
  const run = sectionsRunner({} as Env, platform, null, fakes())
  const feed = await run('threat_feed', { value: 'evil.example' }) as Record<string, unknown>
  assert.equal('match' in feed, false)
  const addr = await run('public_addresses', {}) as Record<string, unknown>
  assert.ok(addr.counts)
  assert.equal('items' in addr, false)
  assert.deepEqual(await run('alert_rules', {}), { error: 'Pick an organisation to see this.' })
})

test('platform superadmin with a picked tenant still gets public address counts only', async () => {
  const addr = await sectionsRunner({} as Env, platform, A, fakes())('public_addresses', {}) as Record<string, unknown>
  assert.deepEqual(addr, { counts: { by_status: { ours: 1 } } })
})

test('integrations is tenant superadmin only', async () => {
  const err = { error: "Only the organisation's Tenant Superadmin can see integrations." }
  assert.deepEqual(await sectionsRunner({} as Env, tenantUser, null, fakes())('integrations', {}), err)
  assert.deepEqual(await sectionsRunner({} as Env, platform, A, fakes())('integrations', {}), err)
  const ok = await sectionsRunner({} as Env, tenantAdmin, null, fakes())('integrations', {}) as { integrations: unknown[] }
  assert.equal(ok.integrations.length, 1)
})

test('integrations section leaves secrets and settings out', () => {
  const row = {
    integrationId: 'i', tenantId: A, kind: 'azure', name: 'Azure', settings: { client_id: 'c' }, secret: 'sekret', secretHint: 'cret',
    enabled: true, createAssets: true, lastSyncAt: new Date('2026-12-01T00:00:00Z'), lastSyncOk: true, lastError: null, lastCounts: { records: 3 },
  }
  const out = integrationSummary(row as any)
  const json = JSON.stringify(out)
  for (const k of ['secret', 'settings', 'secret_hint', 'secretHint', 'sekret']) assert.equal(json.includes(k), false, k)
  assert.equal(out.name, 'Azure')
  assert.equal(out.last_sync_ok, true)
})

test('a missing permission is refused', async () => {
  let called = false
  const l = fakes(); l.report_history = async () => { called = true; return {} }
  const user = { ...tenantUser, actions: ['alert.view'] }
  const r = await sectionsRunner({} as Env, user, null, l)('report_history', {})
  assert.deepEqual(r, { error: 'This user\'s role cannot see that section.' })
  assert.equal(called, false)
})

test('a user with no organisation gets an error', async () => {
  const r = await sectionsRunner({} as Env, { ...tenantUser, tenantId: null }, null, fakes())('alert_rules', {})
  assert.deepEqual(r, { error: 'No organisation.' })
})

test('a loader failure is a plain error', async () => {
  const l = fakes(); l.alert_rules = async () => { throw new Error('db down: secret detail') }
  const r = await sectionsRunner({} as Env, tenantUser, null, l)('alert_rules', {})
  assert.deepEqual(r, { error: 'The section failed; answer without it.' })
})

test('alert_rules overlays the tenant policy', () => {
  assert.equal(slaTargets({}).targets_hours.critical, 360)
  assert.deepEqual(slaTargets({}).custom, [])
  const r = slaTargets({ critical: 48, bogus: 1 })
  assert.equal(r.targets_hours.critical, 48)
  assert.deepEqual(r.custom, ['critical'])
  assert.equal('bogus' in r.targets_hours, false)
})
