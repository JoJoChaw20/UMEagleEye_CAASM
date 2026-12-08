import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import type { LiveQuery } from '../lib/integrations/liveQuery'
import { emptyRecord, type FetchResult } from '../lib/integrations/types'
import type { IntegrationRow } from '../services/integrationSync'
import { integrationRunner, integrationRunnerFor, LIVE_INTEGRATION_SUBREQUESTS, type LookupDeps } from './integrationLookup'

// Each test uses its own tenant: the per-tenant limit is module state.
let n = 0
const tenant = () => `00000000-0000-4000-8000-${String(++n).padStart(12, '0')}`
const admin = (t: string) => ({ userId: 'u', role: 'tenant_superadmin', tenantId: t, actions: [] as string[] })

const row = (t: string, id: string, kind: string, extra: Partial<IntegrationRow> = {}): IntegrationRow => ({
  integrationId: id, tenantId: t, kind, name: `${kind} ${id}`, settings: { secret_setting: 'do-not-leak' }, secret: 'sekret-token', secretHint: 'oken',
  enabled: true, createAssets: true, lastSyncAt: null, lastSyncOk: null, lastError: null, lastCounts: null, createdBy: null,
  createdAt: new Date(0), updatedAt: new Date(0), ...extra,
} as IntegrationRow)

type Found = FetchResult & { unchecked?: string[] }
function fakes(rows: IntegrationRow[], opts: { hint?: { integrationId: string; region: string | null } | null; find?: Found; now?: () => number } = {}) {
  const calls: { row: IntegrationRow; q: LiveQuery; region: string | null }[] = []
  const deps: LookupDeps = {
    integrations: async () => rows,
    hint: async () => opts.hint ?? null,
    find: async (r, q, region) => { calls.push({ row: r, q, region }); return opts.find ?? { ok: true, records: [{ ...emptyRecord('vm-1'), name: 'web-01' }] } },
    now: opts.now ?? (() => Date.parse('2026-12-08T00:00:00Z')),
  }
  return { deps, calls }
}

test('the subrequest cost is 8', () => {
  assert.equal(LIVE_INTEGRATION_SUBREQUESTS, 8)
})

test('tenant superadmin only', async () => {
  const t = tenant()
  const { deps, calls } = fakes([row(t, 'a', 'azure')])
  const err = { error: "Only the organisation's Tenant Superadmin can look up integrations live." }
  for (const role of ['tenant_admin', 'tenant_user', 'tenant_analyst']) {
    assert.deepEqual(await integrationRunner({} as Env, { userId: 'u', role, tenantId: t, actions: ['asset.view'] }, null, deps)({ query: 'web-01' }), err, role)
  }
  assert.equal(calls.length, 0)
  const ok = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'web-01' }) as Record<string, unknown>
  assert.equal(ok.source, 'live')
  assert.equal(calls.length, 1)
})

test('platform superadmin is refused', async () => {
  const t = tenant()
  const { deps, calls } = fakes([row(t, 'a', 'azure')])
  const r = await integrationRunner({} as Env, { userId: 'u', role: 'superadmin', tenantId: null, actions: [] }, t, deps)({ query: 'web-01' })
  assert.deepEqual(r, { error: "Only the organisation's Tenant Superadmin can look up integrations live." })
  assert.equal(calls.length, 0)
})

test('an invalid query never reaches find', async () => {
  const t = tenant()
  const { deps, calls } = fakes([row(t, 'a', 'azure')])
  const run = integrationRunner({} as Env, admin(t), null, deps)
  for (const q of ["web' or 1=1", 'a b', 'x&limit=500', 'name | take 10', '', 'x'.repeat(65)]) {
    assert.deepEqual(await run({ query: q }), { error: 'Give one name, IP address or instance id (letters, digits, . _ : -).' }, q)
  }
  assert.equal(calls.length, 0)
})

test('the integration argument picks that kind', async () => {
  const t = tenant()
  const { deps, calls } = fakes([row(t, 'a', 'azure'), row(t, 's1', 'snipeit', { enabled: false }), row(t, 's2', 'snipeit')], { hint: { integrationId: 'a', region: 'eastus' } })
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'LAPTOP-7', integration: 'snipeit' }) as Record<string, unknown>
  assert.equal(calls.length, 1)
  assert.equal(calls[0]!.row.integrationId, 's2')
  assert.equal(calls[0]!.region, null)
  assert.deepEqual(r.integration, { name: 'snipeit s2', kind: 'snipeit' })
})

test('the synced hint picks the integration and region', async () => {
  const t = tenant()
  const { deps, calls } = fakes([row(t, 'a', 'azure'), row(t, 'w', 'aws')], { hint: { integrationId: 'w', region: 'ap-southeast-1' } })
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: '10.0.0.5' }) as Record<string, unknown>
  assert.equal(calls[0]!.row.integrationId, 'w')
  assert.equal(calls[0]!.region, 'ap-southeast-1')
  assert.deepEqual(calls[0]!.q, { kind: 'ip', value: '10.0.0.5' })
  assert.equal(r.source, 'live')
  assert.equal(r.fetched_at, '2026-12-08T00:00:00.000Z')
  // Without a hint: the first enabled live integration.
  const none = fakes([row(t, 'x', 'spreadsheet'), row(t, 'a', 'azure'), row(t, 'w', 'aws')])
  await integrationRunner({} as Env, admin(t), null, none.deps)({ query: 'web-01' })
  assert.equal(none.calls[0]!.row.integrationId, 'a')
})

test('aws: unread regions are listed, not reported as not found', async () => {
  const t = tenant()
  const { deps } = fakes([row(t, 'w', 'aws')], { find: { ok: true, records: [], unchecked: ['eu-west-1', 'us-west-2'] } })
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'i-0abc12345678' }) as Record<string, unknown>
  assert.deepEqual(r.records, [])
  assert.deepEqual(r.unchecked_regions, ['eu-west-1', 'us-west-2'])
  assert.equal(r.note, 'Not found in the regions read; these were not checked or could not be read: eu-west-1, us-west-2')
  // Found, or nothing left unread: no note.
  const found = fakes([row(t, 'w', 'aws')], { find: { ok: true, records: [emptyRecord('i-1')], unchecked: ['eu-west-1'] } })
  const f = await integrationRunner({} as Env, admin(t), null, found.deps)({ query: 'web-01' }) as Record<string, unknown>
  assert.equal('note' in f, false)
  assert.deepEqual(f.unchecked_regions, ['eu-west-1'])
  const all = fakes([row(t, 'w', 'aws')], { find: { ok: true, records: [], unchecked: [] } })
  const a = await integrationRunner({} as Env, admin(t), null, all.deps)({ query: 'web-01' }) as Record<string, unknown>
  assert.equal('note' in a, false)
  assert.equal('unchecked_regions' in a, false)
})

test('at most 5 records, and never the secret or settings', async () => {
  const t = tenant()
  const records = Array.from({ length: 8 }, (_, i) => emptyRecord(`vm-${i}`))
  const { deps } = fakes([row(t, 'a', 'azure')], { find: { ok: true, records } })
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'web' }) as Record<string, unknown>
  assert.equal((r.records as unknown[]).length, 5)
  const json = JSON.stringify(r)
  for (const k of ['sekret', 'secret', 'settings', 'do-not-leak', 'oken']) assert.equal(json.includes(k), false, k)
})

test('no live call for a disabled or uploaded integration', async () => {
  const t = tenant()
  const rows = [row(t, 'd', 'azure', { enabled: false }), row(t, 'x', 'spreadsheet'), row(t, 'u', 'unknown-kind')]
  const { deps, calls } = fakes(rows, { hint: { integrationId: 'x', region: null } })
  const run = integrationRunner({} as Env, admin(t), null, deps)
  assert.deepEqual(await run({ query: 'web-01' }), { error: 'No live integration is set up.' })
  assert.deepEqual(await run({ query: 'web-01', integration: 'azure' }), { error: 'No live integration is set up.' })
  assert.equal(calls.length, 0)
  // A hint to an uploaded list falls back to the first live integration.
  const mixed = fakes([...rows, row(t, 's', 'snipeit')], { hint: { integrationId: 'x', region: null } })
  await integrationRunner({} as Env, admin(t), null, mixed.deps)({ query: 'web-01' })
  assert.equal(mixed.calls[0]!.row.integrationId, 's')
})

test('the eleventh lookup in a minute is refused', async () => {
  const t = tenant()
  let clock = Date.parse('2026-12-08T00:00:00Z')
  const { deps, calls } = fakes([row(t, 'a', 'azure')], { now: () => clock })
  const run = integrationRunner({} as Env, admin(t), null, deps)
  for (let i = 0; i < 10; i++) assert.equal((await run({ query: 'web-01' }) as Record<string, unknown>).source, 'live', `call ${i + 1}`)
  assert.deepEqual(await run({ query: 'web-01' }), { error: 'Too many live lookups this minute; use the synced data.' })
  assert.equal(calls.length, 10)
  // Another tenant has its own limit.
  const other = tenant()
  const o = fakes([row(other, 'a', 'azure')], { now: () => clock })
  assert.equal((await integrationRunner({} as Env, admin(other), null, o.deps)({ query: 'web-01' }) as Record<string, unknown>).source, 'live')
  // A minute later the limit is clear again.
  clock += 60_001
  assert.equal((await run({ query: 'web-01' }) as Record<string, unknown>).source, 'live')
})

test('a connector error is plain and capped', async () => {
  const t = tenant()
  const { deps } = fakes([row(t, 'a', 'azure')], { find: { ok: false, error: 'Azure said no: ' + 'x'.repeat(400) } })
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'web-01' }) as Record<string, unknown>
  assert.equal(typeof r.error, 'string')
  assert.equal((r.error as string).length, 300)
  assert.ok((r.error as string).startsWith('Azure said no: '))
  assert.equal(r.synced_hint, 'Answer from the synced inventory and say when it was synced.')
  assert.deepEqual(Object.keys(r).sort(), ['error', 'synced_hint'])
})

test('a failing dependency is a plain error', async () => {
  const t = tenant()
  const { deps } = fakes([row(t, 'a', 'azure')])
  deps.integrations = async () => { throw new Error('db down: password=hunter2') }
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'web-01' }) as Record<string, unknown>
  assert.equal(typeof r.error, 'string')
  assert.equal(JSON.stringify(r).includes('hunter2'), false)
})

test('the route wires the runner for the Tenant Superadmin only', () => {
  const t = tenant()
  assert.equal(typeof integrationRunnerFor({} as Env, admin(t), null), 'function')
  const all = ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'integration.view', 'integration.manage', 'settings.manage']
  assert.equal(integrationRunnerFor({} as Env, { userId: 'u', role: 'tenant_user', tenantId: t, actions: all }, null), undefined)
  assert.equal(integrationRunnerFor({} as Env, { userId: 'u', role: 'tenant_admin', tenantId: t, actions: all }, null), undefined)
  assert.equal(integrationRunnerFor({} as Env, { userId: 'u', role: 'superadmin', tenantId: null, actions: all }, t), undefined)
})

// ── F3: an explicit kind still follows the synced hint ─────────────
test('an explicit kind uses the hinted integration of that kind, with its region', async () => {
  const t = tenant()
  const { deps, calls } = fakes([row(t, 'w1', 'aws'), row(t, 'w2', 'aws')], { hint: { integrationId: 'w2', region: 'eu-west-1' } })
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'web-01', integration: 'aws' }) as Record<string, unknown>
  assert.equal(calls.length, 1)
  assert.equal(calls[0]!.row.integrationId, 'w2')
  assert.equal(calls[0]!.region, 'eu-west-1')
  assert.deepEqual(r.integration, { name: 'aws w2', kind: 'aws' })
})

test('not found: the note names the live integrations that were not read, names and kinds only', async () => {
  const t = tenant()
  const rows = [row(t, 'w1', 'aws'), row(t, 'a', 'azure'), row(t, 'd', 'snipeit', { enabled: false }), row(t, 's', 'snipeit')]
  const { deps } = fakes(rows, { find: { ok: true, records: [], unchecked: [] } })
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'web-01', integration: 'aws' }) as Record<string, unknown>
  assert.deepEqual(r.unread_integrations, [{ name: 'azure a', kind: 'azure' }, { name: 'snipeit s', kind: 'snipeit' }])
  assert.equal(r.note, 'Not found in aws w1. These integrations were not read: azure a (azure), snipeit s (snipeit)')
  const json = JSON.stringify(r)
  for (const k of ['sekret', 'secret', 'settings', 'do-not-leak', 'oken']) assert.equal(json.includes(k), false, k)
  // With unread regions too, both are said.
  const both = fakes(rows, { find: { ok: true, records: [], unchecked: ['eu-west-1'] } })
  const b = await integrationRunner({} as Env, admin(t), null, both.deps)({ query: 'web-01', integration: 'aws' }) as Record<string, unknown>
  assert.equal(b.note, 'Not found in the regions read; these were not checked or could not be read: eu-west-1. These integrations were not read: azure a (azure), snipeit s (snipeit)')
  // Found: no note, no list.
  const found = fakes(rows)
  const f = await integrationRunner({} as Env, admin(t), null, found.deps)({ query: 'web-01', integration: 'aws' }) as Record<string, unknown>
  assert.equal('note' in f, false)
  assert.equal('unread_integrations' in f, false)
})

// ── F4: an AWS name lookup goes by the synced instance id ──────────
import { findInstances } from '../lib/integrations/awsClient'
import { describeInstancesEmpty, describeInstancesPage1 } from '../lib/integrations/fixtures/aws'

test('aws: a synced hint with an instance id is looked up by instance-id, whatever the case of the name', async () => {
  const t = tenant()
  const urls: URL[] = []
  // EC2 as it behaves: tag:Name is exact and case-sensitive, so "WEB-01" never matches the tag "web-01".
  const fetcher = (async (input: any) => {
    const u = new URL(String(input))
    urls.push(u)
    const p = u.searchParams
    const hit = p.get('Filter.1.Name') === 'instance-id' && p.get('Filter.1.Value.1') === 'i-0aaaaaaaaaaaaaaa1'
    return new Response(hit ? describeInstancesPage1 : describeInstancesEmpty, { status: 200 })
  }) as typeof fetch
  const creds = { accessKeyId: 'ASIAX', secretAccessKey: 'secret', sessionToken: 'tok' }
  const calls: { q: LiveQuery; region: string | null }[] = []
  const deps: LookupDeps = {
    integrations: async () => [row(t, 'w', 'aws')],
    hint: async () => ({ integrationId: 'w', region: 'ap-southeast-5', externalId: 'i-0aaaaaaaaaaaaaaa1' }),
    find: async (_r, q, region) => { calls.push({ q, region }); return findInstances(creds, '123456789012', [region!], q, fetcher) },
    now: () => Date.parse('2026-12-08T00:00:00Z'),
  }
  const r = await integrationRunner({} as Env, admin(t), null, deps)({ query: 'WEB-01', integration: 'aws' }) as Record<string, unknown>
  assert.deepEqual(calls, [{ q: { kind: 'id', value: 'i-0aaaaaaaaaaaaaaa1' }, region: 'ap-southeast-5' }])
  assert.equal(urls.length, 1)
  assert.equal(urls[0]!.searchParams.get('Filter.1.Name'), 'instance-id')
  assert.equal(urls[0]!.searchParams.get('Filter.1.Value.1'), 'i-0aaaaaaaaaaaaaaa1')
  assert.ok((r.records as { external_id: string }[]).some(x => x.external_id === 'i-0aaaaaaaaaaaaaaa1'))
})

test('aws: the instance id is used only when it passes the allowlist, is an EC2 id, and is the chosen integration\'s', async () => {
  const t = tenant()
  const cases: [IntegrationRow[], { integrationId: string; region: string | null; externalId: string }, LiveQuery][] = [
    [[row(t, 'w', 'aws')], { integrationId: 'w', region: null, externalId: "i-0abc' or 1=1" }, { kind: 'name', value: 'web-01' }],
    [[row(t, 'w', 'aws')], { integrationId: 'w', region: null, externalId: 'web-01-record' }, { kind: 'name', value: 'web-01' }],
    [[row(t, 'a', 'azure')], { integrationId: 'a', region: null, externalId: 'i-0aaaaaaaaaaaaaaa1' }, { kind: 'name', value: 'web-01' }],
    [[row(t, 'w1', 'aws'), row(t, 'w2', 'aws')], { integrationId: 'w2', region: null, externalId: 'i-0aaaaaaaaaaaaaaa1' }, { kind: 'name', value: 'web-01' }],
  ]
  for (const [rows, hint, want] of cases) {
    const { deps, calls } = fakes(rows, { hint })
    // The last case reads w2 (the hinted aws); force w1 by making w2 not live.
    if (rows.length === 2) rows[1]!.enabled = false
    await integrationRunner({} as Env, admin(t), null, deps)({ query: 'web-01' })
    assert.deepEqual(calls[0]!.q, want, JSON.stringify(hint))
  }
})
