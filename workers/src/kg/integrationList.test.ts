// The chat's list_integration (kg/integrationList.ts) and its service (services/integrationList.ts). Fakes and a
// fake fetch only: no network, no database. An incomplete list must never read as "none"; refusals happen before
// any fetch; no secret, setting, token, console URL or raw provider error text reaches the result.
import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { emptyRecord, type ListFilter, type SourceRecord } from '../lib/integrations/types'
import { describeInstancesPage1, ec2ErrorCode, stsJson } from '../lib/integrations/fixtures/aws'
import { sealSecret } from '../lib/secretBox'
import type { IntegrationRow } from '../services/integrationSync'
import { listRecords } from '../services/integrationList'
import { integrationRunner, type LookupDeps } from './integrationLookup'
import {
  integrationListRunner, integrationListRunnerFor, LIST_MAX, LIST_RESULT_CHARS, LIVE_LIST_SUBREQUESTS, toListRecord,
  type ListDeps, type ListResult,
} from './integrationList'

// Each test uses its own tenant: the per-tenant limit is module state.
let n = 0
const tenant = () => `00000000-0000-4000-9000-${String(++n).padStart(12, '0')}`
const admin = (t: string) => ({ userId: 'u', role: 'tenant_superadmin', tenantId: t, actions: [] as string[] })
const CLOCK = () => Date.parse('2026-12-09T00:00:00Z')

const row = (t: string, id: string, kind: string, extra: Partial<IntegrationRow> = {}): IntegrationRow => ({
  integrationId: id, tenantId: t, kind, name: `${kind} ${id}`, settings: { secret_setting: 'do-not-leak' }, secret: 'sekret-token', secretHint: 'oken',
  enabled: true, createAssets: true, lastSyncAt: null, lastSyncOk: null, lastError: null, lastCounts: null, createdBy: null,
  createdAt: new Date(0), updatedAt: new Date(0), ...extra,
} as IntegrationRow)

const rec = (id: string, extra: Partial<SourceRecord> = {}): SourceRecord => ({ ...emptyRecord(id), name: `vm-${id}`, ...extra })

function fakes(rows: IntegrationRow[], answer?: ListResult, now: () => number = CLOCK) {
  const calls = { integrations: 0, list: [] as { row: IntegrationRow; filter: ListFilter }[] }
  const deps: ListDeps = {
    integrations: async () => { calls.integrations++; return rows },
    list: async (r, filter) => { calls.list.push({ row: r, filter }); return answer ?? { ok: true, records: [rec('1')], publicIps: {}, complete: true } },
    now,
  }
  return { deps, calls }
}

/** Swaps globalThis.fetch for the duration of run; counts every call. */
async function withFetch<T>(handler: (url: string, init: RequestInit) => Response | Promise<Response>, run: (calls: string[]) => Promise<T>): Promise<T> {
  const real = globalThis.fetch
  const calls: string[] = []
  globalThis.fetch = (async (input: any, init: RequestInit = {}) => { calls.push(String(input)); return handler(String(input), init) }) as typeof fetch
  try { return await run(calls) } finally { globalThis.fetch = real }
}
const noFetch = () => { throw new Error('no fetch expected') }

const NOT_ALLOWED = "Only the organisation's Tenant Superadmin can look up integrations live."
const BAD_ARGS = 'Choose azure, aws or snipeit, and a filter of all, running, stopped or public.'
const SNIPE_FILTER = 'Snipe-IT lists assets, not their power state or public addresses: ask without a filter.'

test('the subrequest cost is 7', () => {
  assert.equal(LIVE_LIST_SUBREQUESTS, 7)
  assert.equal(LIST_MAX, 25)
  // The result is fitted below agent.ts's RESULT_CHARS (6000; not imported here, so this test does not pull in
  // agent.ts and the graph modules), with room for the ref the chat tool adds.
  assert.ok(LIST_RESULT_CHARS <= 6000 - 200)
})

test('refused before any fetch', async () => {
  const t = tenant()
  await withFetch(noFetch, async (fetches) => {
    const { deps, calls } = fakes([row(t, 'a', 'azure'), row(t, 's', 'snipeit')])
    // roles: tenant user, tenant admin, the Platform Superadmin with a picked tenant
    for (const [user, picked] of [
      [{ userId: 'u', role: 'tenant_user', tenantId: t, actions: ['asset.view'] }, null],
      [{ userId: 'u', role: 'tenant_admin', tenantId: t, actions: ['asset.view'] }, null],
      [{ userId: 'u', role: 'superadmin', tenantId: null, actions: [] }, t],
    ] as const) {
      assert.deepEqual(await integrationListRunner({} as Env, user, picked, deps)({ integration: 'azure' }), { error: NOT_ALLOWED }, user.role)
    }
    const run = integrationListRunner({} as Env, admin(t), null, deps)
    assert.deepEqual(await run({ integration: 'azure', filter: 'everything' as ListFilter }), { error: BAD_ARGS })
    assert.deepEqual(await run({ integration: 'gcp' as 'aws' }), { error: BAD_ARGS })
    assert.deepEqual(await run({} as never), { error: BAD_ARGS })
    assert.deepEqual(await run({ integration: 'aws', filter: 7 as unknown as ListFilter }), { error: BAD_ARGS })
    for (const filter of ['public', 'running', 'stopped'] as const) {
      assert.deepEqual(await run({ integration: 'snipeit', filter }), { error: SNIPE_FILTER }, filter)
    }
    // a tenant superadmin with no organisation
    assert.deepEqual(await integrationListRunner({} as Env, { ...admin(t), tenantId: null }, t, deps)({ integration: 'aws' }), { error: 'No organisation.' })
    assert.equal(calls.integrations, 0)
    assert.equal(calls.list.length, 0)
    assert.equal(fetches.length, 0)
  })
})

test('a disabled or spreadsheet integration is refused before any fetch, through the real service', async () => {
  const t = tenant()
  const env = {} as Env
  await withFetch(noFetch, async (fetches) => {
    const rows = [row(t, 'off', 'azure', { enabled: false }), row(t, 'sheet', 'spreadsheet'), row(t, 'aws-off', 'aws', { enabled: false })]
    const deps: ListDeps = { integrations: async () => rows, list: (r, f) => listRecords(env, r, f), now: CLOCK }
    const run = integrationListRunner(env, admin(t), null, deps)
    assert.deepEqual(await run({ integration: 'azure' }), { error: 'No live integration is set up.' })
    assert.deepEqual(await run({ integration: 'aws', filter: 'public' }), { error: 'No live integration is set up.' })
    // the service itself refuses them too (second guard)
    const off = await listRecords(env, row(t, 'off', 'azure', { enabled: false }), 'all')
    assert.equal(off.ok, false)
    const sheet = await listRecords(env, row(t, 'sheet', 'spreadsheet'), 'all')
    assert.equal(sheet.ok, false)
    assert.match((sheet as { error: string }).error, /spreadsheet/i)
    const unknown = await listRecords(env, row(t, 'x', 'gcp'), 'all')
    assert.equal(unknown.ok, false)
    assert.equal(fetches.length, 0)
  })
})

test('the per-tenant limit is shared with lookup_integration', async () => {
  const t = tenant()
  await withFetch(noFetch, async (fetches) => {
    const lookupDeps: LookupDeps = {
      integrations: async () => [row(t, 'a', 'azure')],
      hint: async () => null,
      find: async () => ({ ok: true, records: [rec('1')] }),
      now: CLOCK,
    }
    const lookup = integrationRunner({} as Env, admin(t), null, lookupDeps)
    for (let i = 0; i < 6; i++) assert.equal((await lookup({ query: 'web-01' }) as Record<string, unknown>).source, 'live')
    const { deps, calls } = fakes([row(t, 'a', 'azure')])
    const list = integrationListRunner({} as Env, admin(t), null, deps)
    for (let i = 0; i < 4; i++) assert.equal((await list({ integration: 'azure' }) as Record<string, unknown>).source, 'live')
    const eleventh = await list({ integration: 'azure', filter: 'running' }) as Record<string, unknown>
    assert.match(String(eleventh.error), /Too many live lookups/)
    assert.equal(calls.list.length, 4)
    assert.equal(calls.integrations, 4)
    // and the lookup is now refused too
    assert.match(String((await lookup({ query: 'web-01' }) as Record<string, unknown>).error), /Too many live lookups/)
    assert.equal(fetches.length, 0)
  })
})

test('no secret, settings or token in the result', async () => {
  const t = tenant()
  const leaky = rec('1', { owner: 'alice@example.com', serial: 'SER-1', macs: ['00:11:22:33:44:55'], url: 'https://do-not-leak.example.com/hardware/1' })
  const { deps } = fakes([row(t, 'a', 'azure')], { ok: true, records: [leaky], publicIps: {}, complete: true })
  const result = await integrationListRunner({} as Env, admin(t), null, deps)({ integration: 'azure' })
  assert.doesNotMatch(JSON.stringify(result), /sekret-token|do-not-leak|secret_setting|alice@|SER-1|00:11:22/)
})

test('records are projected and capped at 25', async () => {
  const t = tenant()
  const records = Array.from({ length: 40 }, (_, i) => rec(String(i)))
  const { deps } = fakes([row(t, 'w', 'aws')], { ok: true, records, publicIps: {}, complete: true })
  const r = await integrationListRunner({} as Env, admin(t), null, deps)({ integration: 'aws' }) as Record<string, any>
  assert.equal(r.records.length, 25)
  assert.equal(r.shown, 25)
  assert.deepEqual(Object.keys(r.records[0]).sort(),
    ['asset_tag', 'external_id', 'name', 'os', 'private_ips', 'public_ips', 'region', 'size', 'status', 'status_label'])
  // more were read than shown: not complete
  assert.equal(r.complete, false)
  assert.match(r.note, /not complete[\s\S]*Do not say that none exist/)
})

test('toListRecord: a pure projection, at most 4 addresses each, no subscription id', () => {
  const azure = rec('/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rg-web/providers/microsoft.compute/virtualmachines/web-01', {
    name: 'web-01', status: 'active', status_label: 'PowerState/running', os: 'Ubuntu', ips: ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5'],
    cloud: { provider: 'azure', subscription: '11111111-2222-3333-4444-555555555555', resource_group: 'rg-web', region: 'southeastasia', size: 'Standard_B2s' },
    url: 'https://portal.azure.com/#@dir/resource/x', owner: 'bob',
  })
  const out = toListRecord(azure, ['20.0.0.1', '20.0.0.2', '20.0.0.3', '20.0.0.4', '20.0.0.5'])
  assert.deepEqual(out, {
    external_id: 'rg-web/web-01', name: 'web-01', status: 'active', status_label: 'PowerState/running', region: 'southeastasia',
    size: 'Standard_B2s', os: 'Ubuntu', asset_tag: null, private_ips: ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'],
    public_ips: ['20.0.0.1', '20.0.0.2', '20.0.0.3', '20.0.0.4'],
  })
  assert.doesNotMatch(JSON.stringify(out), /11111111|portal|bob/)
  const aws = toListRecord(rec('i-0abc', { cloud: { provider: 'aws', account: '123456789012', region: 'us-east-1', availability_zone: null, vpc: null, size: 't3.micro' } }), [])
  assert.equal(aws.external_id, 'i-0abc')
  assert.equal(aws.size, 't3.micro')
  assert.doesNotMatch(JSON.stringify(aws), /123456789012/)
})

test('incomplete list carries the do-not-claim-none note', async () => {
  const t = tenant()
  const { deps } = fakes([row(t, 'w', 'aws')], { ok: true, records: [], publicIps: {}, complete: false, unchecked: ['eu-west-3'] })
  const r = await integrationListRunner({} as Env, admin(t), null, deps)({ integration: 'aws', filter: 'running' }) as Record<string, any>
  assert.equal(r.complete, false)
  assert.match(r.note, /not complete[\s\S]*Do not say that none exist/)
  assert.deepEqual(r.unchecked_regions, ['eu-west-3'])
  assert.equal(r.shown, 0)
})

test('public filter explains what public means', async () => {
  const t = tenant()
  const { deps, calls } = fakes([row(t, 'w', 'aws')], { ok: true, records: [rec('i-1')], publicIps: { 'i-1': ['54.1.2.3'] }, complete: true })
  const run = integrationListRunner({} as Env, admin(t), null, deps)
  const r = await run({ integration: 'aws', filter: 'public' }) as Record<string, any>
  assert.equal(r.public_means, 'has a public IP address; firewall rules (security groups, NSGs) were not checked')
  assert.equal(r.filter, 'public')
  assert.deepEqual(r.records[0].public_ips, ['54.1.2.3'])
  assert.match(r.scope_note, /primary public IPv4/)
  assert.match(r.scope_note, /secondary network interfaces/)
  assert.match(r.scope_note, /IPv6/)
  assert.equal(calls.list[0]!.filter, 'public')
  const all = await run({ integration: 'aws' }) as Record<string, any>
  assert.equal(all.public_means, undefined)
  assert.equal(all.filter, 'all')
  assert.equal(all.complete, true)
  assert.equal(all.note, undefined)
})

test('the scope note names what each kind leaves out', async () => {
  const t = tenant()
  const { deps } = fakes([row(t, 'a', 'azure'), row(t, 's', 'snipeit')])
  const run = integrationListRunner({} as Env, admin(t), null, deps)
  const az = await run({ integration: 'azure', filter: 'stopped' }) as Record<string, any>
  assert.match(az.scope_note, /preview/)
  assert.match(az.scope_note, /without a power state is in neither/)
  assert.match(az.scope_note, /can read/)
  assert.match(az.scope_note, /starting.*only under all/)
  assert.match(az.scope_note, /stopping and deallocating are in the stopped list/)
  const snipe = await run({ integration: 'snipeit' }) as Record<string, any>
  assert.match(snipe.scope_note, /Archived assets are not included/)
})

test('the first enabled integration of that kind is listed, never another tenant\'s', async () => {
  const t = tenant()
  const other = row('00000000-0000-4000-9000-ffffffffffff', 'x', 'aws')
  const { deps, calls } = fakes([other, row(t, 'off', 'aws', { enabled: false }), row(t, 'a', 'azure'), row(t, 'w1', 'aws'), row(t, 'w2', 'aws')])
  const r = await integrationListRunner({} as Env, admin(t), null, deps)({ integration: 'aws' }) as Record<string, any>
  assert.equal(calls.list.length, 1)
  assert.equal(calls.list[0]!.row.integrationId, 'w1')
  assert.deepEqual(r.integration, { name: 'aws w1', kind: 'aws' })
  assert.equal(r.source, 'live')
  assert.equal(r.fetched_at, '2026-12-09T00:00:00.000Z')
})

test('a failure is a short generic message, never the provider text', async () => {
  const t = tenant()
  const raw = "Azure Resource Graph failed (403): AuthorizationFailed: client '99999999-aaaa-bbbb-cccc-dddddddddddd' with object id 'x' in directory 'do-not-leak' has no access to subscription 11111111-2222-3333-4444-555555555555"
  const { deps } = fakes([row(t, 'a', 'azure')], { ok: false, error: raw })
  const r = await integrationListRunner({} as Env, admin(t), null, deps)({ integration: 'azure' }) as Record<string, any>
  assert.match(r.error, /^Azure could not be listed live \(access denied, HTTP 403\)\.$/)
  assert.equal(r.synced_hint, 'Answer from the synced inventory and say when it was synced.')
  assert.doesNotMatch(JSON.stringify(r), /99999999|11111111|do-not-leak|AuthorizationFailed/)
  // a throw from the list call is caught too
  const thrower: ListDeps = { integrations: async () => [row(t, 'a', 'azure')], list: async () => { throw new Error('boom do-not-leak') }, now: CLOCK }
  const thrown = await integrationListRunner({} as Env, admin(t), null, thrower)({ integration: 'azure' }) as Record<string, any>
  assert.equal(thrown.error, 'The live list failed.')
  assert.equal(thrown.synced_hint, 'Answer from the synced inventory and say when it was synced.')
})

test('the result is fitted under the chat result size, and a cut list is not complete', async () => {
  const t = tenant()
  const long = 'x'.repeat(100)
  const records = Array.from({ length: 25 }, (_, i) => rec(`/subscriptions/s/resourcegroups/${long}/providers/microsoft.compute/virtualmachines/vm-${i}`, {
    name: long, status_label: long, os: long, ips: ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'],
    cloud: { provider: 'azure', subscription: 's', resource_group: long, region: 'southeastasia', size: 'Standard_D2s_v5' },
  }))
  const { deps } = fakes([row(t, 'a', 'azure')], { ok: true, records, publicIps: {}, complete: true })
  const r = await integrationListRunner({} as Env, admin(t), null, deps)({ integration: 'azure' }) as Record<string, any>
  assert.ok(JSON.stringify(r).replace(/</g, '\\u003c').length <= LIST_RESULT_CHARS)
  assert.ok(r.records.length > 0 && r.records.length < 25)
  assert.equal(r.shown, r.records.length)
  assert.equal(r.complete, false)
  assert.match(r.note, /not complete[\s\S]*Do not say that none exist/)
})

test('integrationListRunnerFor wires only the tenant superadmin', () => {
  const t = tenant()
  assert.equal(typeof integrationListRunnerFor({} as Env, admin(t), null), 'function')
  for (const role of ['tenant_admin', 'tenant_user', 'tenant_analyst', 'superadmin']) {
    assert.equal(integrationListRunnerFor({} as Env, { userId: 'u', role, tenantId: t, actions: [] }, t), undefined, role)
  }
})

// ── The real service behind a fake fetch ───────────────────────────────

async function newKey(): Promise<string> {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify'])
  return JSON.stringify({ ...(await crypto.subtle.exportKey('jwk', (pair as CryptoKeyPair).privateKey)), kid: 'k1' })
}
const INTEGRATION_KEY = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)))
let envCache: Env | null = null
const liveEnv = async (): Promise<Env> => envCache ??= { OIDC_ISSUER: 'https://api.example.test/oidc', OIDC_SIGNING_KEY: await newKey(), INTEGRATION_KEY } as unknown as Env

const SUB = '11111111-2222-3333-4444-555555555555'
const DIR = '99999999-aaaa-bbbb-cccc-dddddddddddd'
const azureRow = (t: string) => row(t, 'a', 'azure', { settings: { directory_id: DIR, client_id: '77777777-0000-0000-0000-000000000000', subscription_id: SUB } })
const awsRow = (t: string, regions: string[], extra: Record<string, unknown> = {}) =>
  row(t, 'w', 'aws', { settings: { role_arn: 'arn:aws:iam::123456789012:role/eagle-read', regions, ...extra } })
const snipeRow = async (t: string) => row(t, 's', 'snipeit', { settings: { url: 'https://do-not-leak.example.com' }, secret: await sealSecret('sekret-token', INTEGRATION_KEY) })
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

/** The runner over the real listRecords; the one fake Neon query is counted with the fetches. */
async function liveRun(t: string, r: IntegrationRow, args: { integration: 'azure' | 'aws' | 'snipeit'; filter?: ListFilter }) {
  const env = await liveEnv()
  let queries = 0
  const deps: ListDeps = { integrations: async () => { queries++; return [r] }, list: (x, f) => listRecords(env, x, f), now: CLOCK }
  const result = await integrationListRunner(env, admin(t), null, deps)(args) as Record<string, any>
  return { result, queries }
}
const LEAKS = new RegExp(`sekret-token|do-not-leak|${SUB}|${DIR}|123456789012|portal\\.azure|console\\.aws|"url"`)

test('AWS: every region denied is not complete, never "none"', async () => {
  const t = tenant()
  await withFetch((url) => url.includes('sts.') ? new Response(stsJson, { status: 200 }) : new Response(ec2ErrorCode('UnauthorizedOperation'), { status: 403 }), async (fetches) => {
    const { result } = await liveRun(t, awsRow(t, ['ap-southeast-1', 'us-east-1']), { integration: 'aws', filter: 'running' })
    assert.equal(result.source, 'live')
    assert.equal(result.records.length, 0)
    assert.equal(result.complete, false)
    assert.match(result.note, /no AWS region could be read[\s\S]*Do not say that none exist/)
    assert.deepEqual(result.unchecked_regions, ['ap-southeast-1', 'us-east-1'])
    assert.doesNotMatch(JSON.stringify(result), LEAKS)
    assert.equal(fetches.length, 3)
  })
})

test('AWS: a page with more rows, and regions past 4, are not complete; worst case fits the budget', async () => {
  const t = tenant()
  await withFetch((url) => url.includes('sts.') ? new Response(stsJson, { status: 200 }) : new Response(describeInstancesPage1, { status: 200 }), async (fetches) => {
    const regions = ['ap-southeast-1', 'ap-southeast-2', 'us-east-1', 'us-west-2', 'eu-west-1', 'eu-west-3']
    const { result, queries } = await liveRun(t, awsRow(t, regions), { integration: 'aws' })
    assert.equal(result.complete, false)
    assert.deepEqual(result.unchecked_regions, ['eu-west-1', 'eu-west-3'])
    assert.match(result.note, /more instances than one page/)
    assert.match(result.note, /Do not say that none exist/)
    assert.ok(result.records.length > 0)
    assert.equal(result.records[0].public_ips.length, 1)
    assert.doesNotMatch(JSON.stringify(result), LEAKS)
    // STS + 4 regions, plus the integrations query
    assert.equal(fetches.length, 5)
    assert.ok(fetches.length + queries <= LIVE_LIST_SUBREQUESTS)
  })
})

test('AWS: no region with servers is not read live and not complete; no STS call', async () => {
  const t = tenant()
  await withFetch(noFetch, async (fetches) => {
    // no chosen regions, and the region search found none
    const { result } = await liveRun(t, awsRow(t, [], { found_regions: [] }), { integration: 'aws' })
    assert.equal(result.complete, false)
    assert.match(result.note, /Do not say that none exist/)
    assert.equal(fetches.length, 0)
  })
})

const VM_ID = `/subscriptions/${SUB}/resourcegroups/rg-web/providers/microsoft.compute/virtualmachines/web-01`
test('Azure: complete false gives the note; worst case fits the budget', async () => {
  const t = tenant()
  await withFetch((url, init) => {
    if (url.includes('login.microsoftonline.com')) return json({ access_token: 'azure-token' })
    const q = String(JSON.parse(String(init.body)).query)
    if (q.includes('publicipaddresses')) return json({ data: [{ vm: VM_ID.toLowerCase(), ip: '20.1.2.3' }] })
    if (!q.includes('networkinterfaces')) return json({ data: [{ id: VM_ID, name: 'web-01', location: 'southeastasia', power: 'PowerState/running', size: 'Standard_B2s' }], $skipToken: 'more' })
    return json({ data: [{ vm: VM_ID.toLowerCase(), mac: '00-0D-3A-00-00-01', ips: [{ properties: { privateIPAddress: '10.0.0.4' } }] }] })
  }, async (fetches) => {
    const { result, queries } = await liveRun(t, azureRow(t), { integration: 'azure', filter: 'running' })
    assert.equal(result.complete, false)
    assert.match(result.note, /not complete[\s\S]*Do not say that none exist/)
    assert.deepEqual(result.records, [{
      external_id: 'rg-web/web-01', name: 'web-01', status: 'active', status_label: 'PowerState/running', region: 'southeastasia',
      size: 'Standard_B2s', os: null, asset_tag: null, private_ips: ['10.0.0.4'], public_ips: ['20.1.2.3'],
    }])
    assert.doesNotMatch(JSON.stringify(result), LEAKS)
    // token + 3 graph pages, plus the integrations query
    assert.equal(fetches.length, 4)
    assert.ok(fetches.length + queries <= LIVE_LIST_SUBREQUESTS)
  })
})

test('Azure: an error carrying the subscription and directory ids becomes a generic message', async () => {
  const t = tenant()
  await withFetch((url) => url.includes('login.microsoftonline.com') ? json({ access_token: 'azure-token' })
    : json({ error: { code: 'AuthorizationFailed', message: `The client '${DIR}' with object id '${DIR}' does not have authorization over scope '/subscriptions/${SUB}'` } }, 403), async () => {
    const { result } = await liveRun(t, azureRow(t), { integration: 'azure' })
    // explain() leaves the status out of this text: the category is what remains
    assert.equal(result.error, 'Azure could not be listed live (access denied).')
    assert.doesNotMatch(JSON.stringify(result), LEAKS)
  })
  await withFetch((url) => url.includes('login.microsoftonline.com')
    ? json({ error: 'invalid_client', error_description: `AADSTS700213: No matching federated identity record found for directory ${DIR}` }, 401) : noFetch(), async () => {
    const { result } = await liveRun(t, azureRow(t), { integration: 'azure' })
    assert.equal(result.error, 'Azure could not be listed live (sign-in failed).')
    assert.doesNotMatch(JSON.stringify(result), LEAKS)
  })
})

test('Snipe-IT: total null or above the rows read is not complete; worst case fits the budget', async () => {
  const t = tenant()
  const r = await snipeRow(t)
  const asset = { id: 7, name: 'LAPTOP-7', asset_tag: 'A-7', serial: 'SER-7', status_label: { name: 'Deployed', status_meta: 'deployed' }, assigned_to: { type: 'user', name: 'Alice', email: 'alice@example.com' } }
  for (const [total, complete] of [[null, false], [40, false], [1, true]] as const) {
    await withFetch((url, init) => {
      assert.equal((init.headers as Record<string, string>)['Authorization'] ?? (init.headers as Record<string, string>)['authorization'], 'Bearer sekret-token')
      return json(total === null ? { rows: [asset] } : { total, rows: [asset] })
    }, async (fetches) => {
      const { result, queries } = await liveRun(t, r, { integration: 'snipeit' })
      assert.equal(result.complete, complete, String(total))
      if (!complete) assert.match(result.note, /not complete[\s\S]*Do not say that none exist/)
      else assert.equal(result.note, undefined)
      assert.deepEqual(result.records[0], {
        external_id: '7', name: 'LAPTOP-7', status: 'active', status_label: 'Deployed', region: null, size: null, os: null,
        asset_tag: 'A-7', private_ips: [], public_ips: [],
      })
      assert.doesNotMatch(JSON.stringify(result), LEAKS)
      assert.doesNotMatch(JSON.stringify(result), /alice|SER-7/)
      assert.equal(fetches.length, 1)
      assert.ok(fetches.length + queries <= LIVE_LIST_SUBREQUESTS)
    })
  }
})

test('Snipe-IT: a network error naming the base URL becomes a generic message', async () => {
  const t = tenant()
  const r = await snipeRow(t)
  await withFetch(() => { throw new TypeError('fetch failed: https://do-not-leak.example.com/api/v1/hardware') }, async () => {
    const { result } = await liveRun(t, r, { integration: 'snipeit' })
    assert.equal(result.error, 'Snipe-IT could not be listed live (could not be reached).')
    assert.doesNotMatch(JSON.stringify(result), LEAKS)
  })
  await withFetch(() => new Response('oops', { status: 500 }), async () => {
    const { result } = await liveRun(t, r, { integration: 'snipeit' })
    assert.equal(result.error, 'Snipe-IT could not be listed live (request failed, HTTP 500).')
  })
})
