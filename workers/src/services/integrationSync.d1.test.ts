// services/integrationSync.ts on D1. Expected values come from the Postgres code of 3583cf4 (100-row asset inserts, `|| ::jsonb`
// field_origin merge, `#>>` paths, inArray lists of 1,000 ids, 200-row record inserts, count(*)::int).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { assetIdentifiers, assetSources, assets, integrations, sourceRecords } from '../db/schema.d1'
import { emptyRecord, MAX_RECORDS, type SourceRecord } from '../lib/integrations/types'
import { sealSecret } from '../lib/secretBox'
import { matchRecord } from '../lib/sourceMatch'
import { loadMatchIndex, REMOVED_KEEP_DAYS, syncAllIntegrations, syncIntegration, fetchRecords } from './integrationSync'

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

type T = ReturnType<typeof testDb>
const BUDGET = 1000
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

const rec = (i: number, over: Partial<SourceRecord> = {}): SourceRecord => ({
  ...emptyRecord(`ext-${i}`), name: `host-${i}`, serial: `SN${String(i).padStart(6, '0')}`, asset_tag: `TAG-${i}`, owner: `owner${i}@example.com`,
  location: 'HQ', status: 'active', device_type: 'workstation', macs: [`a4:bb:cc:${(i >> 16 & 255).toString(16).padStart(2, '0')}:${(i >> 8 & 255).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}`],
  ...over,
})

async function world(kind: 'spreadsheet' | 'snipeit' = 'spreadsheet', over: Partial<typeof integrations.$inferInsert> = {}) {
  const t = testDb()
  const env = testEnv(t, { INTEGRATION_KEY: Buffer.alloc(32, 7).toString('base64') })
  const tenantId = await seedTenant(t.db)
  const row = (await t.db.insert(integrations).values({ tenantId, kind, name: 'List', ...over }).returning())[0]!
  const sync = (records: SourceRecord[], opts: { dryRun?: boolean } = {}) => syncIntegration(env, t.db, row.integrationId, { records, ...opts })
  return { t, env, tenantId, row, sync }
}
const rowsOf = <R>(t: T, q: string) => t.raw.prepare(q).all() as R[]
const snapshot = (t: T) => ({
  assets: rowsOf(t, 'SELECT * FROM assets ORDER BY asset_id'), idents: rowsOf(t, 'SELECT * FROM asset_identifiers ORDER BY identifier_id'),
  records: rowsOf(t, 'SELECT * FROM source_records ORDER BY record_id'), sources: rowsOf(t, 'SELECT asset_id, source_kind, source_ref FROM asset_sources ORDER BY asset_id'),
})

test('integration sync upserts assets idempotently (a second run changes nothing)', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    // one record matches an existing computer by its serial (it fills owner and location), two are new devices
    const known = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pc-01', serialNumber: 'SN000001', lastScanned: new Date() })
    const records = [rec(1), rec(2, { hardware_uuid: '11111111-2222-3333-4444-555555555555', tags: ['a', 'b'], department: 'IT', model: 'T14' }), rec(3, { status: 'inactive' })]
    const first = await w.sync(records)
    assert.deepEqual([first.ok, first.records, first.added, first.changed, first.removed, first.purged, first.assets_created, first.assets_updated],
      [true, 3, 3, 0, 0, 0, 2, 1])
    assert.equal(first.matched, 1, 'tied to a device a sensor has seen')
    assert.deepEqual(errors.unexpected([/ExperimentalWarning|trace-warnings/]), [])

    const all = await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))
    assert.equal(all.length, 3)
    const created = all.filter((a) => a.assetId !== known)
    assert.ok(created.every((a) => a.inMyAssets === true && a.source === 'manual' && a.ipAddress === null && a.deviceTypeSource === 'auto'))
    const a2 = created.find((a) => a.hostname === 'host-2')!
    assert.deepEqual([a2.serialNumber, a2.assetTag, a2.owner, a2.location, a2.department, a2.model, a2.lifecycle, a2.tags, a2.deviceType],
      ['SN000002', 'TAG-2', 'owner2@example.com', 'HQ', 'IT', 'T14', 'in_use', ['a', 'b'], 'workstation'])
    assert.equal(typeof a2.criticalityScore, 'number')
    assert.ok(a2.createdAt instanceof Date && a2.lifecycleAt instanceof Date)
    assert.deepEqual(Object.keys(a2.fieldOrigin as object).sort(), ['asset_tag', 'department', 'hostname', 'lifecycle', 'location', 'model', 'owner', 'serial_number', 'tags'])
    assert.equal((a2.fieldOrigin as any).owner.from, 'spreadsheet')
    assert.equal(created.find((a) => a.hostname === 'host-3')!.lifecycle, 'in_stock')
    const ids = await w.t.db.select().from(assetIdentifiers).where(eq(assetIdentifiers.assetId, a2.assetId))
    assert.deepEqual(ids.map((i) => `${i.kind}:${i.value}`).sort(), ['hardware_uuid:11111111-2222-3333-4444-555555555555', 'mac:a4:bb:cc:00:00:02', 'serial:SN000002'].sort())
    assert.ok(ids.every((i) => i.source === 'integration' && i.tenantId === w.tenantId))

    // the matched one: filled in, with its origin merged
    const [k] = await w.t.db.select().from(assets).where(eq(assets.assetId, known))
    assert.deepEqual([k!.owner, k!.location, k!.assetTag], ['owner1@example.com', 'HQ', 'TAG-1'])
    assert.equal((k!.fieldOrigin as any).owner.from, 'spreadsheet')
    assert.match((k!.fieldOrigin as any).owner.at, ISO)
    assert.equal(k!.hostname, 'pc-01', 'the hostname is left to the agent')

    // records and "seen by"
    const srs = await w.t.db.select().from(sourceRecords).where(eq(sourceRecords.integrationId, w.row.integrationId))
    assert.equal(srs.length, 3)
    const s1 = srs.find((r) => r.externalId === 'ext-1')!
    assert.deepEqual([s1.assetId, s1.matchedBy, s1.removedAt], [known, 'serial', null])
    assert.equal((s1.data as SourceRecord).name, 'host-1', 'the record is stored as a JSON object')
    assert.match(s1.hash, /^[0-9a-f]{64}$/)
    assert.ok(srs.filter((r) => r.externalId !== 'ext-1').every((r) => r.matchedBy === 'created' && r.assetId))
    const seen = await w.t.db.select().from(assetSources).where(eq(assetSources.sourceRef, w.row.integrationId))
    assert.equal(seen.length, 3)
    assert.ok(seen.every((s) => s.sourceKind === 'spreadsheet'))
    const [integ] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, w.row.integrationId))
    assert.deepEqual([integ!.lastSyncOk, integ!.lastError], [true, null])
    assert.deepEqual((integ!.lastCounts as any).assets_created, 2)
    assert.ok(integ!.lastSyncAt instanceof Date)

    // the second run: no asset, record or value changes. A record a sync made an asset for says matched_by 'created'; the next
    // sync finds that asset by its keys and says so ('serial', 'hardware_uuid'): once, as on Neon. Nothing else moves.
    const before = snapshot(w.t)
    const from = w.t.stats.statements
    const second = await w.sync(records)
    assert.deepEqual([second.ok, second.added, second.changed, second.removed, second.purged, second.assets_created, second.assets_updated], [true, 0, 0, 0, 0, 0, 0])
    assert.equal(second.records, 3)
    const after = snapshot(w.t)
    const noMatch = (r: any[]) => r.map(({ matched_by, ...rest }) => rest)
    assert.deepEqual({ ...after, records: noMatch(after.records) }, { ...before, records: noMatch(before.records) }, 'the same rows, the same values, the same times')
    assert.deepEqual(after.records.map((r: any) => r.matched_by).sort(), ['hardware_uuid', 'serial', 'serial'])
    assert.ok(w.t.stats.statements - from < 30, `${w.t.stats.statements - from} statements for a run that changes nothing`)
    // the third run: byte for byte the same
    const third = await w.sync(records)
    assert.deepEqual([third.added, third.changed, third.assets_created, third.assets_updated], [0, 0, 0, 0])
    assert.deepEqual(snapshot(w.t), after)
  } finally { errors.restore(); w.t.close() }
})

test('a sync writes changes: updated data, re-match, removal, return, purge after 30 days; a preview writes nothing', async () => {
  const w = await world()
  try {
    await w.sync([rec(1), rec(2), rec(3), rec(4)])
    const [a1] = await w.t.db.select().from(sourceRecords).where(eq(sourceRecords.externalId, 'ext-1'))
    // 2 changes its owner; 3 leaves the list; 4 leaves and is purged (removed long ago); a preview first
    const next = [rec(1), rec(2, { owner: 'new@example.com' })]
    await w.t.db.update(sourceRecords).set({ removedAt: new Date(Date.now() - (REMOVED_KEEP_DAYS + 1) * 86400_000) }).where(eq(sourceRecords.externalId, 'ext-4'))
    const before = snapshot(w.t)
    const preview = await w.sync(next, { dryRun: true })
    assert.deepEqual([preview.ok, preview.records, preview.added, preview.changed, preview.removed, preview.purged, preview.assets_created, preview.assets_updated],
      [true, 2, 0, 1, 1, 0, 0, 0], 'ext-3 would be removed; ext-4 was already')
    assert.deepEqual(snapshot(w.t), before, 'a preview writes nothing')

    const run = await w.sync(next)
    assert.deepEqual([run.ok, run.added, run.changed, run.removed, run.purged], [true, 0, 1, 1, 1])
    const by = new Map((await w.t.db.select().from(sourceRecords)).map((r) => [r.externalId, r]))
    assert.equal(by.has('ext-4'), false, 'purged')
    assert.ok(by.get('ext-3')!.removedAt instanceof Date)
    assert.equal((by.get('ext-2')!.data as SourceRecord).owner, 'new@example.com')
    assert.notEqual(by.get('ext-2')!.hash, before.records.find((r: any) => r.external_id === 'ext-2')!.hash)
    assert.ok(by.get('ext-2')!.changedAt.getTime() > by.get('ext-1')!.changedAt.getTime() - 1)
    assert.equal(by.get('ext-1')!.hash, a1!.hash)
    // the owner a person (the tool) set earlier is not over-written by a lower-trust value: spreadsheet over spreadsheet may
    // change it; the asset follows
    const asset2 = (await w.t.db.select().from(assets).where(eq(assets.assetId, by.get('ext-2')!.assetId!)))[0]!
    assert.equal(asset2.owner, 'new@example.com')

    // 3 comes back: its removal is cleared, its data unchanged
    const back = await w.sync([rec(1), rec(2, { owner: 'new@example.com' }), rec(3)])
    assert.deepEqual([back.changed, back.removed, back.added], [0, 0, 0])
    assert.equal((await w.t.db.select().from(sourceRecords).where(eq(sourceRecords.externalId, 'ext-3')))[0]!.removedAt, null)

    // a record that nothing matches and that is not allowed to make an asset stays unlinked; a re-match moves it
    const [integ] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, w.row.integrationId))
    await w.t.db.update(integrations).set({ createAssets: false }).where(eq(integrations.integrationId, w.row.integrationId))
    const loose = await w.sync([rec(1), rec(2, { owner: 'new@example.com' }), rec(3), rec(9, { serial: null, asset_tag: null, macs: [], name: 'loose' })])
    assert.deepEqual([loose.added, loose.assets_created], [1, 0])
    const [l] = await w.t.db.select().from(sourceRecords).where(eq(sourceRecords.externalId, 'ext-9'))
    assert.deepEqual([l!.assetId, l!.matchedBy], [null, null])
    assert.ok(integ)
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'late', serialNumber: 'LATE-1' })
    const rematch = await w.sync([rec(1), rec(2, { owner: 'new@example.com' }), rec(3), rec(9, { serial: 'LATE-1', asset_tag: null, macs: [], name: 'loose' })])
    assert.equal(rematch.changed, 1)
    const [m] = await w.t.db.select().from(sourceRecords).where(eq(sourceRecords.externalId, 'ext-9'))
    assert.deepEqual([m!.assetId, m!.matchedBy], [asset, 'serial'])
  } finally { w.t.close() }
})

test('two records of one asset in one sync fill it in turn; a retired record closes the asset\'s alert state and leaves the counts', async () => {
  const w = await world()
  try {
    const known = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pc', serialNumber: 'SN-X', lastScanned: new Date() })
    const run = await w.sync([
      rec(1, { serial: 'SN-X', asset_tag: null, owner: 'first@example.com', location: null, macs: [], name: 'one' }),
      rec(2, { serial: 'SN-X', asset_tag: 'TAG-X', owner: 'second@example.com', location: 'Lab', macs: [], name: 'two' }),
    ])
    assert.equal(run.ok, true)
    const [a] = await w.t.db.select().from(assets).where(eq(assets.assetId, known))
    // the second record compares with what the first set: its owner is not a change (same source, same value rule: later wins is
    // not the rule; the first value stays and the new fields are filled)
    assert.deepEqual([a!.assetTag, a!.location], ['TAG-X', 'Lab'])
    assert.ok(['first@example.com', 'second@example.com'].includes(a!.owner!))
    // a register now calls it retired: lifecycle moves, the time is stamped, and the retired-but-active alert follows
    await w.t.db.update(assets).set({ lastScanned: new Date() }).where(eq(assets.assetId, known))
    const retire = await w.sync([rec(1, { serial: 'SN-X', status: 'retired', asset_tag: null, location: null, macs: [], name: 'one' })])
    assert.equal(retire.ok, true)
    const [r] = await w.t.db.select().from(assets).where(eq(assets.assetId, known))
    assert.equal(r!.lifecycle, 'retired')
    assert.ok(r!.lifecycleAt instanceof Date)
    assert.ok(retire.alerts)
    assert.equal(typeof retire.alerts!.opened, 'number')
    assert.equal(retire.assets_updated, 1)
    assert.equal(retire.matched, 1)
  } finally { w.t.close() }
})

test('loadMatchIndex reads identifiers, the serial in an endpoint inventory (text or number), MACs, serial numbers and tags', async () => {
  const w = await world()
  try {
    const uuid = '11111111-2222-3333-4444-555555555555'
    const a = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'a', macAddress: 'a4:aa:aa:aa:aa:aa', serialNumber: 'REG-1', assetTag: 'TAG-A',
      endpointInventory: { identity: { serial_number: 'INV-1' } } as never })
    const b = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'b', endpointInventory: { identity: { serial_number: 12345 } } as never })
    const c = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'c', endpointInventory: { other: 1 } as never })
    const other = await seedTenant(w.t.db)
    await seedAsset(w.t.db, { tenantId: other, hostname: 'foreign', serialNumber: 'FOREIGN' })
    await w.t.db.insert(assetIdentifiers).values([
      { assetId: a, tenantId: w.tenantId, kind: 'hardware_uuid', value: uuid }, { assetId: c, tenantId: w.tenantId, kind: 'cloud_mac', value: '02:00:00:00:00:01' },
      { assetId: c, tenantId: w.tenantId, kind: 'serial', value: 'ID-SERIAL' }, { assetId: c, tenantId: w.tenantId, kind: 'other_kind', value: 'IGNORED-1' },
    ])
    const index = await loadMatchIndex(w.t.db, w.tenantId)
    const find = (over: Partial<SourceRecord>, cloud = false) => matchRecord({ ...emptyRecord('x'), ...over }, index, { cloud })
    assert.deepEqual(find({ hardware_uuid: uuid }), { assetId: a, matchedBy: 'hardware_uuid' })
    assert.deepEqual(find({ serial: 'INV-1' }), { assetId: a, matchedBy: 'serial' }, 'the serial of an endpoint inventory (a text)')
    assert.deepEqual(find({ serial: '12345' }), { assetId: b, matchedBy: 'serial' }, 'a numeric serial in the inventory reads as text')
    assert.deepEqual(find({ serial: 'REG-1' }), { assetId: a, matchedBy: 'serial' })
    assert.deepEqual(find({ serial: 'ID-SERIAL' }), { assetId: c, matchedBy: 'serial' })
    assert.deepEqual(find({ asset_tag: 'tag-a' }), { assetId: a, matchedBy: 'asset_tag' })
    assert.deepEqual(find({ macs: ['a4:aa:aa:aa:aa:aa'] }), { assetId: a, matchedBy: 'mac' })
    assert.deepEqual(find({ macs: ['02:00:00:00:00:01'] }, true), { assetId: c, matchedBy: 'cloud_mac' })
    assert.equal(find({ serial: 'FOREIGN' }), null, 'another tenant\'s keys are not read')
    assert.equal(find({ serial: 'IGNORED-1' }), null)
  } finally { w.t.close() }
})

test('a failed fetch is recorded; a running sync, an unknown integration and an uploaded list without a file are refused', async () => {
  const w = await world('snipeit', { secret: null })
  try {
    // no token stored: fetchRecords fails, the failure is kept on the integration
    const res = await syncIntegration(w.env, w.t.db, w.row.integrationId)
    assert.deepEqual([res.ok, res.error], [false, 'No API token stored'])
    const [i] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, w.row.integrationId))
    assert.deepEqual([i!.lastSyncOk, i!.lastError], [false, 'No API token stored'])
    assert.ok(i!.lastSyncAt instanceof Date)
    assert.equal((await w.env.KV_CACHE.get(`integration-sync:${w.row.integrationId}`)), null, 'the lock is released')
    await w.env.KV_CACHE.put(`integration-sync:${w.row.integrationId}`, '1')
    assert.equal((await syncIntegration(w.env, w.t.db, w.row.integrationId)).error, 'A sync of this integration is already running')
    assert.equal((await syncIntegration(w.env, w.t.db, crypto.randomUUID())).error, 'Integration not found')
    const sheet = (await w.t.db.insert(integrations).values({ tenantId: w.tenantId, kind: 'spreadsheet', name: 'S' }).returning())[0]!
    assert.match((await syncIntegration(w.env, w.t.db, sheet.integrationId)).error!, /uploading a new version/)
    assert.match((await fetchRecords(w.env, sheet)).ok ? '' : ((await fetchRecords(w.env, sheet)) as { error: string }).error, /nothing to sign in to/)
  } finally { w.t.close() }
})

test('a Snipe-IT sync reads its token, never logs it, and syncAllIntegrations runs enabled connected ones only', async () => {
  const token = 'snipe-FAKE-token-0123456789'
  const w = await world('snipeit')
  const logged: string[] = []
  const sink = (...a: unknown[]) => { logged.push(a.map(String).join(' ')) }
  const errMock = mock.method(console, 'error', sink)
  const logMock = mock.method(console, 'log', sink)
  const warnMock = mock.method(console, 'warn', sink)
  const requests: { url: string; auth: string | null }[] = []
  const fetchMock = mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    requests.push({ url: String(url), auth: new Headers(init.headers).get('Authorization') })
    const archived = String(url).includes('status=Archived')
    return new Response(JSON.stringify({ total: archived ? 0 : 2, rows: archived ? [] : [
      { id: 1, name: 'Laptop 1', serial: 'SNIPE1', asset_tag: 'A1', status_label: { name: 'Deployed', status_meta: 'deployed' } },
      { id: 2, name: 'Laptop 2', serial: 'SNIPE2', asset_tag: 'A2', status_label: { name: 'Deployed', status_meta: 'deployed' } }] }))
  })
  try {
    await w.t.db.update(integrations).set({ settings: { url: 'https://snipe.example.com' }, secret: await sealSecret(token, w.env.INTEGRATION_KEY), secretHint: token.slice(-4) })
      .where(eq(integrations.integrationId, w.row.integrationId))
    const off = (await w.t.db.insert(integrations).values({ tenantId: w.tenantId, kind: 'snipeit', name: 'off', enabled: false }).returning())[0]!
    await w.t.db.insert(integrations).values({ tenantId: w.tenantId, kind: 'spreadsheet', name: 'sheet' })
    const res = await syncIntegration(w.env, w.t.db, w.row.integrationId)
    assert.deepEqual([res.ok, res.records, res.added, res.assets_created], [true, 2, 2, 2])
    assert.ok(requests.length >= 1 && requests.every((r) => r.auth === `Bearer ${token}`))
    const all = await syncAllIntegrations(w.env, w.t.db)
    assert.deepEqual(all, { synced: 1, failed: 0 })
    assert.ok(off)
    const dump = JSON.stringify(res) + logged.join('\n')
    assert.ok(!dump.includes(token), 'the token never reaches a result or the console')
    const [stored] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, w.row.integrationId))
    assert.ok(!JSON.stringify(stored!.lastCounts).includes(token))
  } finally { fetchMock.mock.restore(); errMock.mock.restore(); logMock.mock.restore(); warnMock.mock.restore(); w.t.close() }
})

// ── the largest syncs ─────────────────────────────────────────────────────────────────────────────────────────────────────
// One run reads at most MAX_RECORDS (20,000: the connectors and the spreadsheet cap) records, and makes at most 5,000 assets.

function bulkAssets(t: T, tenantId: string, n: number, kind: 'serial' | 'tag' = 'serial') {
  t.raw.prepare(`INSERT INTO assets (asset_id, tenant_id, hostname, serial_number, last_scanned)
    WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
    SELECT 'pre-' || i, ?, 'pc' || i, 'SN' || substr('000000' || i, -6, 6), strftime('%Y-%m-%dT%H:%M:%fZ','now') FROM n`).run(n, tenantId)
  void kind
}

test('a first sync of the largest list (20,000 records, 5,000 new assets, 15,000 matched computers) stays inside 1,000 statements', async () => {
  const w = await world()
  try {
    // records 0..14999 match existing computers (and fill owner/location/tag); 15000..19999 are new devices
    bulkAssets(w.t, w.tenantId, 15_000)
    const records = Array.from({ length: MAX_RECORDS }, (_, i) => rec(i))
    const from = w.t.stats.statements
    const res = await w.sync(records)
    const used = w.t.stats.statements - from
    assert.deepEqual([res.ok, res.records, res.added, res.assets_created, res.assets_updated], [true, 20_000, 20_000, 5000, 15_000])
    assert.equal(res.matched, 15_000)
    assert.ok(used < 200, `${used} statements for the largest first sync (the invocation allows ${BUDGET})`)
    const n = (q: string) => Number((w.t.raw.prepare(q).get() as { c: number }).c)
    assert.equal(n('SELECT count(*) c FROM source_records'), 20_000)
    assert.equal(n(`SELECT count(*) c FROM assets WHERE tenant_id = '${w.tenantId}'`), 20_000)
    assert.equal(n(`SELECT count(*) c FROM assets WHERE owner IS NOT NULL`), 20_000)
    assert.equal(n(`SELECT count(*) c FROM asset_identifiers WHERE source = 'integration'`), 10_000, 'serial and MAC of each new device')
    assert.equal(n(`SELECT count(*) c FROM asset_sources`), 20_000)
    assert.equal(n(`SELECT count(*) c FROM assets WHERE field_origin LIKE '%spreadsheet%'`), 20_000)

    // every record changes (a new owner) and every other one leaves: the updates and removals are set-based too
    const from2 = w.t.stats.statements
    const next = Array.from({ length: MAX_RECORDS / 2 }, (_, i) => rec(i * 2, { owner: `moved${i}@example.com`, location: 'Annex' }))
    const second = await w.sync(next)
    const used2 = w.t.stats.statements - from2
    assert.deepEqual([second.ok, second.changed, second.removed, second.added], [true, 10_000, 10_000, 0])
    assert.ok(used2 < 200, `${used2} statements for 10,000 changes and 10,000 removals`)
    assert.equal(n(`SELECT count(*) c FROM source_records WHERE removed_at IS NOT NULL`), 10_000)
    assert.equal(n(`SELECT count(*) c FROM assets WHERE owner LIKE 'moved%'`), 10_000)

    // and they all come back, unchanged but for the owner they had
    const from3 = w.t.stats.statements
    const third = await w.sync(records)
    assert.ok(w.t.stats.statements - from3 < 250, `${w.t.stats.statements - from3} statements`)
    assert.equal(third.removed, 0)
    assert.equal(n(`SELECT count(*) c FROM source_records WHERE removed_at IS NOT NULL`), 0)
  } finally { w.t.close() }
})

test('a list of 20,000 retired devices raises, refreshes and resolves its alerts inside 1,000 statements', async () => {
  const w = await world()
  try {
    bulkAssets(w.t, w.tenantId, 20_000)
    const records = Array.from({ length: MAX_RECORDS }, (_, i) => rec(i, { status: 'retired' }))
    const n = (q: string) => Number((w.t.raw.prepare(q).get() as { c: number }).c)
    const from = w.t.stats.statements
    const res = await w.sync(records)
    const used = w.t.stats.statements - from
    assert.equal(res.ok, true)
    assert.equal(res.alerts!.opened, 20_000)
    assert.equal(n(`SELECT count(*) c FROM events WHERE event_type = 'retired_active' AND status = 'open'`), 20_000)
    assert.ok(used < 400, `${used} statements for 20,000 retired records on seen computers (the invocation allows ${BUDGET})`)
    // again: the same alerts refresh (details, last_seen), none is added
    const from2 = w.t.stats.statements
    const again = await w.sync(records)
    assert.deepEqual([again.alerts!.opened, again.alerts!.updated], [0, 20_000])
    assert.ok(w.t.stats.statements - from2 < 400, `${w.t.stats.statements - from2} statements for 20,000 refreshed alerts`)
    // the tool calls them in use again: every alert resolves
    const from3 = w.t.stats.statements
    const back = await w.sync(records.map((r) => ({ ...r, status: 'active' as const })))
    assert.equal(back.alerts!.resolved, 20_000)
    assert.equal(n(`SELECT count(*) c FROM events WHERE event_type = 'retired_active' AND status = 'resolved'`), 20_000)
    assert.ok(w.t.stats.statements - from3 < 400, `${w.t.stats.statements - from3} statements for 20,000 resolutions`)
  } finally { w.t.close() }
})
