// Merge, its journal and undo on D1 (services/mergeJournal.ts, lib/identity.ts is in identity.d1.test.ts).
// Expected values come from the Postgres SQL of 53e9740: a merge moves rows by UPDATE ... SET asset_id
// (which fires the kg *_move triggers), undo puts the copies and their rows back as they were.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq, inArray } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import {
  agents, assetAddresses, assetDrift, assetIdentifiers, assetMerges, assetRelationships, assetSoftware, assetSources, assets,
  auditLogs, breachRegister, cveFindings, dependencies, duplicateDismissals, events, integrations, networkLinks, sboms,
  sourceRecords, topologyNodes,
} from '../db/schema.d1'
import { planMerge, type MergeAsset, type MergeRelated } from '../lib/merge'
import { runMerge } from '../routes/assets'
import { undoMerge } from './mergeJournal'
import type { DB } from '../db/client'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - DAY * days)
const json = async (r: Response) => (await r.json()) as any
// what other areas still log until they are ported

const TABLES = ['assets', 'asset_addresses', 'events', 'sboms', 'dependencies', 'cve_findings', 'asset_software', 'asset_identifiers',
  'asset_sources', 'source_records', 'network_links', 'breach_register', 'asset_drift', 'agents', 'asset_relationships',
  'topology_nodes', 'duplicate_dismissals']
// columns the merge and undo rewrite on purpose (their own clock; the reopen counter of a re-opened alert)
const VOLATILE = new Set(['updated_at', 'reopened_at', 'reopen_count'])
// undo gives the survivor its first sightings back, not the last ones the merge took from a copy (as on Neon)
const NOT_RESTORED: Record<string, string> = { asset_sources: 'last_seen' }

type Raw = ReturnType<typeof testDb>['raw']
function snapshot(raw: Raw): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const t of TABLES) {
    const rows = raw.prepare(`SELECT * FROM ${t}`).all() as Record<string, unknown>[]
    out[t] = rows.map((r) => JSON.stringify(Object.fromEntries(Object.entries(r).filter(([k]) => !VOLATILE.has(k) && NOT_RESTORED[t] !== k).sort(([a], [b]) => (a < b ? -1 : 1))))).sort()
  }
  return out
}

async function plan(db: DB, survivorId: string, loserIds: string[]) {
  const all = [survivorId, ...loserIds]
  const rows = await db.select().from(assets).where(inArray(assets.assetId, all))
  const survivor = rows.find((a) => a.assetId === survivorId)!
  const losers = loserIds.map((id) => rows.find((a) => a.assetId === id)!)
  const addresses = await db.select({
    addressId: assetAddresses.addressId, assetId: assetAddresses.assetId, networkKey: assetAddresses.networkKey, ipAddress: assetAddresses.ipAddress,
    macAddress: assetAddresses.macAddress, endedAt: assetAddresses.endedAt, lastSeen: assetAddresses.lastSeen, firstSeen: assetAddresses.firstSeen,
  }).from(assetAddresses).where(inArray(assetAddresses.assetId, all))
  const relationships = (await db.select().from(assetRelationships)).filter((r) => all.includes(r.sourceAssetId) || all.includes(r.targetAssetId))
  const nodes = (await db.select().from(topologyNodes)).filter((n) => n.assetId && all.includes(n.assetId))
  const related = { addresses, relationships, topologyNodes: nodes.map((n) => ({ nodeId: n.nodeId, assetId: n.assetId! })) } as unknown as MergeRelated
  return { survivor, losers, plan: planMerge(survivor as unknown as MergeAsset, losers as unknown as MergeAsset[], related) }
}

/** Two copies of one device, rows in every table a merge moves, deletes or re-points. */
async function seedDevice(db: DB, t: string, userId: string) {
  const other = await seedAsset(db, { tenantId: t, hostname: 'other', ipAddress: '10.1.9.9' })
  const S = await seedAsset(db, { tenantId: t, ipAddress: '10.1.0.1', owner: 'ops', createdAt: ago(10), lastScanned: ago(3), osInfo: { a: 1 } })
  const L1 = await seedAsset(db, { tenantId: t, hostname: 'l1-host', ipAddress: '10.1.0.2', createdAt: ago(40), lastScanned: ago(1),
    endpointInventory: { os: { role: 'workstation' } }, inventoryCollectedAt: ago(1), osInfo: { b: 2 }, tags: ['x'], isInternetFacing: true })
  const L2 = await seedAsset(db, { tenantId: t, hostname: 'l2', ipAddress: '10.1.0.9', createdAt: ago(20), lastScanned: ago(8) })
  const N = '10.1.0.0/24'
  // addresses: the S and L2 rows are one network card (a4: is a factory MAC), so the older one is ended; L1's extra one is ended by the plan
  const aS = (await db.insert(assetAddresses).values({ assetId: S, tenantId: t, networkKey: N, ipAddress: '10.1.0.1', macAddress: 'a4:bb:cc:00:00:01', lastSeen: ago(3) }).returning())[0]!
  const aL1 = (await db.insert(assetAddresses).values({ assetId: L1, tenantId: t, networkKey: N, ipAddress: '10.1.0.2', macAddress: 'a4:bb:cc:00:00:02' }).returning())[0]!
  const aL1x = (await db.insert(assetAddresses).values({ assetId: L1, tenantId: t, networkKey: N, ipAddress: '10.1.0.77' }).returning())[0]!
  const aL2 = (await db.insert(assetAddresses).values({ assetId: L2, tenantId: t, networkKey: N, ipAddress: '10.1.0.9', macAddress: 'a4:bb:cc:00:00:01', lastSeen: ago(8) }).returning())[0]!
  await db.insert(assetAddresses).values({ assetId: L2, tenantId: t, networkKey: N, ipAddress: '10.1.0.55', macAddress: 'a4:bb:cc:00:00:03', endedAt: ago(30), lastSeen: ago(30) })
  // alerts: two new-device alerts (the earlier one stays open), a CVE alert with findings (one the survivor has too)
  const nS = await seedEvent(db, { assetId: S, eventType: 'cve_detected', severity: 'high' })
  const n1 = await seedEvent(db, { assetId: L1, eventType: 'new_device', timestamp: ago(30) })
  const n2 = await seedEvent(db, { assetId: L2, eventType: 'new_device', timestamp: ago(20) })
  const e1 = await seedEvent(db, { assetId: L1, eventType: 'cve_detected', severity: 'high' })
  await db.insert(cveFindings).values([
    { eventId: nS, assetId: S, cveId: 'CVE-1', packageName: 'p', packageVersion: '1', severity: 'high' },
    { eventId: e1, assetId: L1, cveId: 'CVE-1', packageName: 'p', packageVersion: '1', severity: 'high' },
    { eventId: e1, assetId: L1, cveId: 'CVE-2', packageName: 'p', packageVersion: '1', severity: 'high' },
  ])
  await db.insert(assetSoftware).values([{ assetId: L1, name: 'sw-a', version: '1' }, { assetId: L1, name: 'sw-b', version: '2' }])
  await db.insert(sboms).values({ assetId: L1 })
  await db.insert(dependencies).values({ assetId: L2, name: 'dep', version: '1' })
  await db.insert(assetIdentifiers).values([
    { assetId: S, tenantId: t, kind: 'serial', value: 'SER1', source: 'agent' }, { assetId: L1, tenantId: t, kind: 'serial', value: 'SER1', source: 'agent' },
    { assetId: L1, tenantId: t, kind: 'uuid', value: 'U1', source: 'agent' }, { assetId: L2, tenantId: t, kind: 'mac', value: 'a4:bb:cc:00:00:09', source: 'integration' },
  ])
  await db.insert(assetSources).values([
    { assetId: S, tenantId: t, sourceKind: 'agent', sourceRef: 'r1', firstSeen: ago(9), lastSeen: ago(2) },
    { assetId: L1, tenantId: t, sourceKind: 'agent', sourceRef: 'r1', firstSeen: ago(30), lastSeen: ago(1) },
    { assetId: L2, tenantId: t, sourceKind: 'integration', sourceRef: 'tool', firstSeen: ago(20), lastSeen: ago(8) },
  ])
  const [integ] = await db.insert(integrations).values({ tenantId: t, kind: 'spreadsheet', name: 'sheet' }).returning()
  await db.insert(sourceRecords).values({ integrationId: integ!.integrationId, tenantId: t, externalId: 'x1', data: { name: 'l2' }, hash: 'h', assetId: L2 })
  const [agent] = await db.insert(agents).values({ tenantId: t, name: 'agent-l1', apiKeyHash: 'k', hostAssetId: L1 }).returning()
  await db.insert(breachRegister).values({ tenantId: t, title: 'b', awareAt: ago(2), assetId: L2 })
  await db.insert(networkLinks).values({ tenantId: t, aName: 'sw', aPort: '1', aAssetId: L1, bName: 'sw2', bPort: '2', bAssetId: L2, agentId: agent!.agentId })
  await db.insert(assetDrift).values({ assetId: L1, field: 'hostname', source: 'agent', outcome: 'changed' })
  await db.insert(duplicateDismissals).values({ assetA: L1, assetB: other })
  // relationships: L1 -> other (re-pointed), L2 -> other (a duplicate once re-pointed: deleted), L1 -> L2 (a self-loop: deleted)
  const rel = (s: string, d: string) => ({ sourceAssetId: s, targetAssetId: d, relationshipType: 'connects_to' as const })
  await db.insert(assetRelationships).values([rel(L1, other), rel(L2, other), rel(L1, L2)])
  // topology: the survivor has no node, so L1's moves; L2's goes, its child is re-parented
  const [nL1] = await db.insert(topologyNodes).values({ assetId: L1, tenantId: t }).returning()
  const [nL2] = await db.insert(topologyNodes).values({ assetId: L2, tenantId: t, parentNodeId: nL1!.nodeId }).returning()
  await db.insert(topologyNodes).values({ assetId: other, tenantId: t, parentNodeId: nL2!.nodeId })
  return { S, L1, L2, other, aS, aL1, aL1x, aL2, n1, n2, e1, userId }
}

test('merge then undo restores every moved row', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId: tenant, role: 'tenant_superadmin' })
    const x = await seedDevice(t.db, tenant, userId)
    const before = snapshot(t.raw)
    const p = await plan(t.db, x.S, [x.L1, x.L2])
    // an address the plan did not end, ended by hand: the merge ops endAddress and endAddressAt both run, and the journal lists both
    const ops = [...p.plan.ops, { k: 'endAddress' as const, addressId: x.aL1x.addressId }]
    assert.ok(ops.some((o) => o.k === 'endAddressAt'), 'the two rows of one card: the older is ended at its last sighting')
    const mergeId = await runMerge(t.db, { survivor: p.survivor, losers: p.losers, plan: { ...p.plan, ops }, userId, evidence: ['serial'], reason: null })

    // after the merge: the copies are gone, their rows are on the survivor
    assert.deepEqual((await t.db.select({ id: assets.assetId }).from(assets).where(inArray(assets.assetId, [x.L1, x.L2]))), [])
    assert.equal((await t.db.select().from(assetAddresses).where(eq(assetAddresses.assetId, x.S))).length, 5)
    assert.equal((await t.db.select().from(assetSoftware).where(eq(assetSoftware.assetId, x.S))).length, 2)
    assert.equal((await t.db.select().from(agents).where(eq(agents.hostAssetId, x.S))).length, 1)
    assert.equal((await t.db.select().from(networkLinks).where(eq(networkLinks.aAssetId, x.S))).length, 1)
    assert.equal((await t.db.select().from(breachRegister).where(eq(breachRegister.assetId, x.S))).length, 1)
    assert.equal((await t.db.select().from(assetDrift).where(eq(assetDrift.assetId, x.S))).length, 1)
    assert.equal((await t.db.select().from(sourceRecords).where(eq(sourceRecords.assetId, x.S))).length, 1)
    assert.equal((await t.db.select().from(dependencies).where(eq(dependencies.assetId, x.S))).length, 1)
    assert.equal((await t.db.select().from(sboms).where(eq(sboms.assetId, x.S))).length, 1)
    assert.equal((await t.db.select().from(assetRelationships)).length, 1, 'L1 -> other moved, the duplicate and the self-loop dropped')
    assert.equal((await t.db.select().from(topologyNodes).where(eq(topologyNodes.assetId, x.S))).length, 1)
    const [merge] = await t.db.select().from(assetMerges).where(eq(assetMerges.mergeId, mergeId))
    assert.deepEqual(merge!.loserIds, [x.L1, x.L2])
    assert.equal((merge!.survivorAfter as { asset_id: string }).asset_id, x.S)
    assert.equal((merge!.journal as { survivor: { asset_id: string } }).survivor.asset_id, x.S)
    // the journal row has every assets column as a key, a NULL one as null (D1's 32-argument cap splits the json_object)
    const journalled = (merge!.journal as { survivor: Record<string, unknown> }).survivor
    const cols = Object.keys(t.raw.prepare('SELECT * FROM assets LIMIT 1').get() as object)
    assert.ok(cols.length > 32)
    assert.deepEqual(Object.keys(journalled).sort(), [...cols].sort())
    assert.equal(journalled.hostname, null, 'the survivor had no hostname: a null-valued key, kept')
    const closed = (await t.db.select().from(events).where(eq(events.eventId, x.n2)))[0]!
    assert.equal(closed.status, 'resolved')

    const r = await undoMerge(t.db, merge!, userId)
    assert.deepEqual(r.restored, [x.L1, x.L2])
    assert.ok(r.fieldsReverted.includes('hostname') && r.fieldsReverted.includes('created_at'))
    const after = snapshot(t.raw)
    for (const table of TABLES) assert.deepEqual(after[table], before[table], `${table} is back as it was`)
    const reopened = (await t.db.select().from(events).where(eq(events.eventId, x.n2)))[0]!
    assert.equal(reopened.status, 'open')
    assert.equal(reopened.resolutionNote, null)
    assert.equal((await t.db.select().from(assetMerges).where(eq(assetMerges.mergeId, mergeId)))[0]!.undoneBy, userId)
    assert.equal((await t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'asset.merge_undo'))).length, 1)
  } finally { t.close() }
})

test('a merge queues kg_outbox rows for moved software and advisories', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId: tenant, role: 'tenant_superadmin' })
    const S = await seedAsset(t.db, { tenantId: tenant, hostname: 's', lastScanned: ago(5) })
    const L = await seedAsset(t.db, { tenantId: tenant, hostname: 'l', lastScanned: ago(1), endpointInventory: { os: {} }, inventoryCollectedAt: ago(1) })
    const sw = (await t.db.insert(assetSoftware).values({ assetId: L, name: 'sw' }).returning())[0]!
    const ev = await seedEvent(t.db, { assetId: L })
    const advisoryId = crypto.randomUUID()
    t.raw.prepare(`INSERT INTO advisories (advisory_id, event_id, summary, recommended_action) VALUES (?, ?, 's', 'a')`).run(advisoryId, ev)
    t.raw.prepare('DELETE FROM kg_outbox').run()
    const p = await plan(t.db, S, [L])
    await runMerge(t.db, { survivor: p.survivor, losers: p.losers, plan: p.plan, userId, evidence: [], reason: 'same machine, checked by hand' })
    const outbox = t.raw.prepare('SELECT table_name, row_pk, tenant_id FROM kg_outbox').all() as { table_name: string; row_pk: string; tenant_id: string }[]
    const has = (table: string, pk: string) => outbox.some((o) => o.table_name === table && o.row_pk === pk && o.tenant_id === tenant)
    assert.ok(has('asset_software', sw.softwareId), 'moved software is queued for the graph')
    assert.ok(has('advisories', advisoryId), "an event's advisories are queued when the event moves")
    assert.ok(has('events', ev), 'the moved event is queued')
  } finally { t.close() }
})

test('undo: only rows still on the survivor go home, nothing is put over a row that exists, changed fields stay', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId: tenant, role: 'tenant_superadmin' })
    const x = await seedDevice(t.db, tenant, userId)
    const p = await plan(t.db, x.S, [x.L1, x.L2])
    const mergeId = await runMerge(t.db, { survivor: p.survivor, losers: p.losers, plan: p.plan, userId, evidence: [], reason: 'checked by hand' })
    // after the merge: a person renames the survivor and another device takes over an address the merge ended
    await t.db.update(assets).set({ hostname: 'renamed-after' }).where(eq(assets.assetId, x.S))
    await t.db.update(assetSoftware).set({ assetId: x.other }).where(eq(assetSoftware.name, 'sw-a'))
    const [merge] = await t.db.select().from(assetMerges).where(eq(assetMerges.mergeId, mergeId))
    const r = await undoMerge(t.db, merge!, userId)
    assert.equal(r.fieldsReverted.includes('hostname'), false, 'a field changed since the merge stays')
    assert.equal((await t.db.select().from(assets).where(eq(assets.assetId, x.S)))[0]!.hostname, 'renamed-after')
    assert.equal((await t.db.select().from(assetSoftware).where(eq(assetSoftware.name, 'sw-a')))[0]!.assetId, x.other, 'software now on another asset stays')
    assert.equal((await t.db.select().from(assetSoftware).where(eq(assetSoftware.name, 'sw-b')))[0]!.assetId, x.L1)
  } finally { t.close() }
})

test('undo reads a journal copied from Neon (to_jsonb rows: objects, true/false, +00:00 timestamps)', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId: tenant, role: 'tenant_superadmin' })
    const S = await seedAsset(t.db, { tenantId: tenant, hostname: 's', lastScanned: ago(5) })
    const created = new Date('2026-11-02T10:11:12.345Z')
    const L = await seedAsset(t.db, { tenantId: tenant, hostname: 'l', lastScanned: ago(1), createdAt: created, inMyAssets: true, osInfo: { k: [1, 2] }, tags: ['a'] })
    const p = await plan(t.db, S, [L])
    const mergeId = await runMerge(t.db, { survivor: p.survivor, losers: p.losers, plan: p.plan, userId, evidence: [], reason: 'checked by hand' })
    const [m] = await t.db.select().from(assetMerges).where(eq(assetMerges.mergeId, mergeId))
    const j = m!.journal as { losers: Record<string, unknown>[] }
    const l = j.losers[0]!
    // what Neon's to_jsonb(t) wrote: jsonb as values, booleans as true/false, timestamptz with microseconds and an offset
    j.losers[0] = { ...l, os_info: JSON.parse(l.os_info as string), tags: JSON.parse(l.tags as string), in_my_assets: true, created_at: '2026-11-02T10:11:12.345000+00:00' }
    await t.db.update(assetMerges).set({ journal: j }).where(eq(assetMerges.mergeId, mergeId))
    await undoMerge(t.db, (await t.db.select().from(assetMerges).where(eq(assetMerges.mergeId, mergeId)))[0]!, userId)
    const back = (await t.db.select().from(assets).where(eq(assets.assetId, L)))[0]!
    assert.deepEqual([back.osInfo, back.tags, back.inMyAssets, back.createdAt.toISOString()], [{ k: [1, 2] }, ['a'], true, created.toISOString()])
  } finally { t.close() }
})

test('undo of a Neon-era merge reverts every survivor column the merge changed, and keeps one changed since', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId: tenant, role: 'tenant_superadmin' })
    const S = await seedAsset(t.db, { tenantId: tenant, hostname: 's', lastScanned: ago(5) })
    const L = await seedAsset(t.db, { tenantId: tenant, hostname: 'l', lastScanned: ago(1) })
    const p = await plan(t.db, S, [L])
    const mergeId = await runMerge(t.db, { survivor: p.survivor, losers: p.losers, plan: p.plan, userId, evidence: [], reason: 'checked by hand' })
    // the survivor as the merge left it
    const afterTime = new Date('2026-12-01T10:00:00.123Z')
    const beforeTime = new Date('2026-11-01T08:30:00.500Z')
    await t.db.update(assets).set({
      createdAt: afterTime, lastScanned: afterTime, osInfo: { b: 2, a: { y: 1, x: 2 } }, tags: ['new'], endpointInventory: { n: 2 } as never,
      isInternetFacing: true, criticalityScore: 5,
    }).where(eq(assets.assetId, S))
    const cur = t.raw.prepare('SELECT * FROM assets WHERE asset_id = ?').get(S) as Record<string, unknown>
    // what Neon's to_jsonb wrote: timestamps with an offset and microseconds, jsonb as values, booleans as true/false
    const neon = (over: Record<string, unknown>) => {
      const o: Record<string, unknown> = { ...cur }
      for (const k of ['os_info', 'tags', 'endpoint_inventory']) if (typeof o[k] === 'string') o[k] = JSON.parse(o[k] as string)
      o.is_internet_facing = Boolean(o.is_internet_facing)
      o.created_at = '2026-12-01T10:00:00.123000+00:00'
      o.last_scanned = '2026-12-01 10:00:00.123+00'
      return { ...o, ...over }
    }
    const after = neon({})
    const before = neon({
      created_at: '2026-11-01T08:30:00.500000+00:00', last_scanned: '2026-11-01T08:30:00.500000+00:00',
      os_info: { a: { x: 2, y: 1 }, b: 1 }, tags: ['old'], endpoint_inventory: { n: 1 }, is_internet_facing: false, criticality_score: 3,
    })
    const [m0] = await t.db.select().from(assetMerges).where(eq(assetMerges.mergeId, mergeId))
    await t.db.update(assetMerges).set({ journal: { ...(m0!.journal as object), survivor: before } as never, survivorAfter: after as never }).where(eq(assetMerges.mergeId, mergeId))
    // a person changed the score after the merge: it stays
    await t.db.update(assets).set({ criticalityScore: 9 }).where(eq(assets.assetId, S))
    const r = await undoMerge(t.db, (await t.db.select().from(assetMerges).where(eq(assetMerges.mergeId, mergeId)))[0]!, userId)
    const back = (await t.db.select().from(assets).where(eq(assets.assetId, S)))[0]!
    assert.deepEqual([back.createdAt.toISOString(), back.lastScanned!.toISOString()], [beforeTime.toISOString(), beforeTime.toISOString()])
    assert.deepEqual([back.osInfo, back.tags, back.endpointInventory, back.isInternetFacing], [{ a: { x: 2, y: 1 }, b: 1 }, ['old'], { n: 1 }, false])
    assert.equal(back.criticalityScore, 9, 'a column changed after the merge is kept')
    for (const k of ['created_at', 'last_scanned', 'os_info', 'tags', 'endpoint_inventory', 'is_internet_facing']) assert.ok(r.fieldsReverted.includes(k), k)
    assert.equal(r.fieldsReverted.includes('criticality_score'), false)
  } finally { t.close() }
})

async function world() {
  const t = testDb()
  const env = testEnv(t, { REPORTS_BUCKET: { delete: async () => {} } as never })
  const tenantId = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  // the relationship rebuild a merge queues in the background finds its lock held and stays out (services/relationshipRefresh.ts)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const send = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/assets${path}`, { headers, body })
  return { t, env, tenantId, userId, headers, send }
}

test('POST /assets/merge, then POST /assets/merges/:id/undo, over the routes', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const x = await seedDevice(w.t.db, w.tenantId, w.userId)
    const before = snapshot(w.t.raw)
    // a dry run counts, writes nothing
    const dry = await json(await w.send('POST', '/merge', { survivor_id: x.S, loser_ids: [x.L1, x.L2], dry_run: true }))
    assert.equal(dry.dry_run, true)
    assert.equal(typeof dry.counts.eventsMoved, 'number')
    assert.equal(typeof dry.counts.sbomsMoved, 'number')
    assert.deepEqual(snapshot(w.t.raw), before)
    // without shared evidence a reason is needed
    const refused = await w.send('POST', '/merge', { survivor_id: x.other, loser_ids: [x.L2] })
    assert.equal(refused.status, 400)
    const res = await w.send('POST', '/merge', { survivor_id: x.S, loser_ids: [x.L1, x.L2], reason: 'one machine, two scans' })
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.equal(body.merged, true)
    assert.deepEqual(body.removed, [x.L1, x.L2])
    assert.equal(body.undo_days, 30)
    assert.equal((await w.t.db.select().from(assetMerges).where(eq(assetMerges.mergeId, body.merge_id))).length, 1)

    const undo = await w.send('POST', `/merges/${body.merge_id}/undo`)
    assert.equal(undo.status, 200)
    const undone = await json(undo)
    assert.equal(undone.undone, true)
    assert.deepEqual(undone.restored, [x.L1, x.L2])
    const after = snapshot(w.t.raw)
    for (const table of TABLES) assert.deepEqual(after[table], before[table], `${table} is back as it was`)
    // undo twice: refused
    assert.equal((await w.send('POST', `/merges/${body.merge_id}/undo`)).status, 409)
    assert.equal((await w.send('POST', `/merges/${crypto.randomUUID()}/undo`)).status, 404)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('a merge whose journal would pass 1.5 MB is refused with a 413 before it writes anything', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const x = await seedDevice(w.t.db, w.tenantId, w.userId)
    const inv = JSON.stringify({ schema: 1, junk: 'x'.repeat(400_000) })           // two copies of 400 KB: journal 0.8 MB + survivor-after 0.8 MB in ONE row
    for (const id of [x.L1, x.L2]) w.t.raw.prepare('UPDATE assets SET endpoint_inventory = ? WHERE asset_id = ?').run(inv, id)
    const before = snapshot(w.t.raw)
    const res = await w.send('POST', '/merge', { survivor_id: x.S, loser_ids: [x.L1, x.L2], reason: 'one machine, two scans' })
    assert.equal(res.status, 413)
    assert.match((await json(res)).detail, /too much data to merge/)
    assert.deepEqual(snapshot(w.t.raw), before, 'nothing was changed')
    assert.equal((await w.t.db.select().from(assetMerges)).length, 0)
    // one copy at a time fits (the shim refuses a row over 2 MB as D1 does, so this is a real check)
    const one = await w.send('POST', '/merge', { survivor_id: x.S, loser_ids: [x.L1], reason: 'one machine, two scans' })
    assert.equal(one.status, 200)
    assert.deepEqual(errors.unexpected([/TOOBIG|too big/]), [])
  } finally { errors.restore(); w.t.close() }
})

test('POST /assets/duplicates/merge-safe merges a safe group and the merge is undoable', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    // two copies sharing a serial and a MAC: a safe group
    const A = await seedAsset(d, { tenantId: w.tenantId, hostname: 'box-a', ipAddress: '10.2.0.1', serialNumber: 'SN-1', lastScanned: ago(2) })
    const B = await seedAsset(d, { tenantId: w.tenantId, hostname: 'box-b', ipAddress: '10.2.0.1', serialNumber: 'SN-1', lastScanned: ago(1) })
    await d.insert(assetAddresses).values([
      { assetId: A, tenantId: w.tenantId, networkKey: null, ipAddress: '10.2.0.1', macAddress: 'a4:bb:cc:01:02:03' },
      { assetId: B, tenantId: w.tenantId, networkKey: null, ipAddress: '10.2.0.1', macAddress: 'a4:bb:cc:01:02:03' },
    ])
    await d.insert(assetIdentifiers).values([
      { assetId: A, tenantId: w.tenantId, kind: 'serial', value: 'SN-1', source: 'agent' }, { assetId: B, tenantId: w.tenantId, kind: 'serial', value: 'SN-1', source: 'agent' },
    ])
    const dry = await json(await w.send('POST', '/duplicates/merge-safe', { dry_run: true }))
    assert.equal(dry.dry_run, true)
    assert.equal(dry.merged.length, 1, JSON.stringify(dry))
    const res = await json(await w.send('POST', '/duplicates/merge-safe', {}))
    assert.equal(res.merged.length, 1)
    assert.deepEqual(res.failed, [])
    assert.equal((await d.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 1)
    const [m] = await d.select().from(assetMerges)
    const undo = await w.send('POST', `/merges/${m!.mergeId}/undo`)
    assert.equal(undo.status, 200)
    assert.equal((await d.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 2)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})
