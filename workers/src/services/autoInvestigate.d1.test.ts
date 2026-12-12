// Auto-investigation of new devices (services/autoInvestigate.ts) on D1. Behaviour is that of 1d84635.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { agents, events, scanResults, tenants } from '../db/schema.d1'
import { INVESTIGATE_MAX_PER_HOUR, queueInvestigations, recordInvestigationFailure, recordInvestigationResult, type InvestigationInfo } from './autoInvestigate'

const PENDING_AREAS = [/threat-intel matching failed/]
const HOUR = 3_600_000
const quiet = () => { const log = console.log; console.log = () => {}; return () => { console.log = log } }

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  await t.db.update(tenants).set({ autoInvestigateNewDevices: true }).where(eq(tenants.tenantId, tenantId))
  const [agent] = await t.db.insert(agents).values({ tenantId, name: 'sensor', apiKeyHash: 'x', kind: 'sensor' }).returning()
  const newDevice = async (n: number, over: Record<string, unknown> = {}, evOver: Record<string, unknown> = {}) => {
    const assetId = await seedAsset(t.db, { tenantId, hostname: `dev${n}`, ipAddress: `10.0.5.${n}`, ...over } as never)
    const eventId = await seedEvent(t.db, { assetId, eventType: 'new_device', details: { source: 'passive_scan' }, ...evOver } as never)
    return { assetId, eventId }
  }
  return { t, tenantId, agentId: agent!.agentId, newDevice }
}
const detailsOf = async (t: ReturnType<typeof testDb>, id: string) => (await t.db.select().from(events).where(eq(events.eventId, id)))[0]!.details as any

test('queueInvestigations queues one active scan per new passive device and records it on the alert', async () => {
  const w = await world()
  const errors = catchErrors()
  const unquiet = quiet()
  try {
    const a = await w.newDevice(1)
    const b = await w.newDevice(2)
    const n = await queueInvestigations(w.t.db, { tenantId: w.tenantId, agentId: w.agentId, assetIds: [a.assetId, b.assetId] })
    assert.equal(n, 2)
    const scans = await w.t.db.select().from(scanResults)
    assert.equal(scans.length, 2)
    assert.deepEqual(scans.map((s) => s.subnet).sort(), ['10.0.5.1', '10.0.5.2'])
    assert.ok(scans.every((s) => s.scanType === 'active' && s.status === 'pending' && s.tenantId === w.tenantId))
    const info = scans[0]!.networkInfo as InvestigationInfo
    assert.equal(info.trigger, 'new_device')
    assert.ok(!Number.isNaN(Date.parse(info.not_before)) && Date.parse(info.not_before) > Date.now())
    const inv = (await detailsOf(w.t, a.eventId)).investigation
    assert.equal(inv.status, 'queued')
    assert.equal(inv.agent_id, w.agentId)
    assert.ok(scans.some((s) => s.scanId === inv.scan_id))
    assert.equal((await detailsOf(w.t, a.eventId)).source, 'passive_scan', 'existing details are kept')

    // already investigated: not queued again
    assert.equal(await queueInvestigations(w.t.db, { tenantId: w.tenantId, agentId: w.agentId, assetIds: [a.assetId, b.assetId] }), 0)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { unquiet(); errors.restore(); w.t.close() }
})

test('queueInvestigations guards: setting off, no tenant, active-scanned IP, agent host, rotated private MAC, non-passive, old alert, hourly cap, shared IP', async () => {
  const w = await world()
  const errors = catchErrors()
  const unquiet = quiet()
  try {
    const d = w.t.db
    const ok = await w.newDevice(1)
    assert.equal(await queueInvestigations(d, { tenantId: null, agentId: w.agentId, assetIds: [ok.assetId] }), 0)
    assert.equal(await queueInvestigations(d, { tenantId: w.tenantId, agentId: w.agentId, assetIds: [] }), 0)
    await d.update(tenants).set({ autoInvestigateNewDevices: false }).where(eq(tenants.tenantId, w.tenantId))
    assert.equal(await queueInvestigations(d, { tenantId: w.tenantId, agentId: w.agentId, assetIds: [ok.assetId] }), 0, 'setting off')
    await d.update(tenants).set({ autoInvestigateNewDevices: true }).where(eq(tenants.tenantId, w.tenantId))

    const scanned = await w.newDevice(2)
    await d.insert(scanResults).values({ agentId: w.agentId, tenantId: w.tenantId, scanType: 'active', subnet: '10.0.5.2', status: 'completed', hostsDiscovered: 1, rawResults: [], startedAt: new Date(Date.now() - 2 * HOUR) })
    const hosted = await w.newDevice(3)
    await d.insert(agents).values({ tenantId: w.tenantId, name: 'host', apiKeyHash: 'x', hostAssetId: hosted.assetId, kind: 'host' })
    const notPassive = await w.newDevice(4, {}, { details: { source: 'active_scan' } })
    const old = await w.newDevice(5, {}, { firstSeen: new Date(Date.now() - HOUR) })
    // a phone whose private MAC rotated: another asset with the same specific name and a private MAC
    await seedAsset(d, { tenantId: w.tenantId, hostname: 'Marias-iPhone', ipAddress: '10.0.5.60', macAddress: '02:11:22:33:44:55' })
    const phone = await w.newDevice(6, { hostname: 'Marias-iPhone', macAddress: '06:aa:bb:cc:dd:ee' })
    const all = [ok, scanned, hosted, notPassive, old, phone].map((x) => x.assetId)
    assert.equal(await queueInvestigations(d, { tenantId: w.tenantId, agentId: w.agentId, assetIds: all }), 1)
    assert.deepEqual((await d.select().from(scanResults)).filter((s) => (s.networkInfo as any)?.trigger).map((s) => s.subnet), ['10.0.5.1'])
    assert.equal((await detailsOf(w.t, phone.eventId)).investigation, undefined)

    // two new assets sharing one IP: one job
    const twin1 = await w.newDevice(7)
    const twinAsset = await seedAsset(d, { tenantId: w.tenantId, hostname: 'twin', ipAddress: '10.0.5.7' })
    await seedEvent(d, { assetId: twinAsset, eventType: 'new_device', details: { source: 'passive_scan' } })
    assert.equal(await queueInvestigations(d, { tenantId: w.tenantId, agentId: w.agentId, assetIds: [twin1.assetId, twinAsset] }), 1)

    // hourly cap: 2 queued already this hour, so only room for the rest
    for (let i = 20; i < 20 + 12; i++) await w.newDevice(i)
    const ids = (await d.select({ id: events.assetId }).from(events).where(eq(events.eventType, 'new_device'))).map((r) => r.id)
    const room = INVESTIGATE_MAX_PER_HOUR - 2
    assert.equal(await queueInvestigations(d, { tenantId: w.tenantId, agentId: w.agentId, assetIds: ids }), room)
    assert.equal(await queueInvestigations(d, { tenantId: w.tenantId, agentId: w.agentId, assetIds: ids }), 0, 'cap reached')
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { unquiet(); errors.restore(); w.t.close() }
})

test('queueInvestigations with 150 asset ids stays inside the parameter limit', async () => {
  const w = await world()
  const errors = catchErrors()
  const unquiet = quiet()
  try {
    const a = await w.newDevice(1)
    const ids = [a.assetId, ...Array.from({ length: 149 }, (_, i) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`)]
    assert.equal(await queueInvestigations(w.t.db, { tenantId: w.tenantId, agentId: w.agentId, assetIds: ids }), 1)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { unquiet(); errors.restore(); w.t.close() }
})

test('recordInvestigationResult and recordInvestigationFailure replace details.investigation, keeping the other details', async () => {
  const w = await world()
  const errors = catchErrors()
  const unquiet = quiet()
  try {
    const a = await w.newDevice(1)
    await queueInvestigations(w.t.db, { tenantId: w.tenantId, agentId: w.agentId, assetIds: [a.assetId] })
    const scan = (await w.t.db.select().from(scanResults))[0]!
    const info = scan.networkInfo as InvestigationInfo
    const ports = Array.from({ length: 60 }, (_, i) => ({ port: 1000 + i, protocol: 'tcp', service: 'x', product: null, version: '1' }))
    await recordInvestigationResult(w.t.db, info, scan.scanId, '10.0.5.1', [{ ip: '10.0.5.9' }, { ip: '10.0.5.1', hostname: 'box', ports, os: { name: 'Linux 5' } }])
    let inv = (await detailsOf(w.t, a.eventId)).investigation
    assert.equal(inv.status, 'completed')
    assert.equal(inv.open_ports.length, 50)
    assert.equal(inv.os, 'Linux 5')
    assert.equal(inv.hostname, 'box')
    assert.equal(inv.scan_id, scan.scanId)
    assert.equal(inv.agent_id, undefined, 'the investigation object is replaced whole, as jsonb || did')

    await recordInvestigationResult(w.t.db, info, scan.scanId, '10.0.5.1', [])
    inv = (await detailsOf(w.t, a.eventId)).investigation
    assert.equal(inv.status, 'no_answer')
    assert.equal(inv.hostname, null)
    assert.deepEqual(inv.open_ports, [])

    await recordInvestigationFailure(w.t.db, info, scan.scanId, 'x'.repeat(900))
    inv = (await detailsOf(w.t, a.eventId)).investigation
    assert.equal(inv.status, 'failed')
    assert.equal(inv.reason.length, 500)
    assert.ok(!Number.isNaN(Date.parse(inv.completed_at)))
    assert.equal((await detailsOf(w.t, a.eventId)).source, 'passive_scan')
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { unquiet(); errors.restore(); w.t.close() }
})
