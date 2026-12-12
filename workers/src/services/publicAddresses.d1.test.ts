// The organisation's public addresses on D1 (services/publicAddresses.ts). Expected values come from the
// Postgres SQL of 53e9740 (same order, same alerts).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { agents, assetAddresses, auditLogs, ctiIndicators, events, publicAddresses } from '../db/schema.d1'
import {
  addressesWithAsset, checkPublicAddresses, checkTenantAddresses, listPublicAddresses, pruneUnusedPublicAddresses, recordPublicAddress,
} from './publicAddresses'
import { sql } from 'drizzle-orm'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - DAY * days)
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

test('public address list matches Neon order with NULL last', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(t.db)
    const other = await seedTenant(t.db)
    const [a1] = await d.insert(agents).values({ tenantId: tenant, name: 'b-agent', apiKeyHash: 'k', publicIp: '1.1.1.2', lastHeartbeat: ago(0.01) }).returning()
    await d.insert(agents).values({ tenantId: tenant, name: 'a-agent', apiKeyHash: 'k', publicIp: '1.1.1.2', lastHeartbeat: ago(0.02) })
    await d.insert(agents).values({ tenantId: tenant, name: 'slow-agent', apiKeyHash: 'k', publicIp: '1.1.1.2', lastHeartbeat: ago(0.2) })   // checked in 4.8 hours ago
    await d.insert(agents).values({ tenantId: tenant, name: 'retired-agent', apiKeyHash: 'k', publicIp: '1.1.1.2', lastHeartbeat: ago(0.01), retiredAt: ago(1) })
    const fiveDays = ago(5)
    const row = (ip: string, over: Partial<typeof publicAddresses.$inferInsert>) => d.insert(publicAddresses).values({ tenantId: tenant, ip, source: 'agent', ...over })
    await row('1.1.1.1', { status: 'ours', lastSeen: ago(100), firstSeen: ago(100) })                     // ours: listed whatever its age, first
    await row('1.1.1.2', { lastSeen: ago(1), firstSeen: ago(5), lastAgentId: a1!.agentId, blocklists: { listings: [] }, checkedAt: ago(0.5) })
    await row('1.1.1.3', { status: 'not_ours', lastSeen: ago(2) })                                         // not ours: last
    await row('1.1.1.4', { source: 'manual', lastSeen: null, note: 'typed in' })                           // never seen: NULL last among the rest
    await row('1.1.1.5', { lastSeen: ago(100) })                                                           // agent only, unused for 100 days: left out
    await row('1.1.1.6', { lastSeen: fiveDays })
    await row('1.1.1.7', { lastSeen: fiveDays })                                                           // same day as .6: by address
    await d.insert(publicAddresses).values({ tenantId: other, ip: '1.1.1.2', source: 'agent', lastSeen: ago(10) })   // another tenant's agents use .2 too
    await d.insert(publicAddresses).values({ tenantId: other, ip: '1.1.1.6', source: 'agent', lastSeen: ago(60) })   // too old to count as shared

    const list = await listPublicAddresses(d, tenant)
    assert.deepEqual(list.map((r) => r.ip), ['1.1.1.1', '1.1.1.2', '1.1.1.6', '1.1.1.7', '1.1.1.4', '1.1.1.3'])
    const [ours, used] = list
    assert.equal(ours!.status, 'ours')
    assert.equal(used!.shared, true)
    assert.equal(typeof used!.shared, 'boolean')
    assert.equal(list.find((r) => r.ip === '1.1.1.6')!.shared, false, 'another tenant used it 60 days ago: not shared')
    assert.deepEqual(used!.agents_now.map((a) => a.name), ['a-agent', 'b-agent'], 'checked in within 2 hours, not retired, by name')
    assert.deepEqual(used!.last_agent, { agent_id: a1!.agentId, name: 'b-agent' })
    assert.equal(ours!.last_agent, null)
    assert.deepEqual(ours!.agents_now, [])
    assert.deepEqual(used!.blocklists, { listings: [] })
    assert.equal(ours!.blocklists, null)
    assert.match(used!.first_seen!, ISO)
    assert.match(used!.checked_at!, ISO)
    assert.equal(list.find((r) => r.ip === '1.1.1.4')!.last_seen, null)
    assert.equal(list.find((r) => r.ip === '1.1.1.4')!.note, 'typed in')
    assert.deepEqual((await listPublicAddresses(d, other)).map((r) => r.ip), ['1.1.1.2', '1.1.1.6'])
  } finally { t.close() }
})

test('recordPublicAddress reports whether the address is new, and keeps first_seen', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const [agent] = await t.db.insert(agents).values({ tenantId: tenant, name: 'a', apiKeyHash: 'k' }).returning()
    const t0 = new Date('2026-12-01T10:00:00.000Z')
    assert.equal(await recordPublicAddress(t.db, tenant, agent!.agentId, '8.8.4.4', t0), true)
    const t1 = new Date('2026-12-02T10:00:00.000Z')
    assert.equal(await recordPublicAddress(t.db, tenant, agent!.agentId, '8.8.4.4', t1), false)
    const [r] = await t.db.select().from(publicAddresses).where(eq(publicAddresses.ip, '8.8.4.4'))
    assert.equal(r!.firstSeen!.toISOString(), t0.toISOString())
    assert.equal(r!.lastSeen!.toISOString(), t1.toISOString())
    assert.equal(r!.lastAgentId, agent!.agentId)
    assert.equal(r!.status, 'unconfirmed')
    // a hand-added address with no first sighting takes the first heartbeat's
    await t.db.insert(publicAddresses).values({ tenantId: tenant, ip: '9.9.9.9', source: 'manual' })
    assert.equal(await recordPublicAddress(t.db, tenant, agent!.agentId, '9.9.9.9', t1), false)
    assert.equal((await t.db.select().from(publicAddresses).where(eq(publicAddresses.ip, '9.9.9.9')))[0]!.firstSeen!.toISOString(), t1.toISOString())
  } finally { t.close() }
})

test('retention deletes agent-only addresses unused for 180 days and counts them', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const row = (ip: string, over: Partial<typeof publicAddresses.$inferInsert>) => t.db.insert(publicAddresses).values({ tenantId: tenant, ip, source: 'agent', ...over })
    await row('2.2.2.1', { lastSeen: ago(200) })
    await row('2.2.2.2', { lastSeen: ago(200), status: 'ours' })
    await row('2.2.2.3', { lastSeen: ago(200), source: 'manual' })
    await row('2.2.2.4', { lastSeen: ago(100) })
    await row('2.2.2.5', { lastSeen: null })
    const n = await pruneUnusedPublicAddresses(t.db)
    assert.equal(n, 1)
    assert.equal(typeof n, 'number')
    assert.deepEqual((await t.db.select().from(publicAddresses)).map((r) => r.ip).sort(), ['2.2.2.2', '2.2.2.3', '2.2.2.4', '2.2.2.5'])
  } finally { t.close() }
})

test('the asset an address alerts on: the gateway, else the agent computer, else an asset holding it', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const gw = await seedAsset(d, { tenantId: tenant, hostname: 'gw', ipAddress: '192.168.1.1' })
    const gwUnscoped = await seedAsset(d, { tenantId: tenant, hostname: 'gw-typed', ipAddress: '192.168.1.1' })
    const host = await seedAsset(d, { tenantId: tenant, hostname: 'host', ipAddress: '10.0.0.5' })
    const holder = await seedAsset(d, { tenantId: tenant, hostname: 'holder', ipAddress: '5.5.5.5' })
    await d.insert(assetAddresses).values({ assetId: gw, tenantId: tenant, networkKey: '192.168.1.0/24', ipAddress: '192.168.1.1' })
    const [withGw] = await d.insert(agents).values({ tenantId: tenant, name: 'with-gateway', apiKeyHash: 'k', config: { default_gateway: '192.168.1.1' }, hostAssetId: host }).returning()
    const [plain] = await d.insert(agents).values({ tenantId: tenant, name: 'plain', apiKeyHash: 'k', hostAssetId: host }).returning()
    const row = (ip: string, agentId: string | null) => d.insert(publicAddresses).values({ tenantId: tenant, ip, lastAgentId: agentId })
    await row('7.7.7.1', withGw!.agentId)
    await row('7.7.7.2', plain!.agentId)
    await row('5.5.5.5', null)
    await row('7.7.7.9', null)
    const byIp = async (where = sql`true`) => Object.fromEntries((await addressesWithAsset(d, sql`${where}`)).map((r) => [r.ip, r.asset_id]))
    const found = await byIp()
    assert.equal(found['7.7.7.1'], gw, "the gateway the agent named (the one on the agent's /24)")
    assert.equal(found['7.7.7.2'], host, "the agent's own computer")
    assert.equal(found['5.5.5.5'], holder, 'an asset holding the address')
    assert.equal(found['7.7.7.9'], null)
    // two assets at the gateway address: a row with no network (typed in) sorts before the matching /24, as a Postgres DESC puts NULL first
    await d.insert(assetAddresses).values({ assetId: gwUnscoped, tenantId: tenant, networkKey: null, ipAddress: '192.168.1.1' })
    assert.equal((await byIp())['7.7.7.1'], gwUnscoped)
    const one = await addressesWithAsset(d, sql`p.ip = '7.7.7.1'`)
    assert.equal(one.length, 1)
    assert.equal(one[0]!.blocklists, null)
  } finally { t.close() }
})

test('R11: listings from feed IPs and URL hosts, alerts created, updated, resolved and reopened', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const host = await seedAsset(d, { tenantId: tenant, hostname: 'edge', ipAddress: '10.0.0.5' })
    const [agent] = await d.insert(agents).values({ tenantId: tenant, name: 'a', apiKeyHash: 'k', hostAssetId: host }).returning()
    const [ours] = await d.insert(publicAddresses).values({ tenantId: tenant, ip: '203.0.113.5', status: 'ours', lastAgentId: agent!.agentId, lastSeen: ago(1) }).returning()
    await d.insert(publicAddresses).values({ tenantId: tenant, ip: '198.51.100.7', lastAgentId: agent!.agentId, lastSeen: ago(1) })
    const ind = (type: 'ip' | 'url', value: string, over: Partial<typeof ctiIndicators.$inferInsert> = {}) =>
      d.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType: type, value, confidenceScore: '0.90', lastSeen: ago(1), ...over })
    await ind('ip', '203.0.113.5')
    await ind('url', 'http://203.0.113.5:8080/mal.exe')
    await ind('url', 'https://203.0.113.5')                                    // the host is the whole value
    await ind('url', 'http://1203.0.113.5/x')                                  // another address that contains it
    await ind('url', 'http://user@203.0.113.5/x')                              // not a bare IP host
    await ind('url', 'ftp://example.org/203.0.113.5')                          // the address in a path
    await ind('ip', '198.51.100.7', { lastSeen: ago(40) })                     // not listed for 40 days: no longer matches
    await ind('url', 'http://198.51.100.7/x', { toIds: false })                // not for detection

    const r1 = await checkPublicAddresses(d, { tenantId: tenant })
    assert.deepEqual(r1, { addresses: 2, listed: 1, created: 1, updated: 0, reopened: 0, resolved: 0 })
    const [stored] = await d.select().from(publicAddresses).where(eq(publicAddresses.publicAddressId, ours!.publicAddressId))
    const listings = (stored!.blocklists as { listings: { kind: string; value: string; confidence: number }[] }).listings
    assert.deepEqual(listings.map((l) => [l.kind, l.value]).sort(), [['c2', '203.0.113.5'], ['malware', 'http://203.0.113.5:8080/mal.exe'], ['malware', 'https://203.0.113.5']])
    assert.equal(listings[0]!.confidence, 0.9, 'a number, not a string')
    assert.match(stored!.checkedAt!.toISOString(), ISO)
    const [alert] = await d.select().from(events).where(eq(events.eventType, 'cti_match'))
    assert.equal(alert!.assetId, host)
    assert.equal(alert!.severity, 'critical')
    assert.equal(alert!.status, 'open')
    assert.equal((alert!.details as { match_kind: string }).match_kind, 'public_address')

    // nothing changed: nothing written
    assert.deepEqual(await checkPublicAddresses(d, { all: true }), { addresses: 2, listed: 1, created: 0, updated: 0, reopened: 0, resolved: 0 })
    // the C2 listing goes: severity high and the listings change, other details stay (the `||` merge)
    await d.delete(ctiIndicators).where(sql`${ctiIndicators.indicatorType} = 'ip'`)
    const r3 = await checkTenantAddresses(d, tenant)
    assert.deepEqual(r3, { addresses: 2, listed: 1, created: 0, updated: 1, reopened: 0, resolved: 0 })
    const [high] = await d.select().from(events).where(eq(events.eventId, alert!.eventId))
    assert.equal(high!.severity, 'high')
    assert.equal((high!.details as { sources: string[] }).sources.length, 1)
    assert.equal((high!.details as { rule: string }).rule, 'R11')
    // every listing goes: the alert closes, with an audit row
    await d.delete(ctiIndicators)
    assert.deepEqual(await checkPublicAddresses(d, { tenantId: tenant }), { addresses: 2, listed: 0, created: 0, updated: 0, reopened: 0, resolved: 1 })
    const [closed] = await d.select().from(events).where(eq(events.eventId, alert!.eventId))
    assert.equal(closed!.status, 'resolved')
    assert.match(closed!.resolutionNote!, /^Auto-resolved/)
    // listed again: the same alert reopens
    await ind('ip', '203.0.113.5')
    const r5 = await checkPublicAddresses(d, { tenantId: tenant })
    assert.deepEqual(r5, { addresses: 2, listed: 1, created: 0, updated: 0, reopened: 1, resolved: 0 })
    const [again] = await d.select().from(events).where(eq(events.eventId, alert!.eventId))
    assert.equal(again!.status, 'open')
    assert.equal(again!.occurrences, 2)
    assert.equal(again!.resolutionNote, 'Reopened: the address is on a blocklist again')
    assert.equal((await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'alert_auto'))).length, 2)
    // a person's false positive stays closed
    await d.update(events).set({ status: 'false_positive' }).where(eq(events.eventId, alert!.eventId))
    assert.deepEqual(await checkPublicAddresses(d, { tenantId: tenant }), { addresses: 2, listed: 1, created: 0, updated: 0, reopened: 0, resolved: 0 })
  } finally { t.close() }
})

test('R11 over 250 addresses writes the listings in several statements', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const rows = Array.from({ length: 250 }, (_, i) => ({ tenantId: tenant, ip: `100.64.${Math.floor(i / 250)}.${i % 250}`, lastSeen: ago(1) }))
    for (let i = 0; i < rows.length; i += 10) await d.insert(publicAddresses).values(rows.slice(i, i + 10))
    await d.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType: 'ip', value: '100.64.0.249', lastSeen: ago(1) })
    t.stats.statements = 0
    const r = await checkPublicAddresses(d, { tenantId: tenant })
    assert.equal(r.addresses, 250)
    assert.equal(r.listed, 1)
    assert.ok(t.stats.statements < 20)
    assert.equal((await d.select().from(publicAddresses).where(eq(publicAddresses.ip, '100.64.0.249')))[0]!.blocklists !== null, true)
  } finally { t.close() }
})
