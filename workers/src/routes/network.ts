// The network agent (agent-gui/eagleeye/netagent): what its crawl of the routers and switches
// found, beyond the addresses (those go through POST /scans/ingest with scan_type 'snmp').
//
//   POST /network/topology      the agent: its polled devices, the cables between them, and
//                               where each device is plugged in (after the addresses' ingest,
//                               so the assets exist)
//   GET  /network/links         the tenant's cables, for the topology view
//   POST /network/run/:agentId  "Run now": a crawl job for a network agent
//   GET  /network/map           the measured network as one graph (lib/networkMap.ts)
//   GET  /network/public-addresses           the organisation's public addresses (D4)
//   POST /network/public-addresses           add one by hand (the organisation's own)
//   PATCH/DELETE /network/public-addresses/:id   mark ours / not ours / unconfirmed, note; remove

import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, eq, isNull, or, sql } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, hasAction, requireAction, requireTenantSuperadmin } from '../middleware/auth'
import { getDb } from '../db/client'
import { descPg, inJson, isoShift, jsonChunks, jsonMerge, jx, rawStatement } from '../db/d1Sql'
import { jsonChunksByBytes, shrinkObject, utf8Bytes } from '../lib/valueSize'
import { agents, assetAddresses, assetIdentifiers, assets, auditLogs, networkLinks, publicAddresses, scanResults, tenants } from '../db/schema.d1'
import { audit } from '../services/audit'
import { PUBLIC_ADDRESS_STATUSES, publicIpOf } from '../lib/publicAddress'
import { checkTenantAddresses, listPublicAddresses } from '../services/publicAddresses'
import { jobRefusal } from '../lib/agentPolicy'
import { agentPolicy } from '../services/agentPolicy'
import { cleanSelf, pickHostAsset, selfIdentifierMac } from '../lib/networkAgentHost'
import { sourcesStatement } from '../services/assetSources'
import { closeReviewedNewDevices } from '../services/alertHygiene'
import { MAP_DAYS, loadMapNetworks, loadNetworkMap } from '../services/networkMap'
import { normalizeMac } from '../lib/mac'
import {
  assetIndex, crawlSubnets, deviceAssets, linkRows, planLocations, topologySchema, type AssetRef, type CrawlHost,
} from '../lib/networkTopology'

const app = new Hono<{ Bindings: Env }>()
type Db = ReturnType<typeof getDb>

// Links not seen for this long are left out of GET /links (the cable was moved or the
// device is gone); the rows stay for history.
const LINK_DAYS = 30
// Addresses and MACs travel as one JSON parameter per chunk (inJson), so a chunk is cut by size, not by D1's 100 parameters:
// 5,000 values is about 100 KB, and a 50,000-host crawl is a few statements.
const CHUNK = 5000

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('')
}

function sameHash(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

async function authenticateAgent(c: { req: { header(name: string): string | undefined } }, db: Db) {
  const auth = c.req.header('Authorization')
  const agentId = c.req.header('X-Agent-ID')
  if (!auth?.startsWith('Bearer ') || !agentId || !z.string().uuid().safeParse(agentId).success) return null
  const [agent] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
  return agent && !agent.retiredAt && sameHash(await sha256Hex(auth.slice(7)), agent.apiKeyHash) ? agent : null
}

/** The tenant's current addresses for these IPs and MACs (asset_addresses), and the assets'
 *  own address and MAC (an asset with an agent keeps its own there). */
async function assetRefs(db: Db, tenantId: string, ips: string[], macs: string[]): Promise<AssetRef[]> {
  const refs: AssetRef[] = []
  for (let i = 0; i < Math.max(ips.length, macs.length); i += CHUNK) {
    const ipPart = ips.slice(i, i + CHUNK)
    const macPart = macs.slice(i, i + CHUNK)
    const addrConds = [ipPart.length ? inJson(assetAddresses.ipAddress, ipPart) : undefined,
      macPart.length ? inJson(assetAddresses.macAddress, macPart) : undefined].filter(Boolean)
    const assetConds = [ipPart.length ? inJson(assets.ipAddress, ipPart) : undefined,
      macPart.length ? inJson(assets.macAddress, macPart) : undefined].filter(Boolean)
    if (!addrConds.length) continue
    const [addrs, own] = await Promise.all([
      db.select({ assetId: assetAddresses.assetId, ip: assetAddresses.ipAddress, mac: assetAddresses.macAddress })
        .from(assetAddresses)
        .where(and(eq(assetAddresses.tenantId, tenantId), isNull(assetAddresses.endedAt), or(...addrConds))),
      db.select({ assetId: assets.assetId, ip: assets.ipAddress, mac: assets.macAddress })
        .from(assets).where(and(eq(assets.tenantId, tenantId), or(...assetConds))),
    ])
    refs.push(...addrs, ...own)
  }
  return refs
}

/**
 * Links a network agent to the asset it runs on (lib/networkAgentHost.ts), from what its crawl
 * upload said about itself. Its MAC, when maker-assigned, is kept as the agent's own identifier
 * (scan ingest rule 1-agent then knows the machine by it) and its name fills an empty hostname; an agent's machine is a
 * managed device, so its new-device alert closes.
 */
async function bindOwnMachine(db: Db, agent: typeof agents.$inferSelect, tenantId: string, raw: unknown, now: Date): Promise<void> {
  const self = cleanSelf(raw)
  if (!self) return
  const refs = await assetRefs(db, tenantId, self.ip ? [self.ip] : [], self.mac ? [self.mac] : [])
  const ids = [...new Set(refs.map((r) => r.assetId))]
  if (!ids.length) return
  const polled = new Set((await db.select({ assetId: assets.assetId }).from(assets)
    .where(and(inJson(assets.assetId, ids), sql`${assets.networkDevice} IS NOT NULL`))).map((r) => r.assetId))
  const assetId = pickHostAsset(self, refs.map((r) => ({ ...r, networkDevice: polled.has(r.assetId) })))
  if (!assetId) return
  const ownMac = selfIdentifierMac(self)
  const statements = [
    // "Seen by": the machine runs this network agent (at most one write an hour)
    sourcesStatement(db, [{ assetId, tenantId, kind: 'agent', ref: agent.agentId, at: now }])!,
    ...(assetId !== agent.hostAssetId ? [db.update(agents).set({ hostAssetId: assetId }).where(eq(agents.agentId, agent.agentId))] : []),
    ...(self.hostname ? [db.update(assets).set({ hostname: self.hostname })
      .where(and(eq(assets.assetId, assetId), sql`NULLIF(trim(${assets.hostname}), '') IS NULL`))] : []),
    ...(ownMac ? [db.insert(assetIdentifiers)
      .values({ assetId, tenantId, kind: 'mac', value: ownMac, source: 'agent', firstSeen: now, lastSeen: now })
      .onConflictDoUpdate({ target: [assetIdentifiers.assetId, assetIdentifiers.kind, assetIdentifiers.value], set: { lastSeen: now } })] : []),
  ]
  if (statements.length) await db.batch(statements as [typeof statements[0], ...typeof statements])
  if (assetId !== agent.hostAssetId) {
    await closeReviewedNewDevices(db, { assetIds: [assetId] })
    console.log(`[network] ${agent.name}: runs on asset ${assetId}`)
  }
}

/** One polled device's record (assets.network_device) as it travels, ESCAPED inside a chunk (quotes and backslashes double), at most. */
const MAX_DEVICE_RECORD_BYTES = 1_000_000
/** The record's JSON text; one whose escaped form passes the cap loses its longest lists (marked truncated), by a smaller target each round. */
function fitDeviceRecord(record: Record<string, unknown>): string {
  let target = MAX_DEVICE_RECORD_BYTES
  let text = ''
  for (let round = 0; round < 6; round++) {
    text = JSON.stringify(shrinkObject(record, 'a network device record', { target, bestEffort: true,
      keep: ['name', 'label', 'os', 'vendor', 'version', 'object_id', 'agent_id', 'seen_at'] }).value)
    const escaped = utf8Bytes(JSON.stringify(text))
    if (escaped <= MAX_DEVICE_RECORD_BYTES) return text
    target = Math.floor(target * (MAX_DEVICE_RECORD_BYTES / escaped) * 0.95)
  }
  return text
}

// ── POST /topology ── the network agent's devices, cables and locations ───────
app.post('/topology', zValidator('json', topologySchema, (result, c) => {
  if (!result.success) return c.json({ detail: result.error.issues[0]?.message ?? 'Invalid topology' }, 400)
}), async (c) => {
  try {
    const db = getDb(c.env)
    const agent = await authenticateAgent(c, db)
    if (!agent) return c.json({ detail: 'Invalid credentials' }, 401)
    if (agent.kind !== 'network' || !agent.tenantId) {
      return c.json({ detail: 'Only a network agent sends a network topology' }, 403)
    }
    const tenantId = agent.tenantId
    const body = c.req.valid('json')
    const seenAt = new Date()

    const ips = [...new Set([
      ...body.devices.flatMap((d) => [d.address, ...d.addresses.map((a) => a.ip)]),
      ...body.hosts.map((h) => h.ip).filter((ip): ip is string => !!ip),
    ])]
    const macs = [...new Set([
      ...body.devices.flatMap((d) => d.interfaces.map((i) => normalizeMac(i.mac))),
      ...body.hosts.map((h) => normalizeMac(h.mac)),
    ].filter((m): m is string => !!m))]
    const index = assetIndex(await assetRefs(db, tenantId, ips, macs))
    const deviceAsset = deviceAssets(body.devices, index)

    // What each polled device is: kept on its asset, shown on the asset page. One UPDATE ... FROM per chunk of devices (the rows
    // travel as one JSON parameter; every statement of a batch counts toward D1's 1000 queries a request). Two devices that
    // are one asset: the later one stays, as when they were written one after the other.
    const deviceRecords = new Map<string, string>()
    for (const d of body.devices) {
      const assetId = deviceAsset.get(d.label)
      if (!assetId) continue
      // a record is one D1 value and travels inside a chunk (escaped): one over 1 MB (2,000 interfaces with long aliases) loses
      // its longest lists, marked truncated
      deviceRecords.set(assetId, fitDeviceRecord({
        name: d.name, label: d.label, descr: d.descr ?? null, os: d.os ?? null, version: d.version ?? null,
        vendor: d.vendor ?? null, object_id: d.object_id ?? null, uptime_seconds: d.uptime_seconds ?? null,
        found_via: d.found_via ?? null, bridge_mac: d.bridge_mac ?? null, interfaces: d.interfaces,
        addresses: d.addresses, vlans: d.vlans ?? [], notes: d.notes ?? [], errors: d.errors ?? [],
        agent_id: agent.agentId, seen_at: seenAt.toISOString(),
      }))
    }
    // a device record can be 300 KB (2,000 interfaces): chunks up to 1 MB, under D1's 2 MB a value
    // (MATERIALIZED: without table statistics the planner may drive from the tenant index and scan json_each once per asset row,
    // seconds for 50,000 assets; materialized, it drives from the JSON rows and finds each asset by its key. db/jsonJoinPlan.d1.test.ts)
    const deviceStatements = jsonChunksByBytes([...deviceRecords].map(([assetId, record]) => ({ assetId, record })), 1_000_000).map((chunk) => rawStatement(db, sql`
      WITH j AS MATERIALIZED (SELECT ${jx('assetId')} AS id, ${jx('record')} AS record FROM json_each(${chunk}) j)
      UPDATE assets SET network_device = j.record, updated_at = ${seenAt.toISOString()}
      FROM j
      WHERE assets.asset_id = j.id AND assets.tenant_id = ${tenantId}`))
    if (deviceStatements.length) await db.batch(deviceStatements as unknown as Parameters<typeof db.batch>[0])

    // One row per cable; seen again = last_seen moves on.
    const rows = linkRows(body.links)
    const assetOfName = (n: string) => deviceAsset.get(n) ?? null
    const linkStatements = jsonChunks(rows.map((r) => ({
      aName: r.aName, aPort: r.aPort, aAssetId: assetOfName(r.aName), bName: r.bName, bPort: r.bPort, bAssetId: assetOfName(r.bName),
      protocols: JSON.stringify(r.protocols),
    }))).map((chunk) => rawStatement(db, sql`
      INSERT INTO network_links (tenant_id, agent_id, a_name, a_port, a_asset_id, b_name, b_port, b_asset_id, protocols, first_seen, last_seen)
      SELECT ${tenantId}, ${agent.agentId}, ${jx('aName')}, ${jx('aPort')}, ${jx('aAssetId')}, ${jx('bName')}, ${jx('bPort')}, ${jx('bAssetId')},
             ${jx('protocols')}, ${seenAt.toISOString()}, ${seenAt.toISOString()}
      FROM json_each(${chunk}) j WHERE true
      ON CONFLICT (tenant_id, a_name, a_port, b_name, b_port) DO UPDATE SET
        last_seen = excluded.last_seen, agent_id = excluded.agent_id, protocols = excluded.protocols,
        a_asset_id = COALESCE(excluded.a_asset_id, network_links.a_asset_id),
        b_asset_id = COALESCE(excluded.b_asset_id, network_links.b_asset_id)`))
    if (linkStatements.length) await db.batch(linkStatements as unknown as Parameters<typeof db.batch>[0])

    // Where each device is plugged in: one UPDATE ... FROM per chunk of up to 2,000 rows (a row is about 300 bytes).
    const locations = planLocations(body.hosts as CrawlHost[], index, deviceAsset, agent.agentId, seenAt.toISOString())
    const locationStatements = jsonChunks(locations.map((l) => ({ assetId: l.assetId, loc: JSON.stringify(l.location) })), 400_000, 2000)
      .map((chunk) => rawStatement(db, sql`
        WITH j AS MATERIALIZED (SELECT ${jx('assetId')} AS id, ${jx('loc')} AS loc FROM json_each(${chunk}) j)
        UPDATE assets SET network_location = j.loc
        FROM j
        WHERE assets.asset_id = j.id AND assets.tenant_id = ${tenantId}`))
    if (locationStatements.length) await db.batch(locationStatements as unknown as Parameters<typeof db.batch>[0])

    // The machine this agent runs on, now that the crawl has put it on the inventory.
    try {
      await bindOwnMachine(db, agent, tenantId, body.self, seenAt)
    } catch (err) {
      console.error('network POST /topology: linking the agent to its machine failed:', err)
    }

    // The crawl's numbers on its Discovery record (only the agent's own record).
    const summary = {
      devices: body.devices.length, links: rows.length, addresses: body.hosts.filter((h) => h.ip).length,
      located: locations.filter((l) => l.location.port).length,
      subnets: crawlSubnets(body.devices),          // the networks it reached (Discovery's Networks list)
      notes: body.devices.flatMap((d) => (d.notes ?? []).map((n) => `${d.label}: ${n}`)).slice(0, 20),
      unreachable: body.stats?.unreachable ?? [], skipped: body.stats?.skipped ?? 0,
      seconds: body.stats?.seconds ?? null, requests: body.stats?.requests ?? null,
      bytes_received: body.stats?.bytes_received ?? null,
    }
    if (body.scan_id) {
      await db.update(scanResults)
        .set({ networkInfo: jsonMerge(scanResults.networkInfo, { crawl: summary }) })
        .where(and(eq(scanResults.scanId, body.scan_id), eq(scanResults.agentId, agent.agentId)))
    }
    return c.json({
      devices: body.devices.length, devices_matched: deviceAsset.size, links: rows.length,
      locations: locations.length, located_on_ports: summary.located,
    })
  } catch (err) {
    console.error('network POST /topology error:', err)
    return c.json({ detail: 'Failed to store the network topology' }, 500)
  }
})

// ── GET /links ── the tenant's cables seen in the last LINK_DAYS ───────────────
app.get('/links', authMiddleware, requireAction('network.view'), async (c) => {
  const user = c.get('user')
  if (!user.tenantId) return c.json({ links: [] })
  const db = getDb(c.env)
  const rows = await db.select().from(networkLinks)
    .where(and(eq(networkLinks.tenantId, user.tenantId),
      sql`${networkLinks.lastSeen} > ${isoShift(`-${LINK_DAYS} days`)}`))
    .orderBy(networkLinks.aName, networkLinks.aPort)
    .limit(5000)
  return c.json({
    links: rows.map((r) => ({
      link_id: r.linkId, agent_id: r.agentId, protocols: r.protocols,
      a: { device: r.aName, port: r.aPort, asset_id: r.aAssetId },
      b: { device: r.bName, port: r.bPort, asset_id: r.bAssetId },
      first_seen: r.firstSeen, last_seen: r.lastSeen,
    })),
  })
})

// ── POST /run/:agentId ── "Run now": the network agent crawls at its next heartbeat ──
app.post('/run/:agentId', authMiddleware, requireAction('network.map.run'), async (c) => {
  const user = c.get('user')
  const agentId = c.req.param('agentId')
  if (!z.string().uuid().safeParse(agentId).success) return c.json({ detail: 'Invalid agent id' }, 400)
  const db = getDb(c.env)
  const found = await agentPolicy(db, agentId)
  if (!found || found.agent.tenantId !== user.tenantId) return c.json({ detail: 'Agent not found' }, 404)
  if (found.agent.retiredAt) return c.json({ detail: 'This agent is retired' }, 400)
  if (found.agent.kind !== 'network') return c.json({ detail: 'This is not a network agent' }, 400)
  const refusal = jobRefusal(found.resolved.effective, 'snmp')
  if (refusal) return c.json({ detail: refusal }, 409)
  const [waiting] = await db.select({ scanId: scanResults.scanId }).from(scanResults)
    .where(and(eq(scanResults.agentId, agentId), eq(scanResults.scanType, 'snmp'),
      inJson(scanResults.status, ['pending', 'running'])))
    .orderBy(descPg(scanResults.startedAt)).limit(1)
  if (waiting) return c.json({ scan_id: waiting.scanId, status: 'already waiting' })
  const [job] = await db.insert(scanResults).values({
    agentId, tenantId: user.tenantId, scanType: 'snmp', subnet: 'snmp-crawl', status: 'pending',
    hostsDiscovered: 0, rawResults: [], networkInfo: { trigger: 'manual' },
  }).returning({ scanId: scanResults.scanId })
  await db.insert(auditLogs).values({
    userId: user.userId, tenantId: user.tenantId, actionType: 'agent.network_run', targetEntity: agentId,
    previousState: null, newState: { scan_id: job?.scanId },
  }).catch((err) => console.error('network run audit failed:', err))
  return c.json({ scan_id: job?.scanId, status: 'pending' }, 201)
})

// ── GET /map ── routers, switches, cables and where each device is plugged in, and every
// network the tenant's agents see (its gateway, the agents watching it, its devices) ───
app.get('/map', authMiddleware, requireAction('network.view'), async (c) => {
  const user = c.get('user')
  const tenantId = user.role === 'superadmin' ? c.req.query('tenant_id') : user.tenantId
  if (!tenantId || !z.string().uuid().safeParse(tenantId).success) {
    return c.json({ nodes: [], edges: [], agents: [], networks: [], days: MAP_DAYS })
  }
  try {
    const db = getDb(c.env)
    const [map, netAgents] = await Promise.all([
      loadNetworkMap(db, tenantId),
      db.select({ agentId: agents.agentId, name: agents.name, lastHeartbeat: agents.lastHeartbeat }).from(agents)
        .where(and(eq(agents.tenantId, tenantId), eq(agents.kind, 'network'), isNull(agents.retiredAt))),
    ])
    const networks = await loadMapNetworks(db, tenantId, map.nodes)
    return c.json({
      ...map, networks, days: MAP_DAYS,
      agents: netAgents.map((a) => ({ agent_id: a.agentId, name: a.name, last_heartbeat: a.lastHeartbeat })),
    })
  } catch (err) {
    console.error('network GET /map error:', err)
    return c.json({ detail: 'Failed to build the network map' }, 500)
  }
})

// ── Public addresses (lib/publicAddress.ts, services/publicAddresses.ts) ──────────────
const NOT_PUBLIC = 'Enter a public IPv4 or IPv6 address. Private and reserved ranges are not reachable from the internet.'
const noteSchema = z.string().trim().max(200).nullable().optional()

app.get('/public-addresses', authMiddleware, requireAction('network.view'), async (c) => {
  const user = c.get('user')
  const tenantId = user.role === 'superadmin' ? c.req.query('tenant_id') : user.tenantId
  if (!tenantId || !z.string().uuid().safeParse(tenantId).success) {
    return c.json({ items: [], can_edit: false })
  }
  const db = getDb(c.env)
  return c.json({
    items: await listPublicAddresses(db, tenantId),
    can_edit: hasAction(user, 'network.public_address.edit'),
  })
})

// {ip, note?}: the organisation's own address (a server's, the office's static IP). An address agents
// already reported becomes "ours".
app.post('/public-addresses', authMiddleware, requireAction('network.public_address.edit'),
  zValidator('json', z.object({ ip: z.string().max(64), note: noteSchema })),
  async (c) => {
    const user = c.get('user')
    const body = c.req.valid('json')
    const ip = publicIpOf(body.ip)
    if (!ip) return c.json({ detail: NOT_PUBLIC }, 400)
    const db = getDb(c.env)
    const now = new Date()
    const note = body.note || null
    const [row] = await db.insert(publicAddresses)
      .values({ tenantId: user.tenantId!, ip, source: 'manual', status: 'ours', note })
      .onConflictDoUpdate({
        target: [publicAddresses.tenantId, publicAddresses.ip],
        set: { status: 'ours', updatedAt: now, ...(note ? { note } : {}) },
      })
      .returning({ id: publicAddresses.publicAddressId, source: publicAddresses.source })
    await audit(db, c, {
      userId: user.userId, tenantId: user.tenantId ?? null, actionType: 'public_address.add', targetEntity: row?.id ?? null,
      previousState: null, newState: { ip, status: 'ours', note },
    })
    const check = await checkTenantAddresses(db, user.tenantId!)
    return c.json({ public_address_id: row?.id, ip, status: 'ours', check }, 201)
  })

// {status?, note?}
app.patch('/public-addresses/:id', authMiddleware, requireAction('network.public_address.edit'),
  zValidator('json', z.object({ status: z.enum(PUBLIC_ADDRESS_STATUSES).optional(), note: noteSchema })),
  async (c) => {
    const user = c.get('user')
    const id = c.req.param('id')
    if (!z.string().uuid().safeParse(id).success) return c.json({ detail: 'Invalid address id' }, 400)
    const body = c.req.valid('json')
    if (body.status === undefined && body.note === undefined) return c.json({ detail: 'Nothing to change' }, 400)
    const db = getDb(c.env)
    const [current] = await db.select().from(publicAddresses)
      .where(and(eq(publicAddresses.publicAddressId, id), eq(publicAddresses.tenantId, user.tenantId!))).limit(1)
    if (!current) return c.json({ detail: 'Address not found' }, 404)
    const next = {
      ...(body.status !== undefined ? { status: body.status } : {}),
      ...(body.note !== undefined ? { note: body.note || null } : {}),
    }
    await db.update(publicAddresses).set({ ...next, updatedAt: new Date() }).where(eq(publicAddresses.publicAddressId, id))
    await audit(db, c, {
      userId: user.userId, tenantId: user.tenantId ?? null, actionType: 'public_address.update', targetEntity: id,
      previousState: { ip: current.ip, status: current.status, note: current.note }, newState: { ip: current.ip, ...next },
    })
    // A status change changes its alert: firm, a review item, or none (R11)
    const changed = next.status !== undefined && next.status !== current.status
    const check = changed ? await checkTenantAddresses(db, user.tenantId!) : null
    return c.json({ public_address_id: id, ip: current.ip, status: next.status ?? current.status, note: 'note' in next ? next.note : current.note, check })
  })

// An address agents still connect from comes back as unconfirmed at their next hourly refresh.
app.delete('/public-addresses/:id', authMiddleware, requireAction('network.public_address.edit'), async (c) => {
  const user = c.get('user')
  const id = c.req.param('id')
  if (!z.string().uuid().safeParse(id).success) return c.json({ detail: 'Invalid address id' }, 400)
  const db = getDb(c.env)
  const [gone] = await db.delete(publicAddresses)
    .where(and(eq(publicAddresses.publicAddressId, id), eq(publicAddresses.tenantId, user.tenantId!)))
    .returning({ ip: publicAddresses.ip, status: publicAddresses.status, source: publicAddresses.source })
  if (!gone) return c.json({ detail: 'Address not found' }, 404)
  await audit(db, c, {
    userId: user.userId, tenantId: user.tenantId ?? null, actionType: 'public_address.delete', targetEntity: id,
    previousState: gone, newState: null,
  })
  // its alerts close (R11)
  const check = await checkTenantAddresses(db, user.tenantId!)
  return c.json({ ok: true, check })
})

export default app
