// The network map's loaders (services/networkMap.ts) on D1. Expected values come from the Postgres SQL of e2e48f7
// (the raw asset_addresses / scan_results / events queries with ::timestamptz, make_interval, FILTER, ::int, array results).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { agents, assetAddresses, cveFindings, networkLinks, scanResults } from '../db/schema.d1'
import { loadMapNetworks, loadNetworkMap, MAP_DAYS } from './networkMap'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const ago = (days: number) => new Date(Date.now() - days * 86400_000)

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const addr = async (assetId: string, ip: string, networkKey: string | null, over: Partial<typeof assetAddresses.$inferInsert> = {}) =>
    t.db.insert(assetAddresses).values({ assetId, tenantId, networkKey, ipAddress: ip, macAddress: null, lastSeen: ago(1), ...over })
  return { t, tenantId, addr }
}

test('network map groups addresses by subnet like Neon', async () => {
  const w = await world()
  try {
    const gw = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'router', ipAddress: '10.0.0.1', macAddress: 'aa:bb:cc:00:00:01', deviceType: 'network', criticalityScore: 9 })
    const pc = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pc-a', ipAddress: '10.0.0.5', deviceType: 'workstation', inMyAssets: true, criticalityScore: 4 })
    const srv = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: '', ipAddress: '10.0.0.9', deviceType: 'server', criticalityScore: 8 })
    const measured = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'sw', ipAddress: '10.0.0.20', deviceType: 'network',
      networkDevice: { seen_at: ago(1).toISOString() } })
    const staleMeasured = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'stale-sw', ipAddress: '10.0.0.21',
      networkLocation: { seen_at: ago(40).toISOString() } })
    const far = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'far', ipAddress: '192.168.5.20', deviceType: 'iot', macAddress: 'aa:bb:cc:00:00:20' })
    const ended = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'ended', ipAddress: '10.0.0.30' })
    const old = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'old', ipAddress: '10.0.0.31' })
    const nokey = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'nokey', ipAddress: '10.0.0.32' })
    const foreign = await seedAsset(w.t.db, { tenantId: await seedTenant(w.t.db), hostname: 'foreign', ipAddress: '10.0.0.40' })
    await w.addr(gw, '10.0.0.1', '10.0.0.0/24', { macAddress: 'aa:bb:cc:00:00:01' })
    await w.addr(pc, '10.0.0.5', '10.0.0.0/24')
    await w.addr(srv, '10.0.0.9', '10.0.0.0/24', { lastSeen: ago(0.5) })
    await w.addr(measured, '10.0.0.20', '10.0.0.0/24')
    await w.addr(staleMeasured, '10.0.0.21', '10.0.0.0/24')
    await w.addr(far, '192.168.5.20', '192.168.5.0/24', { macAddress: 'aa:bb:cc:00:00:20' })
    await w.addr(ended, '10.0.0.30', '10.0.0.0/24', { endedAt: ago(1) })
    await w.addr(old, '10.0.0.31', '10.0.0.0/24', { lastSeen: ago(MAP_DAYS + 1) })
    await w.addr(nokey, '10.0.0.32', null)
    await w.t.db.insert(assetAddresses).values({ assetId: foreign, tenantId: null, networkKey: '10.0.0.0/24', ipAddress: '10.0.0.40' })

    // alerts on the server: 3 distinct open CVEs (one shared by two packages), 1 KEV, a dismissed, a fixed and a resolved alert left out
    const mkCve = async (assetId: string, severity: 'critical' | 'high', status: 'open' | 'resolved', cves: { id: string; pkg?: string; kev?: boolean; dismissed?: boolean; fixed?: boolean }[]) => {
      const eventId = await seedEvent(w.t.db, { assetId, eventType: 'cve_detected', severity, status })
      for (const c of cves) {
        await w.t.db.insert(cveFindings).values({ eventId, assetId, cveId: c.id, packageName: c.pkg ?? 'pkg', severity,
          kev: c.kev ?? false, dismissed: c.dismissed ?? false, fixedAt: c.fixed ? new Date() : null })
      }
    }
    await mkCve(srv, 'critical', 'open', [{ id: 'CVE-1' }, { id: 'CVE-1', pkg: 'other' }])
    await mkCve(srv, 'critical', 'open', [{ id: 'CVE-2', kev: true }, { id: 'CVE-9', dismissed: true }, { id: 'CVE-8', fixed: true }])
    await mkCve(srv, 'high', 'open', [{ id: 'CVE-3' }])
    await mkCve(srv, 'high', 'resolved', [{ id: 'CVE-4' }])
    await seedEvent(w.t.db, { assetId: srv, eventType: 'exposure', severity: 'medium' })
    await seedEvent(w.t.db, { assetId: srv, eventType: 'vulnerable_service', severity: 'high', status: 'in_progress' })
    await seedEvent(w.t.db, { assetId: srv, eventType: 'exposure', severity: 'critical', status: 'resolved' })
    await seedEvent(w.t.db, { assetId: pc, eventType: 'new_device', severity: 'low' })

    // agents: a computer agent on the 10.0.0.0/24 (its default gateway voted twice), one that left 192.168.5.0/24, a network agent
    const [agentA] = await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'pc-agent', apiKeyHash: 'k', hostAssetId: pc, lastHeartbeat: new Date(),
      gatewayIp: '10.0.0.5', config: { default_gateway: '10.0.0.1' }, reported: { networks: ['10.0.0.0/24', 99, 'x'] } }).returning()
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'sw-agent', kind: 'network', apiKeyHash: 'k', hostAssetId: measured })
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'retired', apiKeyHash: 'k', retiredAt: new Date() })

    // scan records: gateway sightings (a 31-day-old one and one without a gateway are left out) and the agent's visits
    const scan = (over: Partial<typeof scanResults.$inferInsert>) => w.t.db.insert(scanResults).values({ tenantId: w.tenantId, hostsDiscovered: 0, rawResults: [], ...over })
    await scan({ agentId: agentA!.agentId, scanType: 'passive', status: 'completed', startedAt: ago(2), networkInfo: { lan_subnet: '10.0.0.0/24', subnet: '10.0.0.0/24', gateway_ip: '10.0.0.1', gateway_mac: 'AA:BB:CC:00:00:01' } })
    await scan({ agentId: agentA!.agentId, scanType: 'passive', status: 'completed', startedAt: ago(1), completedAt: ago(0.9), networkInfo: { subnet: '192.168.5.0/24', gateway_ip: '192.168.5.1', gateway_mac: null } })
    await scan({ agentId: agentA!.agentId, scanType: 'passive', status: 'completed', startedAt: ago(40), networkInfo: { lan_subnet: '10.0.0.0/24', gateway_ip: '10.0.0.254' } })
    await scan({ agentId: agentA!.agentId, scanType: 'sbom', status: 'completed', startedAt: ago(1), networkInfo: { lan_subnet: '172.16.0.0/24' } })
    await scan({ agentId: agentA!.agentId, scanType: 'active', status: 'completed', startedAt: ago(1), networkInfo: null })

    const networks = await loadMapNetworks(w.t.db, w.tenantId, [])
    assert.deepEqual(networks.map((n) => n.key), ['10.0.0.0/24', '192.168.5.0/24'], 'the watched network first')
    const home = networks[0]!
    assert.equal(home.title, null)
    assert.deepEqual(home.gateway && { ip: home.gateway.ip, mac: home.gateway.mac, asset_id: home.gateway.asset_id, label: home.gateway.label }, { ip: '10.0.0.1', mac: 'aa:bb:cc:00:00:01', asset_id: gw, label: 'router' })
    assert.deepEqual(home.gateway_macs, ['aa:bb:cc:00:00:01'])
    assert.equal(home.agents.length, 1)
    assert.equal(home.agents[0]!.name, 'pc-agent')
    assert.equal(typeof home.agents[0]!.listens, 'boolean'); assert.equal(typeof home.agents[0]!.scans, 'boolean')
    assert.equal(home.device_count, 4, 'pc, server, measured switch, stale-measured switch: not the gateway, the ended, the old or the keyless')
    assert.equal(home.measured_count, 1, 'only the switch whose record was seen within 30 days is measured')
    assert.deepEqual(home.devices.map((d) => d.ip), ['10.0.0.5', '10.0.0.20', '10.0.0.9', '10.0.0.21'], 'devices with an agent first (the computer, then the network agent\'s), then alerts, then name')
    const byIp = Object.fromEntries(home.devices.map((d) => [d.ip, d]))
    // an agent's own computer first, then alerts
    assert.equal(home.devices[0]!.ip, '10.0.0.5'); assert.equal(home.devices[0]!.agent, 'host')
    assert.equal(home.devices[2]!.ip, '10.0.0.9')
    const alerts = byIp['10.0.0.9']!.alerts
    assert.deepEqual(alerts, { cve_open: 3, cve_critical: 2, cve_high: 1, kev: 1, exposure_open: 2, exposure_severity: 'high' })
    for (const v of Object.values(alerts)) assert.ok(typeof v === 'number' || typeof v === 'string' || v === null)
    assert.equal(typeof alerts.cve_open, 'number')
    assert.deepEqual(byIp['10.0.0.5']!.alerts, { cve_open: 0, cve_critical: 0, cve_high: 0, kev: 0, exposure_open: 0, exposure_severity: null })
    // JSON types of the raw columns
    assert.equal(byIp['10.0.0.5']!.in_my_assets, true); assert.equal(byIp['10.0.0.9']!.in_my_assets, false)
    assert.equal(byIp['10.0.0.20']!.measured, true); assert.equal(byIp['10.0.0.21']!.measured, false); assert.equal(byIp['10.0.0.9']!.measured, false)
    assert.equal(byIp['10.0.0.9']!.label, '10.0.0.9', 'an empty hostname falls back to the address')
    assert.equal(byIp['10.0.0.9']!.criticality, 8); assert.equal(byIp['10.0.0.20']!.agent, 'network')
    assert.equal(byIp['10.0.0.9']!.mac, null)
    assert.match(byIp['10.0.0.9']!.last_seen, ISO)
    assert.match(home.last_seen!, ISO)
    assert.equal(home.last_seen, byIp['10.0.0.9']!.last_seen, 'the newest address of the network')
    // the other network: no agent now, the computer agent that left it
    const away = networks[1]!
    assert.equal(away.device_count, 1); assert.equal(away.agents.length, 0)
    assert.equal(away.gateway?.ip, '192.168.5.1')
    assert.deepEqual(away.left && { agent_id: away.left.agent_id, name: away.left.name, now_on: away.left.now_on }, { agent_id: agentA!.agentId, name: 'pc-agent', now_on: '10.0.0.0/24' })
    assert.match(away.left!.at, ISO)
    assert.ok(Math.abs(Date.parse(away.left!.at) - ago(0.9).getTime()) < 5000, 'the visit is its completed_at (newer than started_at)')
    assert.equal(away.coverage, 'none'); assert.equal(home.coverage === 'none', false)
    assert.ok(far && old && nokey && ended)
  } finally { w.t.close() }
})

test('loadNetworkMap keeps the devices, links and located hosts of the last 30 days only', async () => {
  const w = await world()
  try {
    const router = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'r1', ipAddress: '10.1.0.1', deviceType: 'network',
      networkDevice: { name: 'r1', label: 'r1', seen_at: ago(1).toISOString(), interfaces: [], addresses: [] } })
    const stale = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'r-old', ipAddress: '10.1.0.2', networkDevice: { name: 'r-old', label: 'r-old', seen_at: ago(31).toISOString() } })
    const host = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'h1', ipAddress: '10.1.0.50', macAddress: 'aa:bb:cc:00:01:50', deviceType: 'workstation',
      networkLocation: { seen_at: ago(1).toISOString(), device: 'r1', port: 'Gi1/0/1', vlan: 10, agent_id: 'a' } })
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'h-old', ipAddress: '10.1.0.51', networkLocation: { seen_at: ago(45).toISOString(), device: 'r1', port: 'Gi1/0/2' } })
    await w.t.db.insert(networkLinks).values([
      { tenantId: w.tenantId, aName: 'r1', aPort: 'Gi1/0/48', bName: 'sw2', bPort: 'Gi0/1', aAssetId: router, protocols: ['lldp'], lastSeen: ago(1) },
      { tenantId: w.tenantId, aName: 'r1', aPort: 'Gi1/0/47', bName: 'sw3', bPort: 'Gi0/1', protocols: ['cdp'], lastSeen: ago(40) },
    ])
    const map = await loadNetworkMap(w.t.db, w.tenantId)
    const ids = map.nodes.map((n) => n.asset_id ?? n.label)
    assert.ok(ids.includes(router)); assert.ok(!ids.includes(stale))
    assert.ok(ids.includes(host), 'a located host within 30 days is on the map')
    assert.equal(map.nodes.filter((n) => n.label === 'h-old').length, 0)
    assert.equal(map.edges.length >= 1, true)
    const withProtocols = JSON.stringify(map.edges)
    assert.ok(withProtocols.includes('lldp') && !withProtocols.includes('cdp'))
  } finally { w.t.close() }
})

test('the network loaders at their limits (20,000 current addresses, 2,000 gateway sightings) stay a few statements', async () => {
  const w = await world()
  try {
    w.t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, ip_address)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?) SELECT ?, 'h' || i, '10.' || (i / 65536) || '.' || ((i / 256) % 256) || '.' || (i % 256) FROM n`).run(20000, w.tenantId)
    w.t.raw.prepare(`INSERT INTO asset_addresses (asset_id, tenant_id, network_key, ip_address, last_seen)
      SELECT asset_id, tenant_id, '10.0.0.0/16', ip_address, strftime('%Y-%m-%dT%H:%M:%fZ','now') FROM assets WHERE tenant_id = ?`).run(w.tenantId)
    w.t.raw.prepare(`INSERT INTO scan_results (tenant_id, scan_type, subnet, status, network_info)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?) SELECT ?, 'passive', 'arp-discovery', 'completed',
        json_object('lan_subnet', '10.' || (i / 256) || '.' || (i % 256) || '.0/24', 'gateway_ip', '10.' || (i / 256) || '.' || (i % 256) || '.1') FROM n`).run(2500, w.tenantId)
    const from = w.t.stats.statements
    const networks = await loadMapNetworks(w.t.db, w.tenantId, [])
    const used = w.t.stats.statements - from
    assert.ok(used < 20, `${used} statements`)
    assert.equal(networks.find((n) => n.key === '10.0.0.0/16')!.device_count, 19999, 'every address but the gateway the sightings name')
    process.stdout.write(`# MAP 20,000 addresses: ${used} statements\n`)
  } finally { w.t.close() }
})
