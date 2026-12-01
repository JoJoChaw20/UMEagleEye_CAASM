import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { agentListeningPorts, agentPortAlerts, driftField, driftValues, localAdminsOf, softwareChanges } from './driftFacts'
import { baselineDiff, baselineMoves, changeSource, detectDrift, sightingFor, type AssetBaseline } from '../services/drift'
import type { assets } from '../db/schema'

type Asset = typeof assets.$inferSelect
const inv = (ports: [string, string, number][], admins?: string[] | number) => ({
  network: { interfaces: [], listening: ports.map(([protocol, address, port]) => ({ protocol, address, port, local_only: address.startsWith('127.') })) },
  security: typeof admins === 'number' ? { local_admin_count: admins } : admins ? { local_admins: admins.map((name) => ({ name })), local_admin_count: admins.length } : undefined,
})
const asset = (inventory: unknown, extra: Partial<Asset> = {}) => ({
  assetId: 'a', tenantId: 't', osInfo: {}, isInternetFacing: false, deviceType: 'workstation', hostname: 'pc', macAddress: null,
  endpointInventory: inventory, lastScanned: null, inventoryCollectedAt: '2026-12-01T00:00:00Z', ...extra,
}) as unknown as Asset

test('agent ports: TCP on the network only, no loopback, no UDP, no ephemeral ports', () => {
  const ports = agentListeningPorts(inv([['tcp', '0.0.0.0', 3389], ['tcp', '127.0.0.1', 5432], ['udp', '0.0.0.0', 53],
    ['tcp', '::', 445], ['tcp', '0.0.0.0', 49664], ['tcp', '::1', 8080], ['tcp', '0.0.0.0', 445]]))
  assert.deepEqual(ports, [445, 3389])
  assert.equal(agentListeningPorts({ network: {} }), null)      // an older agent: nothing compared
})

test('local administrators by name when sent, else by number', () => {
  assert.deepEqual(localAdminsOf(inv([], ['jo', 'Administrator'])), { names: ['Administrator', 'jo'], count: 2 })
  assert.deepEqual(localAdminsOf(inv([], 3)), { names: null, count: 3 })
  assert.equal(localAdminsOf({}), null)
})

test('the agent\'s ports and administrators are learned first, without alerts', () => {
  const base: AssetBaseline = { ports_known: false, rule_versions: { internet_facing: 2 } }
  const a = asset(inv([['tcp', '0.0.0.0', 3389]], ['jo']))
  assert.deepEqual(detectDrift(base, a), [])
  const moves = baselineMoves(base, a, null)
  assert.deepEqual(moves.patch, { agent_ports: [3389], local_admins: ['jo'], local_admin_count: 1 })
  assert.deepEqual(moves.recorded, [])                              // learning is not a change
})

test('a new listening port and a new administrator alert; a removed one is recorded only', () => {
  const base: AssetBaseline = { ports_known: false, agent_ports: [3389], local_admins: ['jo', 'old'], local_admin_count: 2, rule_versions: { internet_facing: 2 } }
  const a = asset(inv([['tcp', '0.0.0.0', 3389], ['tcp', '0.0.0.0', 5985]], ['jo', 'eve']))
  const drifts = detectDrift(base, a)
  assert.deepEqual(drifts.map((d) => [d.type, d.details['port'] ?? d.details['changed_attribute'], d.details['source'] ?? null]),
    [['port_opened', 5985, 'agent'], ['config_change', 'local_admins', null]])
  assert.deepEqual(drifts[1]!.details['added'], ['eve'])
  const moves = baselineMoves(base, a, null)
  assert.deepEqual(moves.patch, { local_admins: ['jo'] })          // follows the removed one down only
  assert.deepEqual(moves.recorded, [{ field: 'local_admins', from: 'old', to: null }])
  // by number when names are not sent
  const counted = detectDrift({ local_admin_count: 2 }, asset(inv([], 3)))
  assert.deepEqual(counted.map((d) => [d.details['from'], d.details['to']]), [[2, 3]])
})

test('an app\'s random port is recorded, not alerted, and does not pile up in the baseline', () => {
  assert.equal(agentPortAlerts(3389), true)
  assert.equal(agentPortAlerts(8443), true)
  assert.equal(agentPortAlerts(443), true)
  assert.equal(agentPortAlerts(21617), false)
  const base: AssetBaseline = { agent_ports: [135, 5468], rule_versions: { internet_facing: 2 } }
  // after a restart the app listens on 5470 instead of 5468; RDP opened too
  const a = asset(inv([['tcp', '0.0.0.0', 135], ['tcp', '0.0.0.0', 5470], ['tcp', '0.0.0.0', 3389]]))
  assert.deepEqual(detectDrift(base, a).map((d) => d.details['port']), [3389])
  const moves = baselineMoves(base, a, null)
  assert.deepEqual(moves.patch, { agent_ports: [135, 5470] })     // 5468 gone, 5470 in; 3389 waits for its alert
  assert.deepEqual(moves.recorded, [{ field: 'agent_port', from: null, to: '5470' }])
})

test('an agent-reported port is seen by the agent\'s inventory, not by a scan', () => {
  const a = { lastScanned: '2026-12-01T05:00:00Z', portsSeenAt: null, inventoryCollectedAt: '2026-12-01T04:00:00Z' }
  assert.equal(sightingFor('port_opened', a, { source: 'agent' })!.toISOString(), '2026-12-01T04:00:00.000Z')
  assert.equal(sightingFor('port_opened', a, {}), null)
  assert.equal(changeSource('hostname', a), 'agent')                // an upload moves last_scanned too
  assert.equal(changeSource('hostname', { lastScanned: '2026-12-01T09:00:00Z', inventoryCollectedAt: '2026-12-01T04:00:00Z' }), 'scan')
})

test('the history in words: field and values of each alert', () => {
  assert.equal(driftField('port_opened', { port: 22, source: 'agent' }), 'agent_port')
  assert.equal(driftField('version_downgrade', {}), 'os_version')
  assert.equal(driftField('config_change', { changed_attribute: 'local_admins' }), 'local_admins')
  assert.deepEqual(driftValues('port_opened', { port: 22 }), { from: null, to: '22' })
  assert.deepEqual(driftValues('config_change', { changed_attribute: 'local_admins', added: ['eve'], from: ['jo'] }), { from: 'jo', to: 'added eve' })
})

test('software history: installs, removals and updates, never the first inventory', () => {
  assert.deepEqual(softwareChanges([], [{ name: 'Chrome', version: '1' }]), [])
  const ch = softwareChanges(
    [{ name: 'Chrome', version: '120' }, { name: 'Zoom', version: '5' }],
    [{ name: 'chrome', version: '121' }, { name: '7-Zip', version: '23' }])
  assert.deepEqual(ch, [{ from: 'Chrome 120', to: 'chrome 121' }, { from: null, to: '7-Zip 23' }, { from: 'Zoom 5', to: null }])
  const many = softwareChanges([{ name: 'x' }], Array.from({ length: 80 }, (_, i) => ({ name: `p${i}` })), 10)
  assert.equal(many.length, 10)
  assert.equal(many.at(-1)!.to, 'and 72 more changes')
})

test('Set drift baseline lists what it accepts', () => {
  const old: AssetBaseline = { ports: [22], ports_known: true, hostname: 'pc', agent_ports: [3389], local_admins: ['jo'] }
  const next: AssetBaseline = { ports: [22, 80], ports_known: true, hostname: 'pc-2', agent_ports: [3389], local_admins: ['jo', 'eve'], is_internet_facing: false }
  assert.deepEqual(baselineDiff(old, next), [
    { field: 'port', from: null, to: '80' },
    { field: 'hostname', from: 'pc', to: 'pc-2' },
    { field: 'internet_facing', from: null, to: 'false' },
    { field: 'local_admins', from: null, to: 'eve' },
  ])
  // ports not known (never actively scanned): not listed
  assert.deepEqual(baselineDiff({}, { ports: [], ports_known: false }), [])
})

test('0058 only adds the drift history', () => {
  const code = readFileSync(join(process.cwd(), 'drizzle/0058_asset_drift.sql'), 'utf8')
  assert.match(code, /CREATE TABLE IF NOT EXISTS "asset_drift"/)
  assert.doesNotMatch(code, /^\s*DELETE\b|\b(TRUNCATE|DROP TABLE|DROP COLUMN)\b/im)
})
