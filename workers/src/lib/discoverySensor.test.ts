import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { chooseSensors, discoveryRole, sensorNetworks, stayScore, type SensorCandidate } from './discoverySensor'
import { resolvePolicy } from './agentPolicy'
import { chooseAgent, type RouteAgent } from './agentRouting'

const LAN = '192.168.1.0/24'
const agent = (id: string, extra: Partial<SensorCandidate> = {}): SensorCandidate => ({
  agent_id: id, name: id, networks: [LAN], local_ip: null, liveness: 'online', scanner: true,
  last_heartbeat: '2026-12-01T00:00:00Z', formFactor: 'desktop', osRole: 'workstation', ...extra,
})

test('a server first, then a desktop, a laptop last; then online, then the latest heartbeat', () => {
  assert.equal(stayScore({ osRole: 'server' }), 3)
  assert.equal(stayScore({ formFactor: 'laptop' }), 0)
  const pick = (list: SensorCandidate[]) => chooseSensors(list, [])[0]?.agent_id
  assert.equal(pick([agent('lap', { formFactor: 'laptop' }), agent('desk')]), 'desk')
  assert.equal(pick([agent('desk'), agent('srv', { osRole: 'server' })]), 'srv')
  assert.equal(pick([agent('late', { liveness: 'degraded' }), agent('ok')]), 'ok')
  // a laptop is chosen when it is the only agent there
  assert.equal(pick([agent('lap', { formFactor: 'laptop' })]), 'lap')
  // offline or not allowed to scan: never
  assert.equal(pick([agent('off', { liveness: 'offline' }), agent('noscan', { scanner: false })]), undefined)
})

test('a network agent on the segment is preferred to any computer (8b)', () => {
  assert.equal(stayScore({ kind: 'network' }), 4)
  const pick = (list: SensorCandidate[]) => chooseSensors(list, [])[0]?.agent_id
  assert.equal(pick([agent('srv', { osRole: 'server' }), agent('net', { kind: 'network', formFactor: null, osRole: null })]), 'net')
  // switched off as a scanner on the dashboard: the server is chosen instead
  assert.equal(pick([agent('srv', { osRole: 'server' }), agent('net', { kind: 'network', scanner: false })]), 'srv')
})

test('the choice stays put while it still works; a person\'s choice wins and is kept while away', () => {
  const list = [agent('a'), agent('b', { osRole: 'server' })]
  // a is the current automatic choice: kept, though b would now win
  assert.deepEqual(chooseSensors(list, [{ network: LAN, agent_id: 'a', manual_agent_id: null }])[0], { network: LAN, agent_id: 'a', manual_agent_id: null })
  // a person chose a
  assert.equal(chooseSensors(list, [{ network: LAN, agent_id: 'b', manual_agent_id: 'a' }])[0]!.agent_id, 'a')
  // a goes offline: b stands in, a stays the person's choice
  const away = chooseSensors([agent('a', { liveness: 'offline' }), agent('b')], [{ network: LAN, agent_id: 'a', manual_agent_id: 'a' }])[0]!
  assert.deepEqual(away, { network: LAN, agent_id: 'b', manual_agent_id: 'a' })
})

test('one sensor per network; huge networks get none; the others on it do inventory only', () => {
  assert.deepEqual(sensorNetworks([agent('a', { networks: ['10.0.0.0/8', LAN] })]), [LAN])
  const sensors = [{ network: LAN, agent_id: 's' }]
  assert.equal(discoveryRole({ agent_id: 's', networks: [LAN], local_ip: null }, sensors), 'sensor')
  assert.equal(discoveryRole({ agent_id: 'x', networks: [LAN], local_ip: null }, sensors), 'other')
  // on a second network with no sensor: its own settings decide
  assert.equal(discoveryRole({ agent_id: 'x', networks: [LAN, '10.9.0.0/24'], local_ip: null }, sensors), null)
})

test('the role sets listening between the agent\'s own override and the tenant default', () => {
  const passive = (r: ReturnType<typeof resolvePolicy>) => r.entries.find((e) => e.key === 'passive')!
  assert.deepEqual([passive(resolvePolicy({ kind: 'host', discovery: 'sensor' })).value, passive(resolvePolicy({ kind: 'host', discovery: 'sensor' })).source], [true, 'discovery'])
  // the tenant says everyone listens: the others on a sensor's network do not
  assert.equal(passive(resolvePolicy({ kind: 'host', tenantDefaults: { passive: true }, discovery: 'other' })).value, false)
  // an admin's override for this agent still wins
  assert.equal(passive(resolvePolicy({ kind: 'host', overrides: { passive: false }, discovery: 'sensor' })).value, false)
  // no role: as before
  assert.equal(passive(resolvePolicy({ kind: 'host' })).value, false)
})

test('a scan of a network goes to its sensor first', () => {
  const r = (id: string, extra: Partial<RouteAgent> = {}): RouteAgent => ({ agent_id: id, name: id, online: true, scanner: true, passive: false,
    networks: [LAN], local_ip: null, busy: false, last_heartbeat: '2026-12-01T00:00:00Z', ...extra })
  const d = chooseAgent(LAN, [r('newer', { last_heartbeat: '2026-12-01T01:00:00Z' }), r('sensor', { sensor_for: [LAN] })])
  assert.equal(d.agent_id, 'sensor')
  assert.match(d.reason, /discovery sensor/)
})

test('0060 adds the switches, on for new tenants and off for existing ones', () => {
  const code = readFileSync(join(process.cwd(), 'drizzle/0060_discovery_sensor.sql'), 'utf8')
  assert.match(code, /CREATE TABLE IF NOT EXISTS "discovery_sensors"/)
  assert.match(code, /ADD COLUMN "discovery_sensor" boolean DEFAULT true NOT NULL/)
  assert.match(code, /UPDATE "tenants" SET "discovery_sensor" = false, "weekly_network_scan" = false;/)
  assert.doesNotMatch(code, /^\s*DELETE\b|\b(TRUNCATE|DROP TABLE|DROP COLUMN)\b/im)
})
