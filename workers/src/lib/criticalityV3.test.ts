import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { computeCriticalityV3 } from './criticalityV3'
import { inventoryRoles, softwareRoles } from './assetRoles'
import { LEVEL_SCORE, importanceLevel } from './importance'

const base = { deviceType: 'server', deviceTypeSource: 'agent', isInternetFacing: false, hostname: 'app01', osInfo: { ports: [22] } as Record<string, unknown> }
const listening = (...l: [string, number, string?][]) => ({ network: { listening: l.map(([process, port, address]) => ({ protocol: 'tcp', port, address: address ?? '0.0.0.0', process })) } })

test('importance levels: one set of bands, the ones the alert rules use', () => {
  assert.deepEqual([1, 3, 4, 5, 6, 7, 8, 10].map(importanceLevel), ['low', 'low', 'medium', 'medium', 'high', 'high', 'critical', 'critical'])
  for (const [level, score] of Object.entries(LEVEL_SCORE)) assert.equal(importanceLevel(score), level)
})

test('roles from software: business software common in Malaysian SMEs, databases, backups', () => {
  assert.deepEqual(softwareRoles([{ name: 'AutoCount Accounting 2.1' }, { name: 'Microsoft SQL Server 2019 (64-bit)' },
    { name: 'Microsoft SQL Server Management Studio' }, { name: 'Veeam Agent for Microsoft Windows' }, { name: 'Google Chrome' }]),
    ['backup', 'business', 'database'])
  assert.deepEqual(softwareRoles([{ name: 'SQL Account' }, { name: 'Kakitangan.com' }]), ['business'])
  // a client or a tool is not a server
  assert.deepEqual(softwareRoles([{ name: 'Microsoft ODBC Driver 17 for SQL Server' }, { name: 'PostgreSQL ODBC driver' }]), [])
})

test('roles from programs listening on the network, not loopback; java only on a web port', () => {
  assert.deepEqual(inventoryRoles(listening(['sqlservr.exe', 1433], ['nginx', 80], ['mysqld', 3306, '127.0.0.1'])), ['database', 'web'])
  assert.deepEqual(inventoryRoles(listening(['java', 9999])), [])
  assert.deepEqual(inventoryRoles(listening(['java', 8080])), ['web'])
  // installed is enough for business software and backups, not for a server that never listens
  assert.deepEqual(inventoryRoles({ software_roles: ['backup', 'business', 'database', 'web'] }), ['backup', 'business'])
  assert.deepEqual(inventoryRoles({ software_roles: ['database'], ...listening(['postgres.exe', 5432, '127.0.0.1']) }), [])
  assert.deepEqual(inventoryRoles({ software_roles: ['database'], ...listening(['postgres.exe', 5432]) }), ['database'])
})

test('v3 adds roles (at most +2), personal data a person marked, and keeps v2\'s weights', () => {
  const plain = computeCriticalityV3(base)
  assert.equal(plain.score, 5)
  const acct = computeCriticalityV3({ ...base, inventory: { software_roles: ['business', 'database'], ...listening(['sqlservr.exe', 1433]) } })
  assert.equal(acct.breakdown.role, 2)                     // business +2 fills the cap; database named, +0
  assert.equal(acct.score, 7)
  assert.equal(acct.level, 'high')
  const pd = computeCriticalityV3({ ...base, personalData: 'sensitive' })
  assert.equal(pd.breakdown.personalData, 2)
  assert.equal(computeCriticalityV3({ ...base, personalData: 'none' }).score, 5)
  // payroll server with sensitive personal data, reachable from the internet: Critical
  assert.equal(computeCriticalityV3({ ...base, isInternetFacing: true, personalData: 'sensitive', inventory: { software_roles: ['business'] } }).level, 'critical')
})

test('the agent\'s ports count only when no active scan has checked the ports', () => {
  const inv = listening(['svchost.exe', 3389], ['System', 445])
  const unscanned = computeCriticalityV3({ ...base, osInfo: {}, inventory: inv })
  assert.equal(unscanned.breakdown.portRisk, 2)
  assert.match(unscanned.details.find((d) => d.label.startsWith('High-risk'))!.label, /listening, reported by agent/)
  // scanned: what is reachable counts, not what the agent lists
  assert.equal(computeCriticalityV3({ ...base, osInfo: { ports: [22] }, inventory: inv }).breakdown.portRisk, 0)
  // neither: unknown, low confidence
  assert.equal(computeCriticalityV3({ ...base, osInfo: {} }).confidence, 'low')
})

test('an AI-inferred role counts +1 at most and lowers the confidence', () => {
  const r = computeCriticalityV3({ ...base, deviceType: 'iot', deviceTypeSource: 'auto', inferredRole: 'point-of-sale terminal' })
  assert.equal(r.breakdown.role, 1)
  assert.equal(r.confidence, 'low')
  // a role the agent reported wins over a guess
  assert.equal(computeCriticalityV3({ ...base, inferredRole: 'NAS', inventory: { software_roles: ['backup'] } }).details.some((d) => d.source === 'inferred'), false)
})

test('0059 keeps a level set by hand in a trigger, and only adds columns', () => {
  const code = readFileSync(join(process.cwd(), 'drizzle/0059_importance_override.sql'), 'utf8')
  assert.match(code, /ADD COLUMN "criticality_override" smallint/)
  assert.match(code, /NEW\.criticality_score := NEW\.criticality_override/)
  assert.match(code, /BEFORE INSERT OR UPDATE ON "assets"/)
  assert.doesNotMatch(code, /^\s*DELETE\b|\b(TRUNCATE|DROP TABLE|DROP COLUMN)\b/im)
})
