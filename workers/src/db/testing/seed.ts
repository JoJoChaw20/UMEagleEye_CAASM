// Test seeds: each inserts one row through the builder (schema.d1 names) and returns its id.
// Areas add their own seeds here.
import type { DB } from '../client'
import {
  advisories, agents, assetAddresses, assetDrift, assetIdentifiers, assetRelationships, assetSoftware, assetSources, assets, breachRegister,
  ctiIndicators, dependencies, discoverySensors, eventCtiIndicators, events, integrations, networkLinks, playbookRunsD1, postureMetrics, sboms, scanResults,
  tenants, tiEvents, topologyNodes, users,
} from '../schema.d1'
import { eq } from 'drizzle-orm'
import { authenticator } from 'otplib'
import { newId } from '../d1Sql'
import { hashPassword } from '../../lib/auth'

type Over<T extends { $inferInsert: unknown }> = Partial<T['$inferInsert']>

export async function seedTenant(db: DB, over: Over<typeof tenants> = {}): Promise<string> {
  const tenantId = over.tenantId ?? newId()
  await db.insert(tenants).values({ name: `Tenant ${tenantId.slice(0, 8)}`, slug: `t-${tenantId.slice(0, 8)}`, ...over, tenantId })
  return tenantId
}

export async function seedUser(
  db: DB, over: Over<typeof users> & { tenantId: string | null; role: NonNullable<Over<typeof users>['role']> },
): Promise<string> {
  const userId = over.userId ?? newId()
  await db.insert(users).values({
    username: `user-${userId.slice(0, 8)}`, passwordHash: 'x', mfaEnabled: true, ...over, userId,
  })
  return userId
}

export async function seedAsset(db: DB, over: Over<typeof assets> & { tenantId: string }): Promise<string> {
  const assetId = over.assetId ?? newId()
  await db.insert(assets).values({ ...over, assetId })
  return assetId
}

export async function seedEvent(db: DB, over: Over<typeof events> & { assetId: string }): Promise<string> {
  const eventId = over.eventId ?? newId()
  await db.insert(events).values({ eventType: 'cve_detected', severity: 'high', ...over, eventId })
  return eventId
}

// ── Accounts (stage 2b task 2) ──────────────────────────────────────────────────────────────────
export const TEST_PASSWORD = 'Correct-Horse-9'
let passwordHash: Promise<string> | undefined

/** One PBKDF2 hash shared by every seeded account, so a test file pays for it once. */
export function testPasswordHash(): Promise<string> {
  return (passwordHash ??= hashPassword(TEST_PASSWORD))
}

/** A user who can sign in with TEST_PASSWORD and the TOTP of `secret` (MFA on). */
export async function seedLogin(
  db: DB, over: Over<typeof users> & { tenantId: string | null; role: NonNullable<Over<typeof users>['role']> },
): Promise<{ userId: string; username: string; secret: string }> {
  const secret = over.totpSecret ?? authenticator.generateSecret()
  const userId = await seedUser(db, { passwordHash: await testPasswordHash(), mfaEnabled: true, totpSecret: secret, ...over })
  const [row] = await db.select({ username: users.username }).from(users).where(eq(users.userId, userId))
  return { userId, username: row!.username, secret }
}

/** The current TOTP code, with the replay guard reset so the code is accepted once more. */
export async function freshCode(db: DB, userId: string, secret: string): Promise<string> {
  await db.update(users).set({ totpLastStep: null }).where(eq(users.userId, userId))
  return authenticator.generate(secret)
}

// ── Every graph source table (stage 2c task 3) ──────────────────────────────────────────────────
/** The primary key of one seeded row in each table the graph drain reads (kg/sync.ts SOURCES). */
export type SourceIds = Record<'assets' | 'asset_addresses' | 'asset_software' | 'asset_identifiers' | 'asset_relationships' | 'sboms' | 'dependencies'
  | 'events' | 'advisories' | 'ti_events' | 'agents' | 'topology_nodes' | 'network_links' | 'scan_results' | 'posture_metrics' | 'asset_drift'
  | 'discovery_sensors' | 'breach_register' | 'asset_identification' | 'playbook_runs', string>

/**
 * One row in each source table with every column the graph reads set (no NULL), so a test can see the JS type of each. The asset
 * has three sources (an integration and two plain), the event two CTI indicators. Never sets a secret, settings or SNMP value.
 */
export async function seedEverySource(db: DB, tenantId: string): Promise<SourceIds & { peerAssetId: string; integrationId: string }> {
  const at = (iso: string) => new Date(iso)
  const assetId = await seedAsset(db, {
    tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', macAddress: 'aa:bb:cc:dd:ee:01', owner: 'ops', deviceType: 'server', hardwareVendor: 'Dell',
    osInfo: { os: 'Linux', services: [{ port: 22, name: 'ssh' }] }, criticalityScore: 7, postureScore: 81, securityBaselinePercent: '72.5',
    isInternetFacing: true, internetFacingOverride: false, source: 'agent', inMyAssets: true, lastScanned: at('2026-12-01T10:00:00.000Z'),
    serialNumber: 'SN1', model: 'R740', assetTag: 'AT-1', location: 'DC1', department: 'IT', tags: ['prod', 'web'], lifecycle: 'in_use',
    archivedAt: at('2026-12-02T00:00:00.000Z'), inventoryCollectedAt: at('2026-12-01T09:00:00.000Z'), networkLocation: { site: 'dc1', vlan: 10 },
    deviceTypeSource: 'auto', deviceTypeHint: { guess: 'server', score: 0.9 },
    endpointInventory: { os: { name: 'Ubuntu', version: '22.04' }, hardware: { cpu: 'Xeon', ram_gb: 64 } },
  })
  const peerAssetId = await seedAsset(db, { tenantId, hostname: 'db-01', ipAddress: '10.0.0.6' })
  const integrationId = (await db.insert(integrations).values({ tenantId, kind: 'intune', name: 'Intune prod' }).returning({ id: integrations.integrationId }))[0]!.id
  await db.insert(assetSources).values([
    { assetId, tenantId, sourceKind: 'agent', sourceRef: '', lastSeen: at('2026-12-01T00:00:00.000Z') },
    { assetId, tenantId, sourceKind: 'intune', sourceRef: integrationId, lastSeen: at('2026-12-03T00:00:00.000Z') },
    { assetId, tenantId, sourceKind: 'scan', sourceRef: 'nmap', lastSeen: at('2026-12-02T00:00:00.000Z') },
  ])
  const one = async <T>(p: Promise<Array<{ id: T }>>) => (await p)[0]!.id
  const addr = await one(db.insert(assetAddresses).values({ assetId, tenantId, ipAddress: '10.0.0.5', macAddress: 'aa:bb:cc:dd:ee:01',
    firstSeen: at('2026-11-01T00:00:00.000Z'), lastSeen: at('2026-12-01T00:00:00.000Z'), endedAt: at('2026-12-05T00:00:00.000Z') }).returning({ id: assetAddresses.addressId }))
  const software = await one(db.insert(assetSoftware).values({ assetId, name: 'openssl', version: '3.0.2', publisher: 'OpenSSL' }).returning({ id: assetSoftware.softwareId }))
  const identifier = await one(db.insert(assetIdentifiers).values({ assetId, tenantId, kind: 'serial', value: 'SN1' }).returning({ id: assetIdentifiers.identifierId }))
  const relationship = await one(db.insert(assetRelationships).values({ sourceAssetId: assetId, targetAssetId: peerAssetId, relationshipType: 'connects_to',
    confidence: '0.85' }).returning({ id: assetRelationships.relationshipId }))
  const sbom = await one(db.insert(sboms).values({ assetId, format: 'cyclonedx', toolUsed: 'syft', generatedAt: at('2026-12-01T08:00:00.000Z') }).returning({ id: sboms.sbomId }))
  const dependency = await one(db.insert(dependencies).values({ assetId, sbomId: sbom, name: 'lodash', version: '4.17.21', packageManager: 'npm' }).returning({ id: dependencies.dependencyId }))
  const event = await one(db.insert(events).values({ assetId, eventType: 'cve_detected', severity: 'high', details: { cve_id: 'CVE-2024-1111', cvss: 8.1 },
    compositeRiskScore: '7.50', timestamp: at('2026-12-01T12:00:00.000Z'), status: 'open', occurrences: 3 }).returning({ id: events.eventId }))
  const indicators = await db.insert(ctiIndicators).values([
    { indicatorType: 'ip', value: '203.0.113.9', source: 'MyCERT', malwareFamily: 'emotet' },
    { indicatorType: 'domain', value: 'bad.example', source: 'OTX', malwareFamily: 'qakbot' },
  ]).returning({ id: ctiIndicators.indicatorId })
  await db.insert(eventCtiIndicators).values(indicators.map(i => ({ eventId: event, indicatorId: i.id })))
  const advisory = await one(db.insert(advisories).values({ eventId: event, summary: 'Patch openssl', recommendedAction: 'Upgrade', status: 'open',
    createdAt: at('2026-12-01T13:00:00.000Z') }).returning({ id: advisories.advisoryId }))
  const tiEvent = await one(db.insert(tiEvents).values({ tenantId, title: 'Campaign', description: 'Phishing', threatLevel: 'high', status: 'published',
    malwareFamily: 'emotet' }).returning({ id: tiEvents.tiEventId }))
  const agent = await one(db.insert(agents).values({ tenantId, name: 'agent-1', apiKeyHash: 'x', status: 'online', gatewayIp: '10.0.0.1', version: '1.2.3',
    retiredAt: at('2026-12-06T00:00:00.000Z'), hostAssetId: assetId, kind: 'host' }).returning({ id: agents.agentId }))
  const topology = await one(db.insert(topologyNodes).values({ assetId, tenantId, parentNodeId: 'parent-node', nodeType: 'switch', layer: 2, label: 'sw-1' }).returning({ id: topologyNodes.nodeId }))
  const link = await one(db.insert(networkLinks).values({ tenantId, agentId: agent, aName: 'sw-1', aPort: 'Gi1', aAssetId: assetId, bName: 'sw-2', bPort: 'Gi2', bAssetId: peerAssetId })
    .returning({ id: networkLinks.linkId }))
  const scan = await one(db.insert(scanResults).values({ agentId: agent, tenantId, scanType: 'active', subnet: '10.0.0.0/24', status: 'completed', hostsDiscovered: 12,
    failureReason: 'none', startedAt: at('2026-12-04T00:00:00.000Z') }).returning({ id: scanResults.scanId }))
  const posture = await one(db.insert(postureMetrics).values({ tenantId, overallScore: 77, totalAssets: 40, totalCriticalAssets: 5, openCriticalEvents: 2,
    timestamp: at('2026-12-04T01:00:00.000Z') }).returning({ id: postureMetrics.snapshotId }))
  const drift = await one(db.insert(assetDrift).values({ assetId, tenantId, field: 'hostname', fromValue: 'a', toValue: 'b', source: 'agent', outcome: 'applied',
    at: at('2026-12-04T02:00:00.000Z') }).returning({ id: assetDrift.driftId }))
  await db.insert(discoverySensors).values({ tenantId, network: '10.0.0.0/24', agentId: agent, manualAgentId: agent })
  const breach = await one(db.insert(breachRegister).values({ tenantId, assetId, eventId: event, title: 'Laptop stolen', awareAt: at('2026-12-05T00:00:00.000Z'),
    occurredAt: at('2026-12-04T00:00:00.000Z'), dataTypes: 'names', sensitive: true, peopleAffected: 10, recordsAffected: 20, systemInvolved: 'laptop',
    harmCriteria: ['identity_theft'], commissionerNotifiedAt: at('2026-12-06T00:00:00.000Z'), subjectsNotifiedAt: at('2026-12-07T00:00:00.000Z'),
    noNoticeReason: 'low risk' }).returning({ id: breachRegister.breachId }))
  // a finished fix check on its own alert (with a CVE and a port, so every column the graph reads is set)
  const checked = await one(db.insert(events).values({ assetId, eventType: 'vulnerable_service', severity: 'high', details: { cve_id: 'CVE-2024-2222', port: 443 },
    status: 'open' }).returning({ id: events.eventId }))
  const checkedAdvisory = await one(db.insert(advisories).values({ eventId: checked, summary: 'Patch the web server', recommendedAction: 'Upgrade' }).returning({ id: advisories.advisoryId }))
  const run = await one(db.insert(playbookRunsD1).values({ tenant_id: tenantId, playbook_id: 'verify-package-cve', playbook_name: 'Verify package CVE fix',
    target_type: 'advisory', target_id: checkedAdvisory, event_id: checked, asset_id: assetId, status: 'completed', outcome: 'closed', auto_started: 1,
    started_at: at('2026-12-19T00:00:00.000Z'), completed_at: at('2026-12-20T00:00:00.000Z'), resurfaced_at: at('2027-01-05T00:00:00.000Z') }).returning({ id: playbookRunsD1.run_id }))
  return {
    assets: assetId, asset_addresses: addr, asset_software: software, asset_identifiers: identifier, asset_relationships: relationship, sboms: sbom,
    dependencies: dependency, events: event, advisories: advisory, ti_events: tiEvent, agents: agent, topology_nodes: topology, network_links: link,
    scan_results: scan, posture_metrics: posture, asset_drift: drift, discovery_sensors: tenantId, breach_register: breach, asset_identification: assetId, playbook_runs: run,
    peerAssetId, integrationId,
  }
}
