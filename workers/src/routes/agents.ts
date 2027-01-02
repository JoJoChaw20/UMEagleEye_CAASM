import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, eq, isNull, ne, or, sql, type AnyColumn, type SQL, type SQLWrapper } from 'drizzle-orm'
import type { R2Bucket } from '@cloudflare/workers-types'
import type { Env } from '../types'
import { authMiddleware, hasAction, requireAction } from '../middleware/auth'
import { decide, refusalMessage } from '../lib/actions'
import { policyChangeActions } from '../lib/policyChange'
import { POLICY_SPECS, ROLE_KEYS, adoptLocal, applyChange, cleanReport, kindKeys, roleChange, tenantDefaultsFor, type ResolvedPolicy, type Role } from '../lib/agentPolicy'
import { agentPolicy, policyOf, reportedOf, tenantPolicies } from '../services/agentPolicy'
import { discoveryRoles, refreshSensors, sensorNetworksOf } from '../services/discoverySensor'
import { hasQueuedJobs, pendingJobsFor } from '../services/pendingJobs'
import { withScanSecrets } from '../services/scanSecrets'
import { agentLiveness } from '../lib/agentLiveness'
import { getDb } from '../db/client'
import { descPg, inJson, jsonChunks, jsonMerge, jx, rawStatement } from '../db/d1Sql'
import { audit } from '../services/audit'
import { refreshRelationshipsLater } from '../services/relationshipRefresh'
import { networkTargetErrors } from '../services/scanTargets'
import { agents, assets, assetAddresses, assetDrift, assetIdentifiers, assetSoftware, auditLogs, scanResults, tenants } from '../db/schema.d1'
import { softwareChanges } from '../lib/driftFacts'
import { softwareRoles } from '../lib/assetRoles'
import { matchIocs } from '../services/iocMatch'
import { generateApiKey } from '../lib/auth'
import { isIPv4 } from '../lib/exposure'
import { ACTIVE_MODEL, scoreAsset } from '../lib/rescore'
import { postureColumns } from '../lib/endpointPosture'
import { resolveNetworkScope } from '../lib/networkScope'
import { closeReviewedNewDevices } from '../services/alertHygiene'
import { checkWindowsPatch } from '../services/windowsPatch'
import { syncBaselineAlerts } from '../services/securityBaseline'
import { checkLinuxUpdates } from '../services/linuxUpdates'
import { baselineColumns } from '../lib/baseline'
import { RECORDED_KINDS, publicIpOf, shouldRecordPublicIp } from '../lib/publicAddress'
import { checkTenantAddresses, recordPublicAddress } from '../services/publicAddresses'
import { reportKey, type HubCheck } from '../lib/agentHub'
import { hubOf } from '../services/agentHub'
import {
  bindMachine, deviceTypeFor, diffSoftware, extraCardAddresses, identityMacs, inventoryHostKey, inventoryIps, planAgentAddress, primaryMac,
  resolveAgentDeviceType, fitInventory, storedInventoryFull, type BindingCandidate, type InventoryPayload,
} from '../lib/endpointInventory'
import { cloudMacs, hardwareUuidForms, machineIdentifiers } from '../lib/machineIdentity'
import { originPatch, trustedUpdate } from '../lib/fieldTrust'
import { sourcesStatement } from '../services/assetSources'
import { ValueTooLarge } from '../lib/valueSize'
import { timingSafeEqualStr } from '../lib/mfa'
import { TENANT_SUSPENDED, isTenantSuspended } from '../services/tenantStatus'
import {
  INSTALL_KINDS, cleanBuildReport, cleanManifest, updateState, type InstallKind, type PackageManifest, type UpdateState,
} from '../lib/agentUpdate'

const router = new Hono<{ Bindings: Env }>()

/** `col IN (subquery)`: the subquery stays a subquery, no value list is bound. */
const inSub = (col: SQL | AnyColumn, sub: SQLWrapper): SQL => sql`${col} IN (${sub})`
/** The text of a json_group_array(...) as a string[] (a select-list value D1 returns as text). */
const listOf = (v: unknown): string[] => typeof v === 'string' ? JSON.parse(v) as string[] : []

// ── Helper: SHA-256 hash of API key ───────────────────────────────
async function hashApiKey(key: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key))
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('')
}

// ── Helper: compute status from lastHeartbeat ─────────────────────
// Online / late / offline: lib/agentLiveness.ts (a phone checks in every 15 minutes, the rest every 30 s)
const computeStatus = (lastHeartbeat: Date | null, kind: string | null) => agentLiveness(lastHeartbeat, kind)

// What the Agents page shows for one agent. The computer it runs on comes from the
// asset its endpoint inventory is bound to (agents.host_asset_id).
type AgentRow = typeof agents.$inferSelect
type HostRow = { assetId: string; hostname: string | null; ipAddress: string | null; inventoryCollectedAt: Date | null } | null
/** The build and install kind the agent last reported (lib/agentUpdate.ts). */
function buildOf(a: AgentRow): { build: string | null; install: InstallKind | null } {
  return cleanBuildReport(reportedOf(a) as { build?: unknown; install?: unknown })
}

// discovery: its discovery role and the networks it is the sensor of (services/discoverySensor.ts)
function agentOut(a: AgentRow, host: HostRow, resolved?: ResolvedPolicy, published?: Published,
  discovery?: { role: 'sensor' | 'other' | null; sensor_for: string[] }) {
  const applied = reportedOf(a).policy_version ?? null
  const { build, install } = buildOf(a)
  return {
    agent_id: a.agentId,
    tenant_id: a.tenantId,
    name: a.name,
    status: a.retiredAt ? 'retired' : computeStatus(a.lastHeartbeat, a.kind),
    retired_at: a.retiredAt,
    last_heartbeat: a.lastHeartbeat,
    local_ip: a.gatewayIp,          // the column has always held the agent's own LAN IP
    version: a.version,
    // the build stamp (0.1.0+<time>.<commit>, or "dev"), and whether a newer signed package fits it
    build,
    update: published ? updateState({ kind: a.kind, build, install }, published) : null,
    // 1.x without a build stamp = the retired eagleeye_agent.py; it cannot connect any more.
    // (The current agent reports a build, so a 1.0 release is not taken for it.)
    legacy: a.version ? a.version.startsWith('1.') && !build : false,
    host: host ? {
      asset_id: host.assetId, hostname: host.hostname, ip_address: host.ipAddress,
      inventory_collected_at: host.inventoryCollectedAt,
    } : null,
    kind: a.kind,
    // The networks it is directly on (2.5.1+; scans of them go to it: lib/agentRouting.ts).
    networks: Array.isArray((reportedOf(a) as { networks?: unknown }).networks)
      ? (reportedOf(a) as { networks: string[] }).networks : [],
    // Roles read from the settings (lib/agentPolicy.ts).
    roles: resolved?.roles ?? null,
    // Discovery (lib/discoverySensor.ts): 'sensor' of these networks, 'other' (inventory only), or null
    discovery: discovery ?? null,
    // Whether the agent runs the settings set for it: it reports the version it applied
    // (2.4.0+; null for older agents, which only know the agent-started scans switch).
    policy: resolved ? {
      version: resolved.version, applied_version: applied,
      in_sync: applied === null ? null : applied === resolved.version,
      managed: Object.keys(resolved.managed).length,
    } : null,
    created_at: a.createdAt,
  }
}

const hostColumns = {
  assetId: assets.assetId, hostname: assets.hostname, ipAddress: assets.ipAddress, inventoryCollectedAt: assets.inventoryCollectedAt,
}

// ── GET / — List agents ───────────────────────────────────────────
router.get('/', authMiddleware, requireAction('agent.view'), async (c) => {
  const db = getDb(c.env)
  const user = c.get('user')

  if (user.role !== 'superadmin' && !user.tenantId) return c.json({ agents: [] })
  const rows = await db.select({ agent: agents, host: hostColumns })
    .from(agents)
    .leftJoin(assets, eq(assets.assetId, agents.hostAssetId))
    .where(user.role === 'superadmin' ? undefined : eq(agents.tenantId, user.tenantId!))

  const [policies, published, roles, sensors] = await Promise.all([
    tenantPolicies(db, rows.map(r => r.agent.tenantId)),
    publishedManifests(c.env.REPORTS_BUCKET).then((p) => p.manifests).catch((): Published => ({})),
    discoveryRoles(db, rows.map(r => r.agent)),
    sensorNetworksOf(db, rows.map(r => r.agent.agentId)),
  ])
  return c.json({ agents: rows.map(r => agentOut(
    r.agent, r.host?.assetId ? r.host : null, policyOf(r.agent, policies.get(r.agent.tenantId ?? '') ?? null, roles.get(r.agent.agentId) ?? null), published,
    { role: roles.get(r.agent.agentId) ?? null, sensor_for: sensors.get(r.agent.agentId) ?? [] },
  )) })
})

// ── POST / — Register new agent ───────────────────────────────────
router.post(
  '/',
  authMiddleware,
  requireAction('agent.enrol'),
  zValidator('json', z.object({
    name: z.string().trim().min(1).max(100),
  })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { name } = c.req.valid('json')

    if (!user.tenantId && user.role !== 'superadmin') {
      return c.json({ detail: 'User has no tenant assigned' }, 400)
    }

    const apiKey = generateApiKey()
    const apiKeyHash = await hashApiKey(apiKey)

    const inserted = await db.insert(agents).values({
      tenantId: user.tenantId ?? null,
      name,
      apiKeyHash,
    }).returning()

    const agent = inserted[0]
    if (!agent) return c.json({ detail: 'Failed to create agent' }, 500)
    await audit(db, c, { userId: user.userId, tenantId: agent.tenantId, actionType: 'agent.create', targetEntity: agent.agentId, newState: { name } })

    return c.json({
      agent_id: agent.agentId,
      name: agent.name,
      api_key: apiKey,
      created_at: agent.createdAt,
    }, 201)
  }
)

// ── The agent's downloads ────────────────────────────────────────
// Uploaded to R2 under agent-installer/ (AGENT_SETUP_GUIDE.md, "Publishing a new version"): the
// Windows installer EagleEyeAgent-Setup-<version>.exe, and the source package for Linux and the
// network agent, eagleeye-agent-<version>.tar.gz. The newest UPLOAD of each is offered, not the
// highest number, so a release renumbered to 1.0 replaces the 2.x development builds. Downloading
// needs "Download agent installer": they hold no secrets, the connection code is what ties an agent
// to a tenant. Declared before /:agentId.
const INSTALLER_PREFIX = 'agent-installer/'
const VERSION_RE = String.raw`(\d+(?:\.\d+){1,3})`
const PACKAGES = {
  windows: { name: new RegExp(String.raw`^agent-installer/(EagleEyeAgent-Setup-${VERSION_RE}\.exe)$`), type: 'application/vnd.microsoft.portable-executable' },
  source: { name: new RegExp(String.raw`^agent-installer/(eagleeye-agent-${VERSION_RE}\.tar\.gz)$`), type: 'application/gzip' },
  // the phone agent (mobile-agent/), sideloaded
  android: { name: new RegExp(String.raw`^agent-installer/(EagleEyeMobile-${VERSION_RE}\.apk)$`), type: 'application/vnd.android.package-archive' },
} as const
type PackageKind = keyof typeof PACKAGES
type Package = { key: string; filename: string; version: string; size: number; uploaded: Date }

async function latestPackages(bucket: R2Bucket): Promise<Record<PackageKind, Package | null>> {
  const latest: Record<PackageKind, Package | null> = { windows: null, source: null, android: null }
  const listed = await bucket.list({ prefix: INSTALLER_PREFIX })
  for (const o of listed.objects) {
    for (const kind of Object.keys(PACKAGES) as PackageKind[]) {
      const m = PACKAGES[kind].name.exec(o.key)
      if (!m) continue
      const best = latest[kind]
      if (!best || o.uploaded.getTime() > best.uploaded.getTime()) {
        latest[kind] = { key: o.key, filename: m[1]!, version: m[2]!, size: o.size, uploaded: o.uploaded }
      }
    }
  }
  return latest
}

const packageOut = (p: Package | null) => p && ({ filename: p.filename, version: p.version, size: p.size, uploaded_at: p.uploaded })

// The signed manifest beside each update package (<package>.manifest.json, agent-gui/packaging/
// sign_package.py). Only one that matches the newest upload's name and size is used.
type Published = Partial<Record<InstallKind, PackageManifest | null>>
const PACKAGE_OF_INSTALL: Record<InstallKind, PackageKind> = { windows: 'windows', source: 'source' }

async function publishedManifests(bucket: R2Bucket): Promise<{ manifests: Published; packages: Record<PackageKind, Package | null> }> {
  const packages = await latestPackages(bucket)
  const manifests: Published = {}
  await Promise.all(INSTALL_KINDS.map(async (kind) => {
    const pkg = packages[PACKAGE_OF_INSTALL[kind]]
    const obj = pkg ? await bucket.get(`${pkg.key}.manifest.json`) : null
    let manifest: PackageManifest | null = null
    if (pkg && obj) {
      try { manifest = cleanManifest(JSON.parse(await obj.text()), pkg) } catch { manifest = null }
    }
    manifests[kind] = manifest && manifest.kind === kind ? manifest : null
  }))
  return { manifests, packages }
}

router.get('/installer', authMiddleware, requireAction('agent.installer.download'), async (c) => {
  const latest = await latestPackages(c.env.REPORTS_BUCKET)
  if (!latest.windows && !latest.source && !latest.android) return c.json({ detail: 'No agent installer has been uploaded yet' }, 404)
  // The Windows installer's fields at the top level, as before; `packages` has each download.
  return c.json({ ...packageOut(latest.windows), packages: {
    windows: packageOut(latest.windows), source: packageOut(latest.source), android: packageOut(latest.android) } })
})

// ?package=windows (default) | source | android
router.get('/installer/download', authMiddleware, requireAction('agent.installer.download'), async (c) => {
  const kind = (c.req.query('package') ?? 'windows') as PackageKind
  if (!(kind in PACKAGES)) return c.json({ detail: 'package must be windows, source or android' }, 400)
  const pkg = (await latestPackages(c.env.REPORTS_BUCKET))[kind]
  const obj = pkg ? await c.env.REPORTS_BUCKET.get(pkg.key) : null
  if (!pkg || !obj) return c.json({ detail: 'That download has not been uploaded yet' }, 404)
  // Streamed: the installer is tens of MB, more than a Worker should hold in memory.
  return c.body(obj.body as unknown as ReadableStream, 200, {
    'Content-Type': PACKAGES[kind].type,
    'Content-Disposition': `attachment; filename="${pkg.filename}"`,
    'Content-Length': String(obj.size),
    'Cache-Control': 'private, max-age=300',
  })
})

// ── GET /:agentId — Single agent detail ───────────────────────────
router.get('/:agentId', authMiddleware, requireAction('agent.view'), async (c) => {
  const db = getDb(c.env)
  const user = c.get('user')
  const { agentId } = c.req.param()

  const [row] = await db.select({ agent: agents, host: hostColumns })
    .from(agents)
    .leftJoin(assets, eq(assets.assetId, agents.hostAssetId))
    .where(eq(agents.agentId, agentId)).limit(1)
  if (!row) return c.json({ detail: 'Agent not found' }, 404)

  if (user.role !== 'superadmin' && row.agent.tenantId !== user.tenantId) {
    return c.json({ detail: 'Forbidden' }, 403)
  }

  const [policies, published] = await Promise.all([
    tenantPolicies(db, [row.agent.tenantId]),
    publishedManifests(c.env.REPORTS_BUCKET).then((p) => p.manifests).catch((): Published => ({})),
  ])
  const [lastUpdate] = await db.select({ status: scanResults.status, startedAt: scanResults.startedAt, completedAt: scanResults.completedAt,
      failureReason: scanResults.failureReason, networkInfo: scanResults.networkInfo })
    .from(scanResults)
    .where(and(eq(scanResults.agentId, agentId), eq(scanResults.scanType, 'update')))
    .orderBy(descPg(scanResults.startedAt)).limit(1)
  const role = (await discoveryRoles(db, [row.agent])).get(row.agent.agentId) ?? null
  const sensorFor = (await sensorNetworksOf(db, [row.agent.agentId])).get(row.agent.agentId) ?? []
  return c.json({
    ...agentOut(row.agent, row.host?.assetId ? row.host : null,
      policyOf(row.agent, policies.get(row.agent.tenantId ?? '') ?? null, role), published, { role, sensor_for: sensorFor }),
    // the last update asked for from the dashboard, and how it went
    last_update: lastUpdate ? {
      status: lastUpdate.status, started_at: lastUpdate.startedAt, completed_at: lastUpdate.completedAt,
      failure_reason: lastUpdate.failureReason,
      build: ((lastUpdate.networkInfo ?? {}) as { manifest?: { build?: string } }).manifest?.build ?? null,
    } : null,
  })
})

// ── POST /:agentId/update — install the newest signed package on this agent ──
// Queues an update job (scan_results, scanType 'update') carrying the signed manifest; the agent
// checks the signature itself, downloads the package (GET /:agentId/package) and installs it. Done
// when the agent checks in with the new build (heartbeat). Needs "Update agents".
router.post('/:agentId/update', authMiddleware, requireAction('agent.update'), async (c) => {
  const db = getDb(c.env)
  const user = c.get('user')
  const { agentId } = c.req.param()
  const [agent] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
  if (!agent || (user.role !== 'superadmin' && agent.tenantId !== user.tenantId)) return c.json({ detail: 'Agent not found' }, 404)
  if (agent.retiredAt) return c.json({ detail: 'This agent is retired' }, 409)
  const { manifests } = await publishedManifests(c.env.REPORTS_BUCKET)
  const state: UpdateState = updateState({ kind: agent.kind, ...buildOf(agent) }, manifests)
  if (state.state === 'manual') return c.json({ detail: state.reason }, 409)
  if (state.state === 'current') return c.json({ detail: 'This agent already runs the newest build' }, 409)
  const manifest = manifests[buildOf(agent).install!]!

  const [waiting] = await db.select({ scanId: scanResults.scanId }).from(scanResults)
    .where(and(eq(scanResults.agentId, agentId), eq(scanResults.scanType, 'update'), inJson(scanResults.status, ['pending', 'running'])))
    .limit(1)
  if (waiting) return c.json({ scan_id: waiting.scanId, build: manifest.build, already_queued: true })

  const [job] = await db.insert(scanResults).values({
    agentId, tenantId: agent.tenantId, scanType: 'update', status: 'pending', subnet: null,
    networkInfo: { trigger: 'dashboard', manifest, from_build: state.build },
  }).returning({ scanId: scanResults.scanId })
  await audit(db, c, { userId: user.userId, tenantId: agent.tenantId, actionType: 'agent.update', targetEntity: agentId,
    previousState: { build: state.build }, newState: { build: manifest.build } })
  return c.json({ scan_id: job!.scanId, build: manifest.build }, 201)
})

// ── GET /:agentId/package?kind= — the update package, for the agent itself ──
// Agent key only, and only while it has an update job: the agent checks the signed manifest it got
// with the job before installing what it downloads.
router.get('/:agentId/package', async (c) => {
  const db = getDb(c.env)
  const { agentId } = c.req.param()
  const auth = c.req.header('Authorization')
  if (!auth?.startsWith('Bearer ')) return c.json({ detail: 'Missing Authorization header' }, 401)
  const [agent] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
  if (!agent || agent.retiredAt || !timingSafeEqualStr(await hashApiKey(auth.slice(7)), agent.apiKeyHash)) return c.json({ detail: 'Invalid credentials' }, 401)
  const kind = c.req.query('kind') as InstallKind
  if (!INSTALL_KINDS.includes(kind)) return c.json({ detail: 'kind must be windows or source' }, 400)
  const [job] = await db.select({ scanId: scanResults.scanId }).from(scanResults)
    .where(and(eq(scanResults.agentId, agentId), eq(scanResults.scanType, 'update'), inJson(scanResults.status, ['pending', 'running'])))
    .limit(1)
  if (!job) return c.json({ detail: 'No update is waiting for this agent' }, 409)
  const pkg = (await latestPackages(c.env.REPORTS_BUCKET))[PACKAGE_OF_INSTALL[kind]]
  const obj = pkg ? await c.env.REPORTS_BUCKET.get(pkg.key) : null
  if (!pkg || !obj) return c.json({ detail: 'That package has not been published' }, 404)
  return c.body(obj.body as unknown as ReadableStream, 200, {
    'Content-Type': PACKAGES[PACKAGE_OF_INSTALL[kind]].type,
    'Content-Length': String(obj.size),
    'Cache-Control': 'no-store',
  })
})

// ── GET /:agentId/policy — this agent's settings and where each comes from ──
// value + source per setting: 'agent' (this agent's override), 'tenant' (the tenant
// default), 'default' (the built-in default, DEFAULTS).
function policyOut(agent: AgentRow, resolved: ResolvedPolicy, canEdit: boolean) {
  const reported = reportedOf(agent)
  return {
    agent_id: agent.agentId,
    kind: agent.kind,
    version: resolved.version,
    applied_version: reported.policy_version ?? null,
    reported_at: reported.reported_at ?? null,
    capabilities: reported.capabilities ?? {},
    roles: resolved.roles,
    role_settings: ROLE_KEYS,
    settings: resolved.entries.map((e) => ({ ...e, spec: POLICY_SPECS[e.key] })),
    can_edit: canEdit,
  }
}

router.get('/:agentId/policy', authMiddleware, requireAction('agent.view'), async (c) => {
  const db = getDb(c.env)
  const user = c.get('user')
  const { agentId } = c.req.param()
  if (!z.string().uuid().safeParse(agentId).success) return c.json({ detail: 'Invalid agent id' }, 400)
  const found = await agentPolicy(db, agentId)
  if (!found || (user.role !== 'superadmin' && found.agent.tenantId !== user.tenantId)) {
    return c.json({ detail: 'Agent not found' }, 404)
  }
  const canEdit = hasAction(user, 'agent.configure') && !found.agent.retiredAt
  return c.json(policyOut(found.agent, found.resolved, canEdit))
})

// ── PATCH /:agentId/policy — change this agent's overrides ──
// {settings: {setting: value | null}} (null = back to the tenant default / the built-in
// default), and/or {roles: {inventory|sensor|scanner: true|false}}, which sets the role's
// settings. Applied by the agent at its next heartbeat, between jobs. Role changes and threat
// sightings need actions of their own beyond "Configure agents" (lib/policyChange.ts).
router.patch(
  '/:agentId/policy',
  authMiddleware,
  requireAction('agent.configure'),
  zValidator('json', z.object({
    settings: z.record(z.string(), z.unknown()).optional(),
    roles: z.record(z.enum(Object.keys(ROLE_KEYS) as [Role, ...Role[]]), z.boolean()).optional(),
  })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { agentId } = c.req.param()
    if (!z.string().uuid().safeParse(agentId).success) return c.json({ detail: 'Invalid agent id' }, 400)
    const body = c.req.valid('json')
    for (const key of policyChangeActions(body)) {
      const decision = decide(user, key)
      if (!decision.ok) return c.json({ detail: refusalMessage(decision.reason, key), missing_action: key }, 403)
    }

    const found = await agentPolicy(db, agentId)
    if (!found || found.agent.tenantId !== user.tenantId) return c.json({ detail: 'Agent not found' }, 404)
    if (found.agent.retiredAt) return c.json({ detail: 'This agent is retired' }, 400)

    const change: Record<string, unknown> = {}
    for (const [role, on] of Object.entries(body.roles ?? {}) as [Role, boolean][]) Object.assign(change, roleChange(role, on))
    Object.assign(change, body.settings ?? {})
    const { policy, errors } = applyChange(found.agent.policy, change, kindKeys(found.agent.kind))
    if (errors.length) return c.json({ detail: errors.join('; ') }, 400)
    // The routers a network agent reads get its SNMP credentials: private addresses only (lib/scanTarget.ts).
    const targetErrors = await networkTargetErrors(db, found.agent.tenantId, change)
    if (targetErrors.length) return c.json({ detail: targetErrors.join('; ') }, 400)

    const [updated] = await db.update(agents).set({ policy }).where(eq(agents.agentId, agentId)).returning()
    if (!updated) return c.json({ detail: 'Agent not found' }, 404)
    await db.insert(auditLogs).values({
      userId: user.userId, tenantId: found.agent.tenantId, actionType: 'agent.policy', targetEntity: agentId,
      previousState: { name: found.agent.name, policy: found.agent.policy }, newState: { policy },
    }).catch(err => console.error('agent policy audit failed:', err))

    const policies = await tenantPolicies(db, [updated.tenantId])
    const role = (await discoveryRoles(db, [updated])).get(updated.agentId) ?? null
    return c.json(policyOut(updated, policyOf(updated, policies.get(updated.tenantId ?? '') ?? null, role), true))
  }
)

// ── PATCH /:agentId — Rename ──────────────────────────────────────
// The config JSON the 1.x agent read is no longer editable (the current agent is set up
// on its own computer); config now only holds what the agent reports (default gateway).
router.patch(
  '/:agentId',
  authMiddleware,
  requireAction('agent.rename'),
  zValidator('json', z.object({
    name: z.string().trim().min(1).max(100).optional(),
  })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { agentId } = c.req.param()
    const updates = c.req.valid('json')

    const [existing] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
    if (!existing) return c.json({ detail: 'Agent not found' }, 404)
    if (user.role !== 'superadmin' && existing.tenantId !== user.tenantId) {
      return c.json({ detail: 'Forbidden' }, 403)
    }

    if (updates.name === undefined) return c.json({ agent_id: existing.agentId, name: existing.name })
    const patched = await db.update(agents).set({ name: updates.name }).where(eq(agents.agentId, agentId)).returning()
    const updated = patched[0]
    if (!updated) return c.json({ detail: 'Failed to update agent' }, 500)
    await audit(db, c, { userId: user.userId, tenantId: updated.tenantId, actionType: 'agent.rename', targetEntity: agentId,
      previousState: { name: existing.name }, newState: { name: updated.name } })

    return c.json({ agent_id: updated.agentId, tenant_id: updated.tenantId, name: updated.name })
  }
)

// ── POST /:agentId/rotate-key — issue a new API key ───────────────
// The old key stops working at once; the new one is returned only here. Used when a
// key was lost or shared by mistake, or to move the agent to another computer.
router.post(
  '/:agentId/rotate-key',
  authMiddleware,
  requireAction('agent.key.rotate'),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { agentId } = c.req.param()
    if (!z.string().uuid().safeParse(agentId).success) return c.json({ detail: 'Invalid agent id' }, 400)

    const [existing] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
    if (!existing) return c.json({ detail: 'Agent not found' }, 404)
    if (user.role !== 'superadmin' && existing.tenantId !== user.tenantId) {
      return c.json({ detail: 'Forbidden' }, 403)
    }
    if (existing.retiredAt) return c.json({ detail: 'This agent is retired. Register a new agent instead.' }, 400)

    const apiKey = generateApiKey()
    await db.batch([
      db.update(agents).set({ apiKeyHash: await hashApiKey(apiKey) }).where(eq(agents.agentId, agentId)),
      db.insert(auditLogs).values({
        userId: user.userId, tenantId: existing.tenantId, actionType: 'agent.rotate_key', targetEntity: agentId,
        previousState: null, newState: { name: existing.name },
      }),
    ])
    return c.json({ agent_id: agentId, name: existing.name, api_key: apiKey })
  }
)

// ── DELETE /:agentId ──────────────────────────────────────────────
router.delete(
  '/:agentId',
  authMiddleware,
  requireAction('agent.remove'),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { agentId } = c.req.param()

    const [existing] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
    if (!existing) return c.json({ detail: 'Agent not found' }, 404)
    if (user.role !== 'superadmin' && existing.tenantId !== user.tenantId) {
      return c.json({ detail: 'Forbidden' }, 403)
    }

    await db.delete(agents).where(eq(agents.agentId, agentId))
    await audit(db, c, { userId: user.userId, tenantId: existing.tenantId, actionType: 'agent.delete', targetEntity: agentId,
      previousState: { name: existing.name, kind: existing.kind, host_asset_id: existing.hostAssetId } })
    return c.json({ ok: true })
  }
)

// ── POST /:agentId/heartbeat — Agent API key auth ─────────────────
router.post(
  '/:agentId/heartbeat',
  zValidator('json', z.object({
    version: z.string().optional(),
    gateway_ip: z.string().optional(),
    // Lenient on purpose: a bad value must never reject the whole heartbeat
    // (that would mark the agent offline). Validated below before storing.
    default_gateway: z.string().max(45).optional(),
    // 2.4.0+: what the agent is and does. Lenient for the same reason; cleaned below.
    kind: z.unknown().optional(),
    settings: z.unknown().optional(),
    capabilities: z.unknown().optional(),
    policy_version: z.unknown().optional(),
    networks: z.unknown().optional(),
    // 2.5.0+: send the jobs waiting for it with the answer (instead of GET /scans/pending).
    want_jobs: z.unknown().optional(),
    // its build stamp and install kind, for updates (lib/agentUpdate.ts); lenient, cleaned below
    build: z.unknown().optional(),
    install: z.unknown().optional(),
  })),
  async (c) => {
    const db = getDb(c.env)
    const { agentId } = c.req.param()
    const body = c.req.valid('json')
    const { version, gateway_ip, default_gateway } = body

    // Extract API key from Authorization header
    const authHeader = c.req.header('Authorization')
    if (!authHeader?.startsWith('Bearer ')) {
      return c.json({ detail: 'Missing Authorization header' }, 401)
    }
    const providedKey = authHeader.slice(7)
    const providedHash = await hashApiKey(providedKey)

    // A routine check-in (same key, same report, no jobs waiting) is answered by the AgentHub from
    // memory, without the database (docs/plans/2026-11-23-quiet-database.md). Anything else, or a hub
    // that cannot answer, goes on below.
    const reported = reportKey({
      version, gateway_ip, default_gateway, kind: body.kind, settings: body.settings, capabilities: body.capabilities,
      policy_version: body.policy_version, networks: body.networks, build: body.build, install: body.install,
    })
    const seenFrom = c.req.header('cf-connecting-ip') ?? null
    const hub = body.want_jobs === true ? hubOf(c.env) : null
    if (hub) {
      try {
        const cached = await hub.check(agentId, providedHash, reported, seenFrom) as HubCheck
        if (cached.hit) return c.json({ ...cached.answer, scans: [] })
      } catch (err) {
        console.error('heartbeat: agent hub check failed:', err)
      }
    }

    const [agent] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
    if (!agent) return c.json({ detail: 'Agent not found' }, 404)

    // Verify API key by SHA-256 hash
    if (!timingSafeEqualStr(providedHash, agent.apiKeyHash)) {
      return c.json({ detail: 'Invalid API key' }, 401)
    }
    // its organisation suspended (services/tenantStatus.ts; the other agent routes: middleware/agentTenantGate.ts)
    if (await isTenantSuspended(db, agent.tenantId)) return c.json({ detail: TENANT_SUSPENDED }, 403)

    // Update heartbeat fields
    const updateData: Record<string, unknown> = {
      lastHeartbeat: new Date(),
      status: 'online',
    }
    if (version) updateData.version = version
    if (gateway_ip) updateData.gatewayIp = gateway_ip
    // gateway_ip has always carried the agent's own LAN IP, so the real default
    // gateway goes in config where scan ingest reads it for internet exposure.
    if (default_gateway && isIPv4(default_gateway)) {
      updateData.config = { ...((agent.config ?? {}) as Record<string, unknown>), default_gateway }
    }
    // What a 2.4.0+ agent says about itself: its kind (from its installer), its own
    // settings, what it can do, and the policy version it applied.
    const report = cleanReport(body)
    const built = cleanBuildReport(body)
    if (body.settings !== undefined || body.policy_version !== undefined) {
      updateData.reported = {
        settings: report.settings, capabilities: report.capabilities, networks: report.networks,
        policy_version: report.policyVersion, reported_at: new Date().toISOString(),
        build: built.build, install: built.install,
      }
    }
    // An update it was asked to install is done once it checks in with that build (looked at only
    // when the build changes, not on every heartbeat).
    if (built.build && built.build !== 'dev' && built.build !== buildOf(agent).build) {
      await db.update(scanResults).set({ status: 'completed', completedAt: new Date(), failureReason: null })
        .where(and(eq(scanResults.agentId, agentId), eq(scanResults.scanType, 'update'),
          inJson(scanResults.status, ['pending', 'running']),
          sql`${scanResults.networkInfo}->'manifest'->>'build' = ${built.build}`))
    }
    if (report.kind && report.kind !== agent.kind) updateData.kind = report.kind

    // The public address it connects from (lib/publicAddress.ts): stored when it changes or hourly.
    const publicIp = RECORDED_KINDS.has(report.kind ?? agent.kind) ? publicIpOf(c.req.header('cf-connecting-ip')) : null
    const heartbeatAt = updateData.lastHeartbeat as Date
    if (publicIp && agent.tenantId && shouldRecordPublicIp({ ip: agent.publicIp, at: agent.publicIpAt }, publicIp, heartbeatAt)) {
      updateData.publicIp = publicIp
      updateData.publicIpAt = heartbeatAt
      const isNew = await recordPublicAddress(db, agent.tenantId, agentId, publicIp, heartbeatAt)
        .catch((err) => { console.error('heartbeat: recording the public address failed:', err); return false })
      // A new address is checked against the blocklists at once (R11), after the answer is sent.
      if (isNew) {
        const tenantId = agent.tenantId
        try { c.executionCtx.waitUntil(checkTenantAddresses(db, tenantId)) } catch { /* no context */ }
      }
    }

    // Its first report: what it was set up with on its computer becomes its settings on the
    // dashboard (lib/agentPolicy.ts adoptLocal), once; the dashboard decides from then on.
    const policies = await tenantPolicies(db, [agent.tenantId])
    const config = ((updateData.config ?? agent.config ?? {}) as Record<string, unknown>)
    if (body.settings !== undefined && config.adopted_local !== true) {
      const kind = report.kind ?? agent.kind
      updateData.policy = adoptLocal(kind, report.settings, agent.policy,
        tenantDefaultsFor(policies.get(agent.tenantId ?? '')?.agentPolicy, kind))
      updateData.config = { ...config, adopted_local: true }
    }

    const [current] = await db.update(agents).set(updateData).where(eq(agents.agentId, agentId)).returning()

    // Every setting of this agent (managed), for it to apply between jobs (2.4.0+), with its discovery role
    const tenantPolicy = policies.get(agent.tenantId ?? '') ?? null
    const role = (await discoveryRoles(db, [current ?? agent])).get(agentId) ?? null
    const resolved = policyOf(current ?? agent, tenantPolicy, role)
    // The discovery sensors are chosen again (after the answer) when it reports other networks, or when
    // discovery is on and it is on a network with no sensor yet (it was off or offline when they were chosen)
    const before = (reportedOf(agent) as { networks?: unknown }).networks
    const networksChanged = body.networks !== undefined && JSON.stringify(before ?? []) !== JSON.stringify(report.networks)
    const unsensed = tenantPolicy?.discoverySensor === true && role === null && resolved.effective.scanner !== false
      && report.networks.some((n) => Number(n.split('/')[1]) >= 16)
    if (agent.tenantId && (networksChanged || unsensed)) {
      const tenantId = agent.tenantId
      try { c.executionCtx.waitUntil(refreshSensors(db, c.env, tenantId).then(() => undefined).catch((err) => console.error('discovery refresh failed:', err))) } catch { /* no context */ }
    }
    const answer = {
      ok: true as const,
      // local_scans: agents before 2.6 grey out their own "Scan now"; scans start from the dashboard.
      policy: { local_scans: false, managed: resolved.managed, version: resolved.version },
    }
    const jobs = body.want_jobs === true ? await pendingJobsFor(db, agentId, (current ?? agent).kind) : undefined
    // The hub answers its next check-ins while nothing changes; with jobs queued (also ones not due
    // yet, such as a new-device scan's few minutes' wait) it keeps sending them here.
    if (hub) {
      try {
        const jobsWaiting = (jobs?.length ?? 0) > 0 || await hasQueuedJobs(db, agentId)
        await hub.remember(agentId, {
          tenantId: agent.tenantId, kind: (current ?? agent).kind, keyHash: providedHash, report: reported, publicIp: seenFrom, answer, jobsWaiting,
        })
      } catch (err) {
        console.error('heartbeat: agent hub remember failed:', err)
      }
    }
    // An active scan job carries the tenant's SNMP v2c communities (never stored on the job)
    const sent = jobs ? await withScanSecrets(db, c.env.INTEGRATION_KEY, agent.tenantId, jobs) : undefined
    return c.json({ ...answer, ...(sent ? { scans: sent } : {}) })
  }
)

// ── POST /:agentId/inventory — endpoint inventory of the agent's own machine ──
// Agent API key auth. Binds the inventory to an asset (see lib/endpointInventory
// bindMachine: bound > hardware UUID > serial > OS install id > MAC > hostname > IP, with the
// conflict guards of lib/identityEvidence.ts), creating one in My Assets when none matches. Stores the facts and
// machine identifiers, follows the machine's address and self-reported device type
// (recomputing criticality), and syncs asset_software by diff.
const inventorySoftware = z.object({
  name: z.string().min(1).max(255),
  version: z.string().max(100).nullish(),
  publisher: z.string().max(255).nullish(),
  install_date: z.string().max(10).nullish(),
  scope: z.string().max(16).nullish(),
  arch: z.string().max(16).nullish(),
})
const inventorySchema = z.object({
  schema: z.literal(1),
  platform: z.string().max(16),
  collected_at: z.string().max(40),
  identity: z.object({
    hostname: z.string().max(255).nullish(),
    dns_hostname: z.string().max(255).nullish(),
  }).passthrough(),
  hardware: z.object({
    manufacturer: z.string().max(255).nullish(),
    form_factor: z.string().max(16).nullish(),
  }).passthrough().optional(),
  os: z.object({ role: z.string().max(32).nullish() }).passthrough().optional(),
  network: z.object({
    primary_ip: z.string().max(45).nullish(),
    interfaces: z.array(z.object({
      name: z.string().max(255).nullish(),
      mac: z.string().max(32).nullish(),
      physical: z.boolean().optional(),
      ipv4: z.array(z.string().max(45)).max(32).optional(),
    }).passthrough()).max(64),
    listening: z.array(z.unknown()).max(5000).optional(),
  }).passthrough(),
  software: z.array(inventorySoftware).max(5000),
}).passthrough()

router.post('/:agentId/inventory', zValidator('json', inventorySchema), async (c) => {
  try {
    const db = getDb(c.env)
    const { agentId } = c.req.param()
    const authHeader = c.req.header('Authorization')
    if (!authHeader?.startsWith('Bearer ')) return c.json({ detail: 'Missing Authorization header' }, 401)

    const [agent] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
    if (!agent) return c.json({ detail: 'Agent not found' }, 404)
    if (!timingSafeEqualStr(await hashApiKey(authHeader.slice(7)), agent.apiKeyHash)) return c.json({ detail: 'Invalid API key' }, 401)
    const tenantId = agent.tenantId
    if (!tenantId) return c.json({ detail: 'Agent has no tenant; register it from a tenant account' }, 400)

    const inv = c.req.valid('json') as unknown as InventoryPayload
    const macs = identityMacs(inv)
    const hostKey = inventoryHostKey(inv)
    const ips = inventoryIps(inv)
    const identifiers = machineIdentifiers(inv)
    const hardwareUuid = identifiers.find(i => i.kind === 'hardware_uuid')?.value ?? null
    const osInstallId = identifiers.find(i => i.kind === 'os_install_id')?.value ?? null
    const serial = identifiers.find(i => i.kind === 'serial')?.value ?? null
    const machineModel = typeof inv.hardware?.['model'] === 'string' ? (inv.hardware['model'] as string).trim().slice(0, 128) || null : null
    const hostname = inv.identity.hostname?.trim() || null
    const vendor = inv.hardware?.manufacturer?.trim() || null
    const ip = ips[0] ?? null
    const mac = primaryMac(inv)
    // Same key as the scans of this tenant use for the address (lib/networkScope.ts).
    const scope = ip ? await resolveNetworkScope(db, tenantId, null) : null
    const networkKey = ip && scope ? scope.keyFor(ip) : null
    const reportedType = deviceTypeFor(inv)
    const agentRole = typeof inv.os?.role === 'string' ? inv.os.role : null
    // Criticality v3: the roles its software names and the programs listening (lib/assetRoles.ts)
    const scoringInv = { software_roles: softwareRoles(inv.software), network: { listening: inv.network.listening ?? [] } }
    const now = new Date()
    const parsedAt = new Date(inv.collected_at)
    // The agent's clock is not trusted: a time in the future (a PC whose clock runs ahead) would
    // keep its alerts fresh forever and win every "newest inventory" comparison, so it is clamped
    // to now; one more than 7 days old is taken as now too (the report is arriving now).
    const collectedAt = isNaN(parsedAt.getTime()) || parsedAt > now || now.getTime() - parsedAt.getTime() > 7 * 86400_000
      ? now : parsedAt

    // ── Candidate assets (one query per rule, all tenant-scoped) ──
    const hasMac = sql<boolean>`(${assets.macAddress} IS NOT NULL OR EXISTS (
      SELECT 1 FROM ${assetAddresses} aa WHERE aa.asset_id = "assets"."asset_id" AND aa.mac_address IS NOT NULL))`.mapWith(Boolean)
    // Hardware UUIDs an agent reported for the candidate (the VM-clone guard needs them).
    // Correlated subqueries name "assets"."asset_id" literally: in a select list Drizzle
    // renders ${assets.assetId} unqualified, which inside the subquery would bind to the
    // subquery's own asset_id column and make the condition always true.
    // (json_group_array of the identifier values, decoded to a string[]; [] when there are none)
    const hardwareUuids = sql<string[]>`(SELECT json_group_array(ai.value) FROM ${assetIdentifiers} ai
      WHERE ai.asset_id = "assets"."asset_id" AND ai.kind = 'hardware_uuid')`.mapWith(listOf)
    const osInstallIds = sql<string[]>`(SELECT json_group_array(ai.value) FROM ${assetIdentifiers} ai
      WHERE ai.asset_id = "assets"."asset_id" AND ai.kind = 'os_install_id')`.mapWith(listOf)
    // the agents' serials and the one on the asset (a person's or a register's)
    const serials = sql<string[]>`(SELECT json_group_array(v) FROM (
      SELECT ai.value AS v FROM ${assetIdentifiers} ai WHERE ai.asset_id = "assets"."asset_id" AND ai.kind = 'serial'
      UNION ALL SELECT upper("assets"."serial_number") WHERE "assets"."serial_number" IS NOT NULL))`.mapWith(listOf)
    const candidates = (where: SQL | undefined): Promise<BindingCandidate[]> =>
      where
        ? db.select({ assetId: assets.assetId, inMyAssets: assets.inMyAssets, lastScanned: assets.lastScanned, hasMac, hardwareUuids, osInstallIds, serials })
            .from(assets).where(and(eq(assets.tenantId, tenantId), where))
        : Promise.resolve([])
    // Hardware UUIDs are looked up in both byte orders (rows stored before normalisation).
    const byIdentifier = (kind: string, value: string | null) => candidates(value
      ? inSub(assets.assetId, db.select({ id: assetIdentifiers.assetId }).from(assetIdentifiers).where(and(
          eq(assetIdentifiers.tenantId, tenantId), eq(assetIdentifiers.kind, kind),
          inJson(assetIdentifiers.value, kind === 'hardware_uuid' ? hardwareUuidForms(value) : [value]))))
      : undefined)

    const cloudMacList = cloudMacs(inv)
    const criticalityModel = ACTIVE_MODEL
    const [bound, hardwareUuidMatches, serialMatches, osInstallIdMatches, macMatches, cloudMacMatches, hostKeyMatches, ipMatches] = await Promise.all([
      agent.hostAssetId ? candidates(eq(assets.assetId, agent.hostAssetId)) : Promise.resolve([]),
      byIdentifier('hardware_uuid', hardwareUuid),
      // a serial an agent reported, or the one a person or register put on the asset
      candidates(serial ? or(
        inSub(assets.assetId, db.select({ id: assetIdentifiers.assetId }).from(assetIdentifiers)
          .where(and(eq(assetIdentifiers.tenantId, tenantId), eq(assetIdentifiers.kind, 'serial'), eq(assetIdentifiers.value, serial)))),
        sql`upper(${assets.serialNumber}) = ${serial}`,
      ) : undefined),
      byIdentifier('os_install_id', osInstallId),
      candidates(macs.length ? or(
        inJson(assets.macAddress, macs),
        inSub(assets.assetId, db.select({ id: assetAddresses.assetId }).from(assetAddresses)
          .where(and(eq(assetAddresses.tenantId, tenantId), inJson(assetAddresses.macAddress, macs)))),
        inSub(assets.assetId, db.select({ id: assetIdentifiers.assetId }).from(assetIdentifiers)
          .where(and(eq(assetIdentifiers.tenantId, tenantId), eq(assetIdentifiers.kind, 'mac'), inJson(assetIdentifiers.value, macs)))),
      ) : undefined),
      // locally administered MACs: only assets a cloud connector listed (source 'integration'), never another agent's
      candidates(cloudMacList.length ? inSub(assets.assetId, db.select({ id: assetIdentifiers.assetId }).from(assetIdentifiers)
        .where(and(eq(assetIdentifiers.tenantId, tenantId), eq(assetIdentifiers.kind, 'cloud_mac'),
          eq(assetIdentifiers.source, 'integration'), inJson(assetIdentifiers.value, cloudMacList)))) : undefined),
      candidates(hostKey ? or(eq(assets.hostKey, hostKey), sql`lower(${assets.hostname}) = ${hostKey}`) : undefined),
      candidates(ips.length ? inJson(assets.ipAddress, ips) : undefined),
    ])

    const binding = bindMachine({
      boundAssetId: bound[0]?.assetId ?? null, boundHardwareUuids: bound[0]?.hardwareUuids ?? [],
      hardwareUuid, serial, osInstallId, hardwareUuidMatches, serialMatches, osInstallIdMatches, macMatches, cloudMacMatches, hostKeyMatches, ipMatches,
    })
    const decision = binding.decision
    if (binding.differentHardware.length > 0) {
      // Same OS install / MACs / name as another asset but different hardware: a cloned
      // VM (or a new mainboard). Kept apart; Duplicates lists the pair for review.
      console.log(`inventory: agent=${agentId} differs in hardware from asset(s) ${binding.differentHardware.join(',')}`)
    }
    let assetId: string
    let created = false
    const statements: unknown[] = []

    if (decision) {
      assetId = decision.assetId
      // ── Matched: device type, criticality and address follow the machine's report ──
      const [cur] = await db.select({
        deviceType: assets.deviceType, deviceTypeSource: assets.deviceTypeSource, baselineState: assets.baselineState,
        hostname: assets.hostname, owner: assets.owner, osInfo: assets.osInfo, isInternetFacing: assets.isInternetFacing,
        internetFacingOverride: assets.internetFacingOverride, personalData: assets.personalData,
        serialNumber: assets.serialNumber, model: assets.model, fieldOrigin: assets.fieldOrigin,
      }).from(assets).where(eq(assets.assetId, assetId)).limit(1)
      if (!cur) return c.json({ detail: 'Asset disappeared while storing the inventory; retry' }, 409)
      const dt = resolveAgentDeviceType(cur, reportedType)
      // Serial and model: the machine's own reading, unless a person set them (lib/fieldTrust.ts)
      const own = trustedUpdate({ serial_number: cur.serialNumber, model: cur.model }, cur.fieldOrigin,
        { serial_number: serial, model: machineModel }, 'agent', now)
      const set: Record<string, unknown> = {
        deviceType: dt.deviceType,
        deviceTypeSource: dt.deviceTypeSource,
        ...(own.set.serial_number ? { serialNumber: own.set.serial_number } : {}),
        ...(own.set.model ? { model: own.set.model } : {}),
        ...(Object.keys(own.origin).length ? { fieldOrigin: jsonMerge(assets.fieldOrigin, own.origin) } : {}),
        criticalityScore: scoreAsset({
          deviceType: dt.deviceType, deviceTypeSource: dt.deviceTypeSource, isInternetFacing: cur.isInternetFacing,
          internetFacingOverride: cur.internetFacingOverride, hostname: cur.hostname ?? hostname,
          osInfo: cur.osInfo as Record<string, unknown> | null, owner: cur.owner, agentRole,
          personalData: cur.personalData, inventory: scoringInv,
        }, criticalityModel),
        criticalityModel,
      }
      // An agent is installed by IT, so its computer is a managed device: binding to an asset
      // in Discovered adds it to My Assets. Only when the agent binds to it for the first time,
      // so a person who later moves it back to Discovered is not overruled on every upload.
      if (agent.hostAssetId !== assetId) set.inMyAssets = true
      // An automatic baseline still holding the old type moves with it (not drift).
      const baseline = cur.baselineState as Record<string, unknown> | null
      if (dt.changed && baseline?.['auto_set'] === true && baseline['device_type'] === cur.deviceType) {
        set.baselineState = { ...baseline, device_type: dt.deviceType }
      }
      if (ip) {
        set.ipAddress = ip
        if (mac) set.macAddress = mac
        const current = await db.select({
          addressId: assetAddresses.addressId, assetId: assetAddresses.assetId, networkKey: assetAddresses.networkKey,
          ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress,
        }).from(assetAddresses).where(and(
          eq(assetAddresses.tenantId, tenantId), isNull(assetAddresses.endedAt),
          networkKey
            ? or(eq(assetAddresses.assetId, assetId), and(eq(assetAddresses.networkKey, networkKey), eq(assetAddresses.ipAddress, ip)))
            : eq(assetAddresses.assetId, assetId),
        ))
        const ownIps = (inv.network.interfaces ?? []).flatMap(nic => nic.ipv4 ?? [])
        for (const op of planAgentAddress(assetId, ip, mac, networkKey, current, ownIps)) {
          if (op.k === 'refresh') {
            statements.push(db.update(assetAddresses).set({ lastSeen: now, macAddress: op.macAddress, networkKey: op.networkKey })
              .where(eq(assetAddresses.addressId, op.addressId)))
          } else if (op.k === 'end') {
            statements.push(db.update(assetAddresses).set({ endedAt: now }).where(eq(assetAddresses.addressId, op.addressId)))
          } else {
            statements.push(db.insert(assetAddresses).values({
              assetId, tenantId, networkKey: op.networkKey, ipAddress: op.ipAddress, macAddress: op.macAddress, firstSeen: now, lastSeen: now,
            }))
          }
        }
      }
      statements.push(db.update(assets).set(set).where(eq(assets.assetId, assetId)))
    } else {
      // ── No match: create the asset in My Assets ──
      if (!ip) return c.json({ detail: 'Inventory has no IPv4 address to identify this machine' }, 400)
      assetId = crypto.randomUUID()
      created = true
      // Another device may still hold this IP as its current address (DHCP reuse):
      // end that row first, as scan ingest does, so the unique current-address index holds.
      const holders = networkKey
        ? await db.select({ addressId: assetAddresses.addressId }).from(assetAddresses).where(and(
            eq(assetAddresses.tenantId, tenantId), eq(assetAddresses.networkKey, networkKey),
            eq(assetAddresses.ipAddress, ip), isNull(assetAddresses.endedAt)))
        : []
      const known = reportedType !== 'unknown'
      statements.push(
        ...holders.map(h => db.update(assetAddresses).set({ endedAt: now }).where(eq(assetAddresses.addressId, h.addressId))),
        db.insert(assets).values({
          assetId, tenantId, ipAddress: ip, hostname, macAddress: mac, hostKey,
          hardwareVendor: vendor, deviceType: reportedType, deviceTypeSource: known ? 'agent' : 'auto', osInfo: {},
          criticalityScore: scoreAsset({
            deviceType: reportedType, deviceTypeSource: known ? 'agent' : 'auto', isInternetFacing: false,
            hostname, owner: null, osInfo: {}, agentRole, inventory: scoringInv,
          }, criticalityModel),
          criticalityModel,
          serialNumber: serial, model: machineModel,
          fieldOrigin: originPatch([...(serial ? ['serial_number' as const] : []), ...(machineModel ? ['model' as const] : [])], 'agent', now),
          source: 'agent', inMyAssets: true, lastScanned: now, createdAt: now, updatedAt: now,
        }),
        db.insert(assetAddresses).values({
          assetId, tenantId, networkKey, ipAddress: ip, macAddress: mac, firstSeen: now, lastSeen: now,
        }),
        // No new_device alert and straight into My Assets: an agent is installed by IT, so
        // its computer is a managed device by definition. New devices are what network scans find.
      )
    }

    // The machine's other cards: an address on each further network it reports, kept in step
    // the same way as the primary one (lib/endpointInventory.ts extraCardAddresses), so a
    // computer on two subnets counts as a device on both, as its agent does.
    const cards = ip && scope ? extraCardAddresses(inv, networkKey, (x) => scope.keyFor(x)) : []
    if (cards.length) {
      const ownIps = (inv.network.interfaces ?? []).flatMap(nic => nic.ipv4 ?? [])
      // One read for all cards: this machine's current rows and the current holders of the cards' IPs
      // (planAgentAddress matches network and IP itself, so a holder of another card's IP is ignored).
      const current = await db.select({
        addressId: assetAddresses.addressId, assetId: assetAddresses.assetId, networkKey: assetAddresses.networkKey,
        ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress,
      }).from(assetAddresses).where(and(
        eq(assetAddresses.tenantId, tenantId), isNull(assetAddresses.endedAt),
        or(eq(assetAddresses.assetId, assetId), inJson(assetAddresses.ipAddress, cards.map(c => c.ip))),
      ))
      for (const card of cards) {
        for (const op of planAgentAddress(assetId, card.ip, card.mac, card.networkKey, current, ownIps)) {
          if (op.k === 'refresh') {
            statements.push(db.update(assetAddresses).set({ lastSeen: now, macAddress: op.macAddress, networkKey: op.networkKey })
              .where(eq(assetAddresses.addressId, op.addressId)))
          } else if (op.k === 'end') {
            statements.push(db.update(assetAddresses).set({ endedAt: now }).where(eq(assetAddresses.addressId, op.addressId)))
          } else {
            statements.push(db.insert(assetAddresses).values({
              assetId, tenantId, networkKey: op.networkKey, ipAddress: op.ipAddress, macAddress: op.macAddress, firstSeen: now, lastSeen: now,
            }))
          }
        }
      }
    }

    // Machine identifiers: history, refreshed on every inventory.
    // (one INSERT ... SELECT per chunk of rows, which travel as one JSON parameter: 100 parameters per statement is all D1 takes)
    const stamp = now.toISOString()
    for (const chunk of jsonChunks(identifiers.map(i => ({ kind: i.kind, value: i.value })))) {
      statements.push(rawStatement(db, sql`
        INSERT INTO asset_identifiers (asset_id, tenant_id, kind, value, source, first_seen, last_seen)
        SELECT ${assetId}, ${tenantId}, ${jx('kind')}, ${jx('value')}, 'agent', ${stamp}, ${stamp} FROM json_each(${chunk}) j WHERE true
        ON CONFLICT (asset_id, kind, value) DO UPDATE SET last_seen = excluded.last_seen`))
    }

    // ── Store facts (and the posture they imply); fill identity gaps only (never overwrite what a user or scan set) ──
    const existingSoftware = await db.select({
      softwareId: assetSoftware.softwareId, name: assetSoftware.name,
      version: assetSoftware.version, publisher: assetSoftware.publisher,
    }).from(assetSoftware).where(eq(assetSoftware.assetId, assetId))
    const diff = diffSoftware(existingSoftware, inv.software)
    const full = storedInventoryFull(inv)
    const stored = fitInventory(full)

    statements.push(
      db.update(assets).set({
        endpointInventory: stored,
        inventoryCollectedAt: collectedAt,
        ...postureColumns(full, collectedAt),         // from the full inventory: a list cut to fit must not read as "all good"
        ...baselineColumns(full, collectedAt, now),
        lastScanned: now,
        updatedAt: now,
        hostname: sql`COALESCE(NULLIF(${assets.hostname}, ''), ${hostname})`,
        hardwareVendor: sql`COALESCE(${assets.hardwareVendor}, ${vendor})`,
        hostKey: sql`COALESCE(${assets.hostKey}, ${hostKey})`,
      }).where(eq(assets.assetId, assetId)),
      db.update(agents).set({ hostAssetId: assetId }).where(eq(agents.agentId, agentId)),
      // A phone connected again (the app reinstalled, or disconnected and given a new code) is a new
      // agent on the same phone: its earlier agents there can never check in again, so they retire
      // instead of staying on the Agents page as offline duplicates.
      ...(agent.kind === 'mobile' ? [db.update(agents).set({ retiredAt: now }).where(and(
        eq(agents.hostAssetId, assetId), eq(agents.kind, 'mobile'), ne(agents.agentId, agentId), isNull(agents.retiredAt)))] : []),
      // "Seen by": this agent (services/assetSources.ts, at most one write an hour)
      sourcesStatement(db, [{ assetId, tenantId, kind: 'agent', ref: agentId, at: now }])!,
      // Any inventory from this agent answers its dashboard "Collect inventory" jobs.
      db.update(scanResults).set({ status: 'completed', completedAt: now, failureReason: null })
        .where(and(eq(scanResults.agentId, agentId), eq(scanResults.scanType, 'inventory'),
          inJson(scanResults.status, ['pending', 'running']))),
    )
    for (let i = 0; i < diff.deleteIds.length; i += 2000) {
      statements.push(db.delete(assetSoftware).where(inJson(assetSoftware.softwareId, diff.deleteIds.slice(i, i + 2000))))
    }
    statements.push(db.update(assetSoftware).set({ lastSeen: now }).where(eq(assetSoftware.assetId, assetId)))
    // Drift history: software installed, removed or updated since the last inventory (history only,
    // no alert: a watchlist or exploited CVE alerts on its own). Not on the first inventory.
    const softwareHistory = softwareChanges(existingSoftware, inv.software)
    for (const chunk of jsonChunks(softwareHistory.map(ch => ({ from: ch.from, to: ch.to })))) {
      statements.push(rawStatement(db, sql`
        INSERT INTO asset_drift (asset_id, tenant_id, field, from_value, to_value, source, outcome, at)
        SELECT ${assetId}, ${tenantId}, 'software', ${jx('from')}, ${jx('to')}, 'agent', 'recorded', ${stamp} FROM json_each(${chunk}) j`))
    }
    // The new packages: up to 5,000 per upload, 500 rows per statement (one JSON parameter each).
    for (const chunk of jsonChunks(diff.insert.map(s => ({
      name: s.name, version: s.version ?? null, publisher: s.publisher ?? null,
      installDate: s.install_date ?? null, scope: s.scope ?? null, arch: s.arch ?? null,
    })))) {
      statements.push(rawStatement(db, sql`
        INSERT INTO asset_software (asset_id, name, version, publisher, install_date, scope, arch, source, first_seen, last_seen)
        SELECT ${assetId}, ${jx('name')}, ${jx('version')}, ${jx('publisher')}, ${jx('installDate')}, ${jx('scope')}, ${jx('arch')}, 'agent', ${stamp}, ${stamp}
        FROM json_each(${chunk}) j`))
    }
    await db.batch(statements as unknown as Parameters<typeof db.batch>[0])
    // This computer now runs a bound agent, so its new-device alert has been dealt with.
    await closeReviewedNewDevices(db, { assetIds: [assetId] }).catch(err => console.error('new-device hygiene failed:', err))
    // The agent's facts (hostname, adapters) may have changed: check drift now rather than
    // at the next scan or the 6-hourly audit. Same queue job scans send.
    try {
      await c.env.ADVISORY_QUEUE.send({ type: 'drift_check', assetId, agentId })
    } catch (err) {
      console.error('inventory: queueing the drift check failed:', err)
    }
    // Its installed software may now be on a watchlist (R6).
    try {
      await matchIocs(db, { assetId })
    } catch (err) {
      console.error('inventory: threat-intel matching failed:', err)
    }
    // Windows build against the fixes Microsoft has released: one alert while it is behind.
    try {
      await checkWindowsPatch(db, c.env.REPORTS_BUCKET, assetId, inv)
    } catch (err) {
      console.error('inventory: Windows patch check failed:', err)
    }
    // Linux: security updates waiting in the distribution's channel, one alert while any are.
    try {
      await checkLinuxUpdates(db, assetId, inv, now)
    } catch (err) {
      console.error('inventory: Linux updates check failed:', err)
    }
    // Security baseline below the tenant's target: one alert while it is.
    try {
      await syncBaselineAlerts(db, tenantId, [assetId], now)
    } catch (err) {
      console.error('inventory: security baseline alert failed:', err)
    }
    if (created) refreshRelationshipsLater(c, tenantId)   // a new device: the relationships, in the background

    return c.json({
      asset_id: assetId,
      created,
      matched_by: decision?.matchedBy ?? null,
      different_hardware: binding.differentHardware,
      software: { added: diff.insert.length, removed: diff.deleteIds.length, unchanged: diff.unchanged },
    })
  } catch (err) {
    if (err instanceof ValueTooLarge) return c.json({ detail: `The inventory is too large to store (${err.bytes} bytes; at most ${err.limit}); nothing was changed` }, 413)
    console.error('agents POST /:agentId/inventory error:', err)
    return c.json({ detail: 'Failed to store inventory' }, 500)
  }
})

export default router
