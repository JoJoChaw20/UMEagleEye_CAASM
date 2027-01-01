import { Hono, type Context } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { eq, count, and, sql, isNull } from 'drizzle-orm'
import type { Env } from '../types'
import {
  authMiddleware, hasAction, requireAction, requireOwnTenant, requirePlatformSuperadmin, requireTenantSuperadmin,
} from '../middleware/auth'
import { getDb, type DB } from '../db/client'
import { tenants, users, assets, auditLogs } from '../db/schema.d1'
import { descPg, inJson, jsonList, rawStatement, rows } from '../db/d1Sql'
import { REPORTABLE as SOLVE_OPEN } from '../lib/solveRuns'
import { replanAssets } from '../services/packageAlerts'
import { AGENT_KINDS, DEFAULTS, POLICY_SPECS, ROLE_KEYS, applyChange, kindKeys, tenantDefaultsFor, type PolicyKey, type PolicyValue } from '../lib/agentPolicy'
import { actionChanges, addRefusal, parseActionList, type Refusal } from '../lib/userAdmin'
import { defaultsChangeActions, tenantPatchRefusal } from '../lib/policyChange'
import { isFkViolation, isNotNullViolation, isOwnerIndexViolation, isUniqueViolation } from '../lib/fkViolation'
import { decide, normalizeAccount, refusalMessage } from '../lib/actions'
import { planActionsUpdate, roleOf, tenantUserItem } from '../lib/accountRows'
import { audit } from '../services/audit'
import { mfaClearStatements, stepUp } from '../services/mfaStepUp'
import { ACCOUNT_CHANGED, deleteUserStatements } from '../services/userDelete'
import { sendMail } from '../services/mailer'
import { MAIL_MS } from '../lib/mailText'
import { stillOwner } from '../lib/ownership'
import { isDeactivated } from '../lib/sessionGate'
import { ALREADY_OWNED, OWNERSHIP_ONLY, auditOwnerInvite, ownerInviteStatement, planOwnerInvite, usernameFor } from '../services/ownerInvite'
import { confirmMatches, deleteTarget, resetTarget } from '../lib/mfaFlow'
import { NO_PASSWORD_HASH, hashPassword } from '../lib/auth'
import { inviteCredentials } from '../lib/passwordRules'
import { SLA_DEFAULTS, SLA_KEYS, SLA_MAX_HOURS, SLA_MIN_HOURS, cleanSlaPolicy, slaPolicy, type SlaKey } from '../lib/alertRank'
import { refreshIntelAlerts } from '../services/iocMatch'
import { DEFAULT_TARGET } from '../lib/baseline'
import { LANGUAGES, langOf } from '../lib/language'
import { syncBaselineAlerts } from '../services/securityBaseline'
import { refreshSensors } from '../services/discoverySensor'
import { cleanCommunities, communityCount, MAX_COMMUNITIES, MAX_COMMUNITY_LENGTH, sealCommunities } from '../services/scanSecrets'

const USERNAME_TAKEN = { detail: 'That username is already taken. Choose another one.' }
import { networkTargetErrors } from '../services/scanTargets'
import { BY_CONTRACT } from '../services/tenantLifecycle'
import { contractStage, deactivatedLong, deletionWaitEnds, isContractDate, malaysiaDate } from '../../../frontend/src/utils/tenantContract.js'

const router = new Hono<{ Bindings: Env }>()

// Guards (middleware/guards.ts) are written on each route, so lib/routeGuard.test.ts can see them.
// Until the tenant provisioning flow exists (access-control spec, section 5), the Platform
// Superadmin lists, creates, switches off and deactivates tenants here, and invites a tenant's
// first Tenant Superadmin.


// Every change to a user's actions is audited as user.actions, with what was added and removed.
async function auditActions(db: DB, c: Context, by: string, tenantId: string, target: string, previous: readonly string[], next: readonly string[]) {
  const { added, removed } = actionChanges(previous, next)
  await audit(db, c, {
    userId: by, tenantId, actionType: 'user.actions', targetEntity: target,
    previousState: { actions: previous }, newState: { actions: next, added, removed },
  })
}

// What a refused add says (lib/userAdmin.ts). To a tenant superadmin, an account they may not add
// looks like one that does not exist, so accounts of other tenants cannot be discovered.
function refusalDetail(r: Refusal, callerIsSuperadmin: boolean, what: string): { detail: string; status: 403 | 404 } {
  if (callerIsSuperadmin) {
    if (r === 'tenant_superadmin') return { detail: `That account is already a Tenant Superadmin. ${OWNERSHIP_ONLY}`, status: 403 }
    if (r === 'other_tenant') return { detail: 'This account belongs to another tenant.', status: 403 }
    return { detail: 'The platform superadmin cannot be added to a tenant', status: 403 }
  }
  return { detail: `No user available with that ${what}`, status: 404 }
}

// ── GET / — List all tenants (Platform Superadmin) ────────────────
// A deleted tenant (deleted_at) is not listed: its row stays only as the record that it existed.
router.get('/', authMiddleware, requirePlatformSuperadmin, async (c) => {
  const db = getDb(c.env)
  const rows = await db.select().from(tenants).where(isNull(tenants.deletedAt))
  // who asked for each deletion: a username, or the contract rule
  const askers = [...new Set(rows.map((t) => t.deletionRequestedBy).filter((x): x is string => !!x && x !== BY_CONTRACT))]
  const names = new Map(askers.length ? (await db.select({ id: users.userId, name: users.username }).from(users).where(inJson(users.userId, askers))).map((u) => [u.id, u.name] as const) : [])
  const today = malaysiaDate()
  return c.json({
    tenants: rows.map((t) => ({
      tenant_id: t.tenantId,
      name: t.name,
      slug: t.slug,
      is_active: t.isActive,
      created_at: t.createdAt,
      ...lifecycleOut(t, today),
      deletion_requested_by: t.deletionRequestedBy === BY_CONTRACT ? BY_CONTRACT : (t.deletionRequestedBy ? names.get(t.deletionRequestedBy) ?? null : null),
      deactivated_long: !t.isActive && deactivatedLong(t.deactivatedAt),
    })),
  })
})

/** A tenant's contract and the end of it, as the pages read them (frontend/src/utils/tenantContract.js). */
function lifecycleOut(t: typeof tenants.$inferSelect, today: string) {
  return {
    contract: { start: t.contractStart, end: t.contractEnd, ...contractStage(t.contractEnd, today) },
    suspension_reason: t.suspensionReason,
    deactivated_at: t.deactivatedAt,
    deletion_due_at: t.deletionDueAt,
    deletion_reason: t.deletionReason,
  }
}

// ── POST / — Create tenant (Platform Superadmin) ──────────────────
router.post(
  '/',
  authMiddleware,
  requirePlatformSuperadmin,
  zValidator('json', z.object({
    name: z.string().min(1).max(100),
    slug: z.string().min(1).max(50).regex(/^[a-z0-9-]+$/, 'Slug must be lowercase kebab-case'),
  })),
  async (c) => {
    const db = getDb(c.env)
    const { name, slug } = c.req.valid('json')

    const [existing] = await db.select().from(tenants).where(eq(tenants.slug, slug)).limit(1)
    if (existing) return c.json({ detail: 'Slug already in use' }, 409)

    const tenantRows = await db.insert(tenants).values({ name, slug }).returning()
    const tenant = tenantRows[0]
    if (!tenant) return c.json({ detail: 'Failed to create tenant' }, 500)
    await audit(db, c, { userId: c.get('user').userId, tenantId: tenant.tenantId, actionType: 'tenant.create', targetEntity: tenant.tenantId, newState: { name, slug } })

    return c.json({
      tenant_id: tenant.tenantId,
      name: tenant.name,
      slug: tenant.slug,
      is_active: tenant.isActive,
      created_at: tenant.createdAt,
    }, 201)
  }
)

// ── GET /:tenantId — Single tenant with counts ────────────────────
// "View tenant settings": the Platform Superadmin sees any tenant, everyone else only their own.
router.get('/:tenantId', authMiddleware, requireAction('settings.view'), requireOwnTenant, async (c) => {
  const db = getDb(c.env)
  const { tenantId } = c.req.param()

  const [tenant] = await db.select().from(tenants).where(and(eq(tenants.tenantId, tenantId), isNull(tenants.deletedAt))).limit(1)
  if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)

  const [userCountRow] = await db
    .select({ value: count() })
    .from(users)
    .where(eq(users.tenantId, tenantId))

  const [assetCountRow] = await db
    .select({ value: count() })
    .from(assets)
    .where(and(eq(assets.tenantId, tenantId), eq(assets.inMyAssets, true)))

  return c.json({
    tenant_id: tenant.tenantId,
    name: tenant.name,
    slug: tenant.slug,
    is_active: tenant.isActive,
    created_at: tenant.createdAt,
    auto_investigate_new_devices: tenant.autoInvestigateNewDevices,
    allow_local_scans: tenant.allowLocalScans,
    discovery_sensor: tenant.discoverySensor,
    weekly_network_scan: tenant.weeklyNetworkScan,
    // how many SNMP v2c communities are set (the values never leave the server)
    snmp_communities: await communityCount(tenant.snmpCommunities, c.env.INTEGRATION_KEY),
    user_count: Number(userCountRow?.value ?? 0),
    asset_count: Number(assetCountRow?.value ?? 0),
    // its contract and what follows from it (the guide on Tenant Management explains the rule)
    ...lifecycleOut(tenant, malaysiaDate()),
  })
})

// ── PATCH /:tenantId — Update tenant ─────────────────────────────
// Platform Superadmin: is_active only. Tenant Superadmin of this tenant: name. The scan policy
// (auto-investigate new devices, allow agents' local scans) needs "Change scan policy", audited.
// Who may change which field: lib/policyChange.ts (tenantPatchRefusal). Everyone who may change
// something here holds "View tenant settings", the route guard.
router.patch(
  '/:tenantId',
  authMiddleware,
  requireAction('settings.view'),
  zValidator('json', z.object({
    name: z.string().min(1).max(100).optional(),
    is_active: z.boolean().optional(),
    auto_investigate_new_devices: z.boolean().optional(),
    allow_local_scans: z.boolean().optional(),
    discovery_sensor: z.boolean().optional(),
    weekly_network_scan: z.boolean().optional(),
    // replaces the list; [] removes them (no SNMP v2c is sent)
    snmp_communities: z.array(z.string().trim().min(1).max(MAX_COMMUNITY_LENGTH)
      .regex(/^[\x21-\x7e]+$/, 'A community is printable characters without spaces'))
      .max(MAX_COMMUNITIES).optional(),
  }).strict()),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId } = c.req.param()
    const user = c.get('user')
    const updates = c.req.valid('json')
    const refused = tenantPatchRefusal(user, tenantId, updates)
    if (refused) {
      const { status, ...body } = refused
      return c.json(body, status)
    }

    const [existing] = await db.select().from(tenants).where(and(eq(tenants.tenantId, tenantId), isNull(tenants.deletedAt))).limit(1)
    if (!existing) return c.json({ detail: 'Tenant not found' }, 404)

    const updateData: Record<string, unknown> = {}
    if (updates.name !== undefined) updateData.name = updates.name
    if (updates.is_active !== undefined && updates.is_active !== existing.isActive) {
      if (updates.is_active) {
        // a contract that has run out keeps it suspended: a later end date reactivates it (PUT /:tenantId/contract)
        const s = contractStage(existing.contractEnd, malaysiaDate())
        if (s.stage === 'suspended' || s.stage === 'deleting') {
          return c.json({ detail: `The contract ended on ${s.end}. Set a later contract end date to reactivate this tenant.` }, 409)
        }
        // reactivated: any deletion asked for is cancelled
        Object.assign(updateData, { isActive: true, suspensionReason: null, deactivatedAt: null, deletionDueAt: null, deletionRequestedBy: null, deletionReason: null })
      } else {
        Object.assign(updateData, { isActive: false, suspensionReason: null, deactivatedAt: new Date() })
      }
    }
    const policy: Record<string, boolean> = {}
    if (updates.auto_investigate_new_devices !== undefined && updates.auto_investigate_new_devices !== existing.autoInvestigateNewDevices) {
      updateData.autoInvestigateNewDevices = policy.auto_investigate_new_devices = updates.auto_investigate_new_devices
    }
    if (updates.allow_local_scans !== undefined && updates.allow_local_scans !== existing.allowLocalScans) {
      updateData.allowLocalScans = policy.allow_local_scans = updates.allow_local_scans
    }
    if (updates.discovery_sensor !== undefined && updates.discovery_sensor !== existing.discoverySensor) {
      updateData.discoverySensor = policy.discovery_sensor = updates.discovery_sensor
    }
    if (updates.weekly_network_scan !== undefined && updates.weekly_network_scan !== existing.weeklyNetworkScan) {
      updateData.weeklyNetworkScan = policy.weekly_network_scan = updates.weekly_network_scan
    }
    const communitiesBefore = await communityCount(existing.snmpCommunities, c.env.INTEGRATION_KEY)
    let communitiesAfter = communitiesBefore
    if (updates.snmp_communities !== undefined) {
      try {
        updateData.snmpCommunities = await sealCommunities(updates.snmp_communities, c.env.INTEGRATION_KEY)
      } catch (err) {
        console.error('SNMP communities could not be sealed:', err)
        return c.json({ detail: 'The communities could not be stored safely (the server has no encryption key).' }, 500)
      }
      communitiesAfter = cleanCommunities(updates.snmp_communities).length
    }
    if (Object.keys(updateData).length === 0) {
      return c.json({
        tenant_id: existing.tenantId, name: existing.name, slug: existing.slug, is_active: existing.isActive,
        auto_investigate_new_devices: existing.autoInvestigateNewDevices, allow_local_scans: existing.allowLocalScans,
        discovery_sensor: existing.discoverySensor, weekly_network_scan: existing.weeklyNetworkScan,
        snmp_communities: communitiesBefore,
      })
    }

    const updatedRows = await db.update(tenants).set(updateData).where(eq(tenants.tenantId, tenantId)).returning()
    const updated = updatedRows[0]
    if (!updated) return c.json({ detail: 'Tenant not found' }, 404)

    if (updateData.isActive !== undefined) {
      await audit(db, c, {
        userId: user.userId, tenantId, actionType: updateData.isActive ? 'tenant.activate' : 'tenant.deactivate', targetEntity: tenantId,
        previousState: { is_active: existing.isActive, deletion_due_at: existing.deletionDueAt },
      })
    }
    if (Object.keys(policy).length) {
      await db.insert(auditLogs).values({
        userId: user.userId, tenantId, actionType: 'tenant.scan_policy', targetEntity: tenantId,
        previousState: { auto_investigate_new_devices: existing.autoInvestigateNewDevices, allow_local_scans: existing.allowLocalScans,
          discovery_sensor: existing.discoverySensor, weekly_network_scan: existing.weeklyNetworkScan },
        newState: policy,
      }).catch(err => console.error('tenant scan policy audit failed:', err))
    }
    if (updates.snmp_communities !== undefined) {
      // the number only, never the values
      await db.insert(auditLogs).values({
        userId: user.userId, tenantId, actionType: 'tenant.snmp_communities', targetEntity: tenantId,
        previousState: { count: communitiesBefore }, newState: { count: communitiesAfter },
      }).catch(err => console.error('tenant SNMP communities audit failed:', err))
    }
    // Discovery switched on or off: the sensors are chosen (or cleared) now, and the agents told
    if (policy.discovery_sensor !== undefined) {
      await refreshSensors(db, c.env, tenantId).catch(err => console.error('discovery refresh failed:', err))
    }

    return c.json({
      tenant_id: updated.tenantId,
      name: updated.name,
      slug: updated.slug,
      is_active: updated.isActive,
      auto_investigate_new_devices: updated.autoInvestigateNewDevices,
      allow_local_scans: updated.allowLocalScans,
      discovery_sensor: updated.discoverySensor,
      weekly_network_scan: updated.weeklyNetworkScan,
      snmp_communities: communitiesAfter,
    })
  }
)

// ── Default agent settings of a tenant (lib/agentPolicy.ts) ────────
// A setting set here applies to every agent of that kind in the tenant that has no override
// of its own; one not set here is the built-in default (DEFAULTS, shown as `builtin`). Each
// kind of agent (computers, network agents, phones) has defaults of its own.
type KindDefaults = Record<string, Partial<Record<PolicyKey, PolicyValue>>>

const defaultsByKind = (stored: unknown): KindDefaults =>
  Object.fromEntries(AGENT_KINDS.map((kind) => [kind, tenantDefaultsFor(stored, kind)]))

function agentPolicyOut(t: typeof tenants.$inferSelect, canEdit: boolean) {
  const defaults = defaultsByKind(t.agentPolicy)
  return {
    tenant_id: t.tenantId,
    kinds: AGENT_KINDS.map((kind) => ({
      kind,
      settings: kindKeys(kind).map((key) => ({
        key, value: defaults[kind]![key] ?? null, builtin: DEFAULTS[key], spec: POLICY_SPECS[key],
      })),
    })),
    role_settings: ROLE_KEYS,
    can_edit: canEdit,
  }
}

router.get('/:tenantId/agent-policy', authMiddleware, requireAction('settings.view', 'agent.view'), requireOwnTenant, async (c) => {
  const db = getDb(c.env)
  const user = c.get('user')
  const [tenant] = await db.select().from(tenants).where(eq(tenants.tenantId, c.req.param('tenantId'))).limit(1)
  if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
  return c.json(agentPolicyOut(tenant, hasAction(user, 'settings.agent_defaults.edit')))
})

// {settings: {kind: {setting: value | null}}}: null = no tenant default (each agent's own).
router.patch(
  '/:tenantId/agent-policy',
  authMiddleware,
  requireAction('settings.agent_defaults.edit'),
  requireOwnTenant,
  zValidator('json', z.object({ settings: z.record(z.string(), z.record(z.string(), z.unknown())) })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { tenantId } = c.req.param()
    const [tenant] = await db.select().from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)

    const changes = c.req.valid('json').settings
    for (const key of defaultsChangeActions(changes)) {
      const decision = decide(user, key)
      if (!decision.ok) return c.json({ detail: refusalMessage(decision.reason, key), missing_action: key }, 403)
    }
    const policy = defaultsByKind(tenant.agentPolicy)
    const errors: string[] = []
    for (const [kind, change] of Object.entries(changes)) {
      if (!AGENT_KINDS.includes(kind)) { errors.push(`${kind}: not a kind of agent`); continue }
      const applied = applyChange(policy[kind], change, kindKeys(kind))
      policy[kind] = applied.policy
      errors.push(...applied.errors.map((e) => `${kind} ${e}`))
    }
    if (errors.length) return c.json({ detail: errors.join('; ') }, 400)
    const targetErrors = await networkTargetErrors(db, tenantId, changes.network ?? {})
    if (targetErrors.length) return c.json({ detail: targetErrors.join('; ') }, 400)

    const [updated] = await db.update(tenants)
      .set({ agentPolicy: policy })
      .where(eq(tenants.tenantId, tenantId)).returning()
    if (!updated) return c.json({ detail: 'Tenant not found' }, 404)
    await db.insert(auditLogs).values({
      userId: user.userId, tenantId, actionType: 'tenant.agent_policy', targetEntity: tenantId,
      previousState: { agent_policy: tenant.agentPolicy },
      newState: { agent_policy: policy },
    }).catch(err => console.error('tenant agent policy audit failed:', err))
    return c.json(agentPolicyOut(updated, true))
  }
)

// ── Fix-time targets (lib/alertRank.ts) ──────────────────────────
// How long each kind of alert may stay open: the defaults, the tenant's own values (hours), and
// what is in force. Shown on the Alerts page's Alert rules, so anyone who may view alerts (or the
// tenant's settings) sees them; the tenant's Tenant Superadmin changes them (the platform superadmin only reads).
function slaPolicyOut(stored: unknown, canEdit: boolean, lastChanged: { by: string | null; at: Date } | null = null) {
  return { defaults: SLA_DEFAULTS, overrides: cleanSlaPolicy(stored), effective: slaPolicy(stored), can_edit: canEdit,
    min_hours: SLA_MIN_HOURS, max_hours: SLA_MAX_HOURS, last_changed: lastChanged }
}

/** The SLA policy's version line: who changed it last and when (audit log tenant.sla_policy), null when never. */
async function slaLastChanged(db: ReturnType<typeof getDb>, tenantId: string) {
  const [row] = await db.select({ by: sql<string | null>`COALESCE(${users.username}, ${auditLogs.actorUsername})`, at: auditLogs.timestamp })
    .from(auditLogs).leftJoin(users, eq(auditLogs.userId, users.userId))
    .where(and(eq(auditLogs.tenantId, tenantId), eq(auditLogs.actionType, 'tenant.sla_policy')))
    .orderBy(descPg(auditLogs.timestamp)).limit(1)
  return row ? { by: row.by, at: row.at } : null
}

router.get('/:tenantId/sla-policy', authMiddleware, requireAction('alert.view', 'settings.view'), requireOwnTenant, async (c) => {
  const db = getDb(c.env)
  const tenantId = c.req.param('tenantId')
  const [[tenant], lastChanged] = await Promise.all([
    db.select({ slaPolicy: tenants.slaPolicy }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1),
    slaLastChanged(db, tenantId),
  ])
  if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
  return c.json(slaPolicyOut(tenant.slaPolicy, c.get('user').role === 'tenant_superadmin', lastChanged))
})

// {targets: {key: hours | null}}: null goes back to the default
router.put(
  '/:tenantId/sla-policy',
  authMiddleware,
  requireTenantSuperadmin,
  requireOwnTenant,
  zValidator('json', z.object({ targets: z.record(z.string(), z.number().int().nullable()) })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { tenantId } = c.req.param()
    const [tenant] = await db.select({ slaPolicy: tenants.slaPolicy }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)

    const next: Record<string, number> = { ...cleanSlaPolicy(tenant.slaPolicy) }
    const errors: string[] = []
    for (const [key, hours] of Object.entries(c.req.valid('json').targets)) {
      if (!(SLA_KEYS as readonly string[]).includes(key)) { errors.push(`${key}: not an SLA target`); continue }
      if (hours === null || hours === SLA_DEFAULTS[key as SlaKey]) { delete next[key]; continue }
      if (hours < SLA_MIN_HOURS || hours > SLA_MAX_HOURS) { errors.push(`${key}: must be between 1 hour and 365 days`); continue }
      next[key] = hours
    }
    if (errors.length) return c.json({ detail: errors.join('; ') }, 400)

    await db.update(tenants).set({ slaPolicy: next }).where(eq(tenants.tenantId, tenantId))
    await audit(db, c, {
      userId: user.userId, tenantId, actionType: 'tenant.sla_policy', targetEntity: tenantId,
      previousState: { sla_policy: cleanSlaPolicy(tenant.slaPolicy) }, newState: { sla_policy: next },
    })
    return c.json(slaPolicyOut(next, true, { by: user.username ?? null, at: new Date() }))
  }
)

// ── Security-baseline target (lib/baseline.ts): the % of checks a computer must pass ──
const baselineTargetOut = (target: number, canEdit: boolean) =>
  ({ target, default: DEFAULT_TARGET, min: BASELINE_TARGET_MIN, max: 100, can_edit: canEdit })
const BASELINE_TARGET_MIN = 50

router.get('/:tenantId/security-baseline', authMiddleware, requireAction('alert.view', 'settings.view'), requireOwnTenant, async (c) => {
  const db = getDb(c.env)
  const [tenant] = await db.select({ target: tenants.securityBaselineTarget }).from(tenants).where(eq(tenants.tenantId, c.req.param('tenantId'))).limit(1)
  if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
  return c.json(baselineTargetOut(tenant.target, c.get('user').role === 'tenant_superadmin'))
})

// {target: % | null}: null goes back to the default. Every computer's alert follows the new target at once.
router.put(
  '/:tenantId/security-baseline',
  authMiddleware,
  requireTenantSuperadmin,
  requireOwnTenant,
  zValidator('json', z.object({ target: z.number().int().min(BASELINE_TARGET_MIN).max(100).nullable() })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { tenantId } = c.req.param()
    const [tenant] = await db.select({ target: tenants.securityBaselineTarget }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
    const target = c.req.valid('json').target ?? DEFAULT_TARGET
    await db.update(tenants).set({ securityBaselineTarget: target }).where(eq(tenants.tenantId, tenantId))
    await audit(db, c, {
      userId: user.userId, tenantId, actionType: 'tenant.security_baseline_target', targetEntity: tenantId,
      previousState: { target: tenant.target }, newState: { target },
    })
    const alerts = await syncBaselineAlerts(db, tenantId)
    return c.json({ ...baselineTargetOut(target, true), alerts_change: alerts })
  }
)

// ── The language of the reports made automatically (Weekly on Monday, Monthly on the 1st): lib/language.ts ──
router.get('/:tenantId/report-language', authMiddleware, requireAction('report.view'), requireOwnTenant, async (c) => {
  const db = getDb(c.env)
  const [tenant] = await db.select({ language: tenants.reportLanguage }).from(tenants).where(eq(tenants.tenantId, c.req.param('tenantId'))).limit(1)
  if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
  return c.json({ language: langOf(tenant.language), can_edit: c.get('user').role === 'tenant_superadmin' })
})

router.put(
  '/:tenantId/report-language',
  authMiddleware,
  requireTenantSuperadmin,
  requireOwnTenant,
  zValidator('json', z.object({ language: z.enum(LANGUAGES) })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { tenantId } = c.req.param()
    const [tenant] = await db.select({ language: tenants.reportLanguage }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
    const { language } = c.req.valid('json')
    await db.update(tenants).set({ reportLanguage: language }).where(eq(tenants.tenantId, tenantId))
    await audit(db, c, { userId: user.userId, tenantId, actionType: 'tenant.report_language', targetEntity: tenantId,
      previousState: { language: tenant.language }, newState: { language } })
    return c.json({ language, can_edit: true })
  }
)

// ── Solve switch: whether the MCP fix tools may act for this tenant (lib/solveSwitch.ts). Off by default. ──
// Same action as the scan policy; the Platform Superadmin is read-only, so it is refused there. Turning it off
// cancels the tenant's open MCP fix runs (and deletes their signed grants), writes the audit row and flips the
// column in one batch. A repeat of the current value changes nothing and writes nothing.
router.put(
  '/:tenantId/solve',
  authMiddleware,
  requireAction('settings.scan_policy.edit'),
  zValidator('json', z.object({ enabled: z.boolean() }).strict()),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { tenantId } = c.req.param()
    const { enabled } = c.req.valid('json')
    // Another tenant's admin must not learn whether the tenant exists.
    if (user.tenantId !== tenantId) return c.json({ detail: 'Tenant not found' }, 404)
    const [tenant] = await db.select({ on: tenants.solveEnabled }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
    if (tenant.on === enabled) return c.json({ solve_enabled: enabled })

    const at = new Date().toISOString()
    const was = enabled ? 0 : 1
    // every open status of a fix run, the reboot wait included (lib/solveRuns.ts REPORTABLE)
    const open = sql`status IN ${jsonList(SOLVE_OPEN)}`
    await db.batch([
      ...(enabled ? [] : [
        // the signed grants of those runs go first, while the runs are still open
        rawStatement(db, sql`
          DELETE FROM solve_grants
          WHERE run_id IN (SELECT run_id FROM playbook_runs WHERE tenant_id = ${tenantId} AND playbook_id = 'mcp-fix' AND ${open})
            AND EXISTS (SELECT 1 FROM tenants WHERE tenant_id = ${tenantId} AND solve_enabled = ${was})`),
        rawStatement(db, sql`
          UPDATE playbook_run_steps SET status = 'skipped', updated_at = ${at}
          WHERE status IN ('pending', 'waiting', 'running', 'awaiting_approval')
            AND run_id IN (SELECT run_id FROM playbook_runs WHERE tenant_id = ${tenantId} AND playbook_id = 'mcp-fix' AND ${open})
            AND EXISTS (SELECT 1 FROM tenants WHERE tenant_id = ${tenantId} AND solve_enabled = ${was})`),
        rawStatement(db, sql`
          UPDATE playbook_runs SET status = 'cancelled', completed_at = ${at}, updated_at = ${at}
          WHERE tenant_id = ${tenantId} AND playbook_id = 'mcp-fix' AND ${open}
            AND EXISTS (SELECT 1 FROM tenants WHERE tenant_id = ${tenantId} AND solve_enabled = ${was})`),
      ]),
      rawStatement(db, sql`
        INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
        SELECT ${user.userId}, ${tenantId}, 'tenant.solve_enabled.set', ${tenantId}, ${JSON.stringify({ enabled: !enabled })}, ${JSON.stringify({ enabled })}
        WHERE EXISTS (SELECT 1 FROM tenants WHERE tenant_id = ${tenantId} AND solve_enabled = ${was})`),
      rawStatement(db, sql`UPDATE tenants SET solve_enabled = ${enabled ? 1 : 0} WHERE tenant_id = ${tenantId} AND solve_enabled = ${was}`),
    ] as unknown as Parameters<typeof db.batch>[0])
    return c.json({ solve_enabled: enabled })
  }
)

// ── Alerts from other tenants' shared threat-intel events (services/threatIntel.ts eventAlertsSql) ──
// The tenant's default for every event another tenant shares with all tenants (off: read-only
// context). A choice made for one event (PUT /cti/events/:id/alerts) overrides it. The tenant's
// Tenant Superadmin changes it; the list of events shows it (GET /cti/events).
router.put(
  '/:tenantId/shared-event-alerts',
  authMiddleware,
  requireTenantSuperadmin,
  requireOwnTenant,
  zValidator('json', z.object({ alerts: z.boolean() })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { tenantId } = c.req.param()
    const { alerts } = c.req.valid('json')
    const [tenant] = await db.select({ alerts: tenants.sharedEventAlerts }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
    if (tenant.alerts === alerts) return c.json({ shared_event_alerts: alerts, alerts_updated: 0, alerts_change: null })

    await db.update(tenants).set({ sharedEventAlerts: alerts }).where(eq(tenants.tenantId, tenantId))
    await audit(db, c, {
      userId: user.userId, tenantId, actionType: 'tenant.shared_event_alerts', targetEntity: tenantId,
      previousState: { shared_event_alerts: tenant.alerts }, newState: { shared_event_alerts: alerts },
    })
    const change = await refreshIntelAlerts(db, { tenantId })
    return c.json({ shared_event_alerts: alerts, alerts_updated: change.total, alerts_change: change })
  }
)

// ── SBOM alerts for packages with no fix yet (lib/packageAlerts.ts) ──
// Off (the default): such a package is a finding without an alert until a fix ships, a CVE in it
// is exploited (KEV) or threat intel names it. On: every vulnerable package raises an alert, as
// before 21 Dec 2026. Changing it re-plans the tenant's SBOM alerts at once.
router.put(
  '/:tenantId/no-fix-alerts',
  authMiddleware,
  requireTenantSuperadmin,
  requireOwnTenant,
  zValidator('json', z.object({ alerts: z.boolean() })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { tenantId } = c.req.param()
    const { alerts } = c.req.valid('json')
    const [tenant] = await db.select({ alerts: tenants.noFixAlerts }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)
    if (tenant.alerts === alerts) return c.json({ no_fix_alerts: alerts, alerts_changed: 0 })

    await db.update(tenants).set({ noFixAlerts: alerts }).where(eq(tenants.tenantId, tenantId))
    await audit(db, c, {
      userId: user.userId, tenantId, actionType: 'tenant.no_fix_alerts', targetEntity: tenantId,
      previousState: { no_fix_alerts: tenant.alerts }, newState: { no_fix_alerts: alerts },
    })
    const assetIds = (await rows<{ asset_id: string }>(db, sql`
      SELECT DISTINCT f.asset_id FROM cve_findings f JOIN assets a ON a.asset_id = f.asset_id
      WHERE a.tenant_id = ${tenantId} AND f.fixed_at IS NULL`)).map((r) => r.asset_id)
    const changed = await replanAssets(db, assetIds)
    return c.json({ no_fix_alerts: alerts, alerts_changed: changed })
  }
)

// ── DELETE /:tenantId — Deactivate tenant (Platform Superadmin) ───
router.delete('/:tenantId', authMiddleware, requirePlatformSuperadmin, async (c) => {
  const db = getDb(c.env)
  const { tenantId } = c.req.param()

  const [existing] = await db.select().from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  if (!existing) return c.json({ detail: 'Tenant not found' }, 404)

  if (existing.isActive) await db.update(tenants).set({ isActive: false, suspensionReason: null, deactivatedAt: new Date() }).where(eq(tenants.tenantId, tenantId))
  await audit(db, c, { userId: c.get('user').userId, tenantId, actionType: 'tenant.deactivate', targetEntity: tenantId, previousState: { is_active: existing.isActive } })

  return c.json({ ok: true })
})

// ── POST /:tenantId/deletion — Ask for a deactivated tenant's deletion (Platform Superadmin) ──
// Confirmed with the tenant's name typed exactly, the caller's password and MFA code, and a reason. It falls due 30
// days later (frontend/src/utils/tenantContract.js) and the night after, its data is removed (services/
// tenantLifecycle.ts purgeTenant). Until then it can be cancelled, and reactivating cancels it. A deletion the
// contract rule planned can be brought forward this way.
router.post(
  '/:tenantId/deletion',
  authMiddleware,
  requirePlatformSuperadmin,
  zValidator('json', z.object({
    confirm_name: z.string().max(200), password: z.string().optional(), code: z.string().optional(), reason: z.string().max(500),
  })),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId } = c.req.param()
    const body = c.req.valid('json')
    const [t] = await db.select().from(tenants).where(and(eq(tenants.tenantId, tenantId), isNull(tenants.deletedAt))).limit(1)
    if (!t) return c.json({ detail: 'Tenant not found' }, 404)
    if (t.isActive) return c.json({ detail: 'Deactivate the tenant first.' }, 409)
    const due = deletionWaitEnds()
    if (t.deletionDueAt && !(t.deletionRequestedBy === BY_CONTRACT && t.deletionDueAt > due)) {
      return c.json({ detail: 'Its deletion is already planned.' }, 409)
    }
    if (body.confirm_name !== t.name) return c.json({ detail: 'Type the tenant\'s name exactly as shown to confirm.' }, 400)
    const reason = body.reason.trim()
    if (!reason) return c.json({ detail: 'Give a reason for the deletion.' }, 400)
    const [me] = await db.select().from(users).where(eq(users.userId, c.get('user').userId)).limit(1)
    if (!me) return c.json({ detail: 'User not found' }, 404)
    const refused = await stepUp(c, db, me, { password: body.password, code: body.code })
    if (refused) return refused

    await db.update(tenants).set({ deletionDueAt: due, deletionRequestedBy: me.userId, deletionReason: reason }).where(eq(tenants.tenantId, tenantId))
    await audit(db, c, { userId: me.userId, tenantId, actionType: 'tenant.deletion_requested', targetEntity: tenantId, newState: { due: due.toISOString(), reason } })
    return c.json({ deletion_due_at: due })
  },
)

// ── DELETE /:tenantId/deletion — Cancel a planned deletion (Platform Superadmin) ──
// One the contract rule planned is cancelled by a later contract end date instead (PUT /:tenantId/contract).
router.delete('/:tenantId/deletion', authMiddleware, requirePlatformSuperadmin, async (c) => {
  const db = getDb(c.env)
  const { tenantId } = c.req.param()
  const [t] = await db.select().from(tenants).where(and(eq(tenants.tenantId, tenantId), isNull(tenants.deletedAt))).limit(1)
  if (!t) return c.json({ detail: 'Tenant not found' }, 404)
  if (!t.deletionDueAt) return c.json({ detail: 'No deletion is planned.' }, 409)
  if (t.deletionRequestedBy === BY_CONTRACT) return c.json({ detail: 'The contract rule planned this deletion: set a later contract end date to cancel it.' }, 409)
  await db.update(tenants).set({ deletionDueAt: null, deletionRequestedBy: null, deletionReason: null }).where(eq(tenants.tenantId, tenantId))
  await audit(db, c, { userId: c.get('user').userId, tenantId, actionType: 'tenant.deletion_cancelled', targetEntity: tenantId, previousState: { due: t.deletionDueAt, reason: t.deletionReason } })
  return c.json({ ok: true })
})

// ── PUT /:tenantId/contract — The contract's first and last day (Platform Superadmin) ──
// Malaysia dates, YYYY-MM-DD, or null (no end date: nothing happens by itself). A date that puts the tenant back
// inside its contract or grace undoes what the contract rule did: its suspension and its planned deletion. A
// deactivation or a deletion the platform superadmin asked for stays.
router.put(
  '/:tenantId/contract',
  authMiddleware,
  requirePlatformSuperadmin,
  zValidator('json', z.object({ contract_start: z.string().nullable(), contract_end: z.string().nullable() }).strict()),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId } = c.req.param()
    const { contract_start: start, contract_end: end } = c.req.valid('json')
    if ((start !== null && !isContractDate(start)) || (end !== null && !isContractDate(end))) return c.json({ detail: 'Dates are written YYYY-MM-DD.' }, 400)
    if (start && end && end < start) return c.json({ detail: 'The last day comes after the first.' }, 400)
    const [t] = await db.select().from(tenants).where(and(eq(tenants.tenantId, tenantId), isNull(tenants.deletedAt))).limit(1)
    if (!t) return c.json({ detail: 'Tenant not found' }, 404)

    const set: Partial<typeof tenants.$inferInsert> = { contractStart: start, contractEnd: end }
    const s = contractStage(end, malaysiaDate())
    const running = s.stage !== 'suspended' && s.stage !== 'deleting'
    if (running && t.suspensionReason === BY_CONTRACT) Object.assign(set, { isActive: true, suspensionReason: null, deactivatedAt: null })
    if (running && t.deletionRequestedBy === BY_CONTRACT) Object.assign(set, { deletionDueAt: null, deletionRequestedBy: null, deletionReason: null })
    const [u] = await db.update(tenants).set(set).where(eq(tenants.tenantId, tenantId)).returning()
    await audit(db, c, {
      userId: c.get('user').userId, tenantId, actionType: 'tenant.contract', targetEntity: tenantId,
      previousState: { start: t.contractStart, end: t.contractEnd }, newState: { start, end, reactivated: set.isActive === true, deletion_cancelled: set.deletionDueAt === null },
    })
    return c.json({ contract_start: u!.contractStart, contract_end: u!.contractEnd, is_active: u!.isActive, ...lifecycleOut(u!, malaysiaDate()) })
  },
)

// ── GET /:tenantId/users — List users in tenant ───────────────────
// The tenant's own Tenant Superadmin; the Platform Superadmin reads any tenant's list ("View tenant
// settings" is a read action it holds). Each row has the account's role and granted actions.
router.get(
  '/:tenantId/users',
  authMiddleware,
  (c, next) => (c.get('user').role === 'superadmin' ? requireAction('settings.view') : requireTenantSuperadmin)(c, next),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId } = c.req.param()

    const [tenant] = await db.select().from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)

    const rows = await db.select({
      userId: users.userId,
      username: users.username,
      email: users.email,
      role: users.role,
      actions: users.actions,
      isActive: users.isActive,
      scheduledDeactivationAt: users.scheduledDeactivationAt,
      createdAt: users.createdAt,
      lastLogin: users.lastLogin,
    }).from(users).where(eq(users.tenantId, tenantId))

    // A legacy role reads as a tenant user with its converted actions (lib/accountRows.ts).
    return c.json({ users: rows.map(tenantUserItem) })
  }
)

// ── POST /:tenantId/users — Assign existing user to tenant ────────
// The Tenant Superadmin of this tenant, and only accounts without a tenant (lib/userAdmin.ts).
// The account joins as a tenant user with no actions. Accepts user_id (UUID) or username for lookup.
router.post(
  '/:tenantId/users',
  authMiddleware,
  requireTenantSuperadmin,
  zValidator('json', z.object({
    user_id:  z.string().uuid().optional(),
    username: z.string().min(1).optional(),
  }).refine(d => d.user_id || d.username, { message: 'Either user_id or username is required' })),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId } = c.req.param()
    const { user_id, username } = c.req.valid('json')
    const caller = c.get('user')
    const what = user_id ? 'ID' : 'username'

    const [tenant] = await db.select().from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)

    const [user] = await db.select().from(users)
      .where(user_id ? eq(users.userId, user_id) : eq(users.username, username!)).limit(1)
    if (!user) return c.json({ detail: `No user available with that ${what}` }, 404)
    const refusal = addRefusal(caller, { ...user, role: roleOf(user) }, tenantId)
    if (refusal) {
      const { detail, status } = refusalDetail(refusal, false, what)
      return c.json({ detail }, status)
    }
    // Adding again would wipe the actions already granted; those change through PUT .../actions.
    if (user.tenantId === tenantId) return c.json({ detail: 'This user is already in this tenant.' }, 409)

    await db.update(users).set({ tenantId, role: 'tenant_user', actions: [] }).where(eq(users.userId, user.userId))
    await audit(db, c, {
      userId: caller.userId, tenantId, actionType: 'user.assign', targetEntity: user.userId,
      previousState: { tenant_id: user.tenantId, role: user.role, actions: user.actions },
      newState: { tenant_id: tenantId, role: 'tenant_user', actions: [] },
    })
    // The assign also took away any actions the user had: record that as an actions change too
    const had = (user.actions as string[] | null) ?? []
    if (had.length) await auditActions(db, c, caller.userId, tenantId, user.userId, had, [])

    return c.json({ ok: true, user_id: user.userId, username: user.username, tenant_id: tenantId, role: 'tenant_user', actions: [] })
  }
)

// ── POST /:tenantId/users/invite — Create or assign user by email, or create one with a starting password ──
// The Tenant Superadmin of this tenant invites tenant users, with the actions to grant (closed over
// their requirements). Until the provisioning flow exists (spec, section 5), the Platform Superadmin
// may only invite a tenant's first Tenant Superadmin: as_tenant_superadmin, into a tenant that has none.
// Without an email, `username` and `password` create a new account with that starting password; its owner
// must choose their own at first sign-in and may connect Google later (POST /auth/google/connect).
router.post(
  '/:tenantId/users/invite',
  authMiddleware,
  (c, next) => (c.get('user').role === 'superadmin' ? requirePlatformSuperadmin : requireTenantSuperadmin)(c, next),
  zValidator('json', z.object({
    email: z.string().optional(),
    username: z.string().optional(),
    password: z.string().optional(),
    actions: z.array(z.string()).optional(),
    as_tenant_superadmin: z.boolean().optional(),
  })),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId } = c.req.param()
    const body = c.req.valid('json')
    const { actions: requested, as_tenant_superadmin } = body
    const creds = inviteCredentials(body)
    if (!creds.ok) return c.json({ detail: creds.detail }, 400)
    const { email, username } = creds
    const startingHash = creds.password ? await hashPassword(creds.password) : undefined
    const caller = c.get('user')
    const byPlatform = caller.role === 'superadmin'

    let role: 'tenant_superadmin' | 'tenant_user'
    let actions: string[] = []   // stays empty for a Tenant Superadmin, which holds every action
    if (byPlatform) {
      if (!as_tenant_superadmin) {
        return c.json({ detail: "The Platform Superadmin can only invite a tenant's first Tenant Superadmin." }, 403)
      }
      if (requested?.length) return c.json({ detail: 'A Tenant Superadmin holds every action; send no actions.' }, 400)
      role = 'tenant_superadmin'
    } else {
      if (as_tenant_superadmin) return c.json({ detail: OWNERSHIP_ONLY }, 403)
      const parsed = parseActionList(requested ?? [])
      if (!parsed.ok) return c.json({ detail: `Unknown actions: ${parsed.unknown.join(', ')}` }, 400)
      role = 'tenant_user'
      actions = parsed.actions
    }

    if (role === 'tenant_superadmin') {
      // The shared owner-invite path (services/ownerInvite.ts), also used by the platform restore.
      const plan = await planOwnerInvite(db, caller, tenantId, email, username, false)
      if (!plan.ok) return c.json({ detail: plan.error.detail }, plan.error.status)
      if (plan.existing && isDeactivated(plan.existing)) {
        return c.json({ detail: 'That account is deactivated. Choose an active account or a new email.' }, 409)
      }
      try {
        const [added] = await ownerInviteStatement(db, plan, tenantId, email, undefined, startingHash)
        if (!added) return c.json(ALREADY_OWNED, 409)
        await auditOwnerInvite(db, c, caller, tenantId, plan, added, email)
        return c.json({
          ok: true, user_id: added.userId, username: added.username, email: added.email,
          role, actions, action: plan.existing ? 'assigned' : 'created',
        }, plan.existing ? 200 : 201)
      } catch (err) {
        // Two invitations at once: the unique index (one tenant superadmin per tenant) refuses the second.
        if (isOwnerIndexViolation(err) || isNotNullViolation(err)) {
          return c.json(ALREADY_OWNED, 409)
        }
        if (isUniqueViolation(err)) return c.json(USERNAME_TAKEN, 409)
        throw err
      }
    }

    const [tenant] = await db.select().from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
    if (!tenant) return c.json({ detail: 'Tenant not found' }, 404)

    try {
      const [existing] = email === null ? [] : await db.select().from(users).where(eq(users.email, email)).limit(1)
      if (existing) {
        const refusal = addRefusal(caller, { ...existing, role: roleOf(existing) }, tenantId)
        if (refusal) {
          // Not a 404 here (an unknown email creates an account): the same answer for every refusal.
          return c.json({ detail: byPlatform ? refusalDetail(refusal, true, 'email').detail
            : 'This email cannot be invited to your tenant. Ask the platform administrator.' }, 403)
        }
        // Inviting again would wipe the actions already granted; those change through PUT .../actions.
        if (!byPlatform && existing.tenantId === tenantId) return c.json({ detail: 'This user is already in this tenant.' }, 409)
        await db.update(users).set({ tenantId, role, actions }).where(eq(users.userId, existing.userId))
        await audit(db, c, {
          userId: caller.userId, tenantId, actionType: 'user.assign', targetEntity: existing.userId,
          previousState: { tenant_id: existing.tenantId, role: existing.role, actions: existing.actions },
          newState: { tenant_id: tenantId, by: 'email', role, actions },
        })
        if (actions.length) await auditActions(db, c, caller.userId, tenantId, existing.userId, normalizeAccount(existing.role, existing.actions).actions, actions)
        return c.json({
          ok: true,
          user_id: existing.userId,
          username: existing.username,
          email: existing.email,
          role,
          actions,
          action: 'assigned',
        })
      }

      const uname = username ?? usernameFor(email ?? '')
      const inserted = await db.insert(users).values({
        username: uname,
        email,
        // A starting password must be replaced at first sign-in (lib/sessionGate.ts).
        passwordHash: startingHash ?? NO_PASSWORD_HASH,
        passwordChangeRequired: !!startingHash,
        role,
        actions,
        tenantId,
      }).returning()

      const newUser = inserted[0]
      if (!newUser) return c.json({ detail: 'Failed to create user' }, 500)
      await audit(db, c, {
        userId: caller.userId, tenantId, actionType: 'user.invite', targetEntity: newUser.userId,
        newState: { email, username: newUser.username, role: newUser.role, actions: newUser.actions, starting_password: !!startingHash },
      })
      if (actions.length) await auditActions(db, c, caller.userId, tenantId, newUser.userId, [], actions)

      return c.json({
        ok: true,
        user_id: newUser.userId,
        username: newUser.username,
        email: newUser.email,
        role,
        actions,
        action: 'created',
      }, 201)
    } catch (err) {
      if (isUniqueViolation(err)) return c.json(USERNAME_TAKEN, 409)
      throw err
    }
  }
)

// ── PUT /:tenantId/users/:userId/actions — Set a tenant user's actions ──
// The Tenant Superadmin of this tenant. The list replaces the user's actions; each action's
// requirements are added (added_requirements says which). Effective on the user's next request.
router.put(
  '/:tenantId/users/:userId/actions',
  authMiddleware,
  requireTenantSuperadmin,
  zValidator('json', z.object({ actions: z.array(z.string()) })),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId, userId } = c.req.param()
    const requested = c.req.valid('json').actions
    const caller = c.get('user')

    const parsed = parseActionList(requested)
    if (!parsed.ok) return c.json({ detail: `Unknown actions: ${parsed.unknown.join(', ')}` }, 400)

    if (!z.string().uuid().safeParse(userId).success) return c.json({ detail: 'User not found in this tenant' }, 404)
    const [target] = await db.select().from(users)
      .where(and(eq(users.userId, userId), eq(users.tenantId, tenantId))).limit(1)
    const plan = target ? planActionsUpdate(target, parsed.actions) : null
    if (!plan) return c.json({ detail: 'User not found in this tenant' }, 404)

    const next = plan.set.actions
    await db.update(users).set(plan.set).where(eq(users.userId, userId))
    await auditActions(db, c, caller.userId, tenantId, userId, plan.previous, next)

    return c.json({ actions: next, added_requirements: next.filter((k) => !requested.includes(k)) })
  }
)

// ── PATCH /:tenantId/users/:userId/deactivate — Deactivate user ───
// The Tenant Superadmin of this tenant, for tenant users. The Tenant Superadmin's own account
// changes only through an ownership transfer (spec, section 6).
router.patch(
  '/:tenantId/users/:userId/deactivate',
  authMiddleware,
  requireTenantSuperadmin,
  zValidator('json', z.object({
    is_active: z.boolean(),
  })),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId, userId } = c.req.param()
    const { is_active } = c.req.valid('json')
    if (!z.string().uuid().safeParse(userId).success) return c.json({ detail: 'User not found in this tenant' }, 404)

    const [target] = await db
      .select()
      .from(users)
      .where(and(eq(users.userId, userId), eq(users.tenantId, tenantId)))
      .limit(1)

    if (!target) return c.json({ detail: 'User not found in this tenant' }, 404)

    const caller = c.get('user')
    const targetRole = roleOf(target)
    if (targetRole === 'superadmin') return c.json({ detail: 'The platform superadmin cannot be deactivated here' }, 403)
    if (target.userId === caller.userId || targetRole === 'tenant_superadmin') return c.json({ detail: OWNERSHIP_ONLY }, 403)

    const [changed] = await db.update(users).set({ isActive: is_active, scheduledDeactivationAt: null }).where(and(
      eq(users.userId, userId), eq(users.tenantId, tenantId), eq(users.role, 'tenant_user'), stillOwner(caller.userId, tenantId),
    )).returning({ userId: users.userId })
    if (!changed) return c.json({ detail: ACCOUNT_CHANGED }, 409)
    await audit(db, c, {
      userId: caller.userId, tenantId, actionType: is_active ? 'user.activate' : 'user.deactivate', targetEntity: userId,
      previousState: { is_active: target.isActive },
    })

    return c.json({ ok: true, user_id: userId, is_active })
  }
)

// ── POST /:tenantId/users/:userId/mfa-reset — Reset a user's MFA ───
// The Tenant Superadmin of this tenant, for tenant users. Step-up: their password and current MFA
// code. MFA turns off and the secret goes with it, in one write; the user's open sessions end and
// the user sets MFA up again at the next sign-in. Confirm the request in person or by phone first.
router.post(
  '/:tenantId/users/:userId/mfa-reset',
  authMiddleware,
  requireTenantSuperadmin,
  zValidator('json', z.object({ password: z.string().optional(), code: z.string().optional() })),
  async (c) => {
    try {
      const db = getDb(c.env)
      const { tenantId, userId } = c.req.param()
      const { password, code } = c.req.valid('json')
      if (!z.string().uuid().safeParse(userId).success) return c.json({ detail: 'User not found in this tenant' }, 404)

      const caller = c.get('user')
      const [target] = await db.select().from(users)
        .where(and(eq(users.userId, userId), eq(users.tenantId, tenantId))).limit(1)
      if (!target || resetTarget(target, caller.userId, tenantId) === 'refused') {
        return c.json({ detail: 'User not found in this tenant' }, 404)
      }

      const [me] = await db.select().from(users).where(eq(users.userId, caller.userId)).limit(1)
      if (!me) return c.json({ detail: 'User not found' }, 404)
      const refused = await stepUp(c, db, me, { password, code })
      if (refused) return refused

      // One atomic db.batch: MFA off and the secret gone together.
      await db.batch([...mfaClearStatements(db, userId)])
      await audit(db, c, {
        userId: caller.userId, tenantId, actionType: 'user.mfa_reset', targetEntity: userId,
        previousState: { mfa_enabled: target.mfaEnabled },
      })
      await sendMail(c.env, {
        to: target.email, subject: 'Your MFA was reset',
        text: `Your MFA was reset by ${me.username} on ${new Date().toISOString().slice(0, 10)}. If you did not ask for this, contact them immediately.`,
        ms: MAIL_MS.mfaReset(me.username, new Date().toISOString().slice(0, 10)),
      })
      return c.json({ ok: true })
    } catch (err) {
      console.error('mfa-reset error:', err)
      return c.json({ detail: 'Failed to reset MFA' }, 500)
    }
  }
)

// ── DELETE /:tenantId/users/:userId — Delete a user ────────────────
// The Tenant Superadmin of this tenant, for tenant users. Step-up: their password and current MFA
// code, plus the target's username typed exactly. The audit entry is written after the delete succeeds; audit rows of the
// user stay (user_id becomes NULL, actor_username keeps the username). A foreign key that refuses the delete
// (ownership history) gives 409.
const OWNERSHIP_HISTORY = "This account is part of the tenant's ownership history and cannot be deleted. Deactivate it instead."
router.delete(
  '/:tenantId/users/:userId',
  authMiddleware,
  requireTenantSuperadmin,
  zValidator('json', z.object({ password: z.string().optional(), code: z.string().optional(), confirm_username: z.string() })),
  async (c) => {
    try {
      const db = getDb(c.env)
      const { tenantId, userId } = c.req.param()
      const { password, code, confirm_username } = c.req.valid('json')
      if (!z.string().uuid().safeParse(userId).success) return c.json({ detail: 'User not found in this tenant' }, 404)

      const caller = c.get('user')
      const [target] = await db.select().from(users)
        .where(and(eq(users.userId, userId), eq(users.tenantId, tenantId))).limit(1)
      if (!target || deleteTarget(caller, target, tenantId) === 'refused') {
        return c.json({ detail: 'User not found in this tenant' }, 404)
      }
      if (!confirmMatches(confirm_username, target.username)) {
        return c.json({ detail: 'Type the username exactly to confirm.' }, 400)
      }

      const [me] = await db.select().from(users).where(eq(users.userId, caller.userId)).limit(1)
      if (!me) return c.json({ detail: 'User not found' }, 404)
      const refused = await stepUp(c, db, me, { password, code })
      if (refused) return refused

      const previousState = { user_id: target.userId, username: target.username, email: target.email, actions: target.actions }
      try {
        // One atomic db.batch: the audit rows keep the username, then the user goes.
        const res = await db.batch([...deleteUserStatements(db, tenantId, userId, target.username, caller.userId)]) as unknown as unknown[][]
        if (res[1]!.length !== 1) return c.json({ detail: ACCOUNT_CHANGED }, 409)
      } catch (err) {
        if (isFkViolation(err)) {
          await audit(db, c, {
            userId: caller.userId, tenantId, actionType: 'user.delete_refused', targetEntity: userId, previousState,
          })
          return c.json({ detail: OWNERSHIP_HISTORY }, 409)
        }
        throw err
      }
      await audit(db, c, { userId: caller.userId, tenantId, actionType: 'user.delete', targetEntity: userId, previousState })
      return c.json({ ok: true })
    } catch (err) {
      console.error('delete user error:', err)
      return c.json({ detail: 'Failed to delete user' }, 500)
    }
  }
)

export default router
