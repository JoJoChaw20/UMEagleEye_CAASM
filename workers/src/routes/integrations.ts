// Integrations: other tools' inventories (Azure VMs, Snipe-IT) read through their APIs. The Tenant
// Superadmin connects and manages them for their own tenant; every change is audited. Secrets are
// write-only: stored encrypted, never sent back (only their last 4 characters).
import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, count, eq, sql } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireTenantSuperadmin } from '../middleware/auth'
import { getDb } from '../db/client'
import { descPg } from '../db/d1Sql'
import { audit } from '../services/audit'
import { assets, integrations, sourceRecords } from '../db/schema.d1'
import { AWS_AUDIENCE, AZURE_AUDIENCE, tenantSubject } from '../lib/oidcIssuer'
import { sealSecret, secretHint } from '../lib/secretBox'
import { accountOf, type AwsSettings } from '../lib/integrations/aws'
import { readInstances } from '../lib/integrations/awsClient'
import { cleanSettings } from '../lib/integrations/settings'
import { SECRET_FOR_NEW_SITE, movesStoredSecret } from '../lib/integrations/urlRules'
import { awsCredentials, refreshAwsRegions } from '../services/awsRegions'
import { INTEGRATION_KINDS } from '../lib/integrations/types'
import { CONNECTORS, categoryOf, connectorOf } from '../lib/integrations/registry'
import { cleanConnection, previewCustom } from '../lib/integrations/custom'
import { openSecret } from '../lib/secretBox'
import { fetchRecords, recordState, syncIntegration } from '../services/integrationSync'
import { syncRetiredAlerts } from '../services/sourceChecks'

const router = new Hono<{ Bindings: Env }>()
router.use('*', authMiddleware, requireTenantSuperadmin)

type Row = typeof integrations.$inferSelect

const out = (r: Row) => ({
  integration_id: r.integrationId, kind: r.kind, name: r.name, settings: r.settings,
  has_secret: !!r.secret, secret_hint: r.secretHint, enabled: r.enabled, create_assets: r.createAssets,
  category: categoryOf(r.kind, r.settings),
  last_sync_at: r.lastSyncAt, last_sync_ok: r.lastSyncOk, last_error: r.lastError, last_counts: r.lastCounts,
  created_at: r.createdAt, updated_at: r.updatedAt,
})

async function ownIntegration(c: { env: Env; get: (k: 'user') => { tenantId?: string } }, id: string): Promise<Row | null> {
  const tenantId = c.get('user').tenantId
  if (!tenantId) return null
  const [row] = await getDb(c.env).select().from(integrations)
    .where(and(eq(integrations.integrationId, id), eq(integrations.tenantId, tenantId))).limit(1)
  return row ?? null
}

const idParam = z.object({ id: z.string().uuid() })

// The list, and what a customer pastes into Azure's federated credential form.
router.get('/', async (c) => {
  const tenantId = c.get('user').tenantId!
  const db = getDb(c.env)
  const rows = await db.select().from(integrations).where(eq(integrations.tenantId, tenantId)).orderBy(integrations.createdAt)
  return c.json({
    integrations: rows.map(out),
    azure_trust: c.env.OIDC_ISSUER && c.env.OIDC_SIGNING_KEY
      ? { issuer: c.env.OIDC_ISSUER, subject: tenantSubject(tenantId), audience: AZURE_AUDIENCE }
      : null,
    aws_trust: c.env.OIDC_ISSUER && c.env.OIDC_SIGNING_KEY
      ? { issuer: c.env.OIDC_ISSUER, audience: AWS_AUDIENCE, subject: tenantSubject(tenantId), provider_host: c.env.OIDC_ISSUER.replace(/^https:\/\//, '') }
      : null,
  })
})

const createSchema = z.object({
  kind: z.enum(INTEGRATION_KINDS),
  name: z.string().trim().min(1).max(100),
  settings: z.record(z.unknown()),
  // Snipe-IT's personal access tokens are JWTs of about 1,000 characters
  secret: z.string().trim().min(8).max(4096).optional(),
  // add its devices to the inventory (D1); on unless turned off
  create_assets: z.boolean().optional(),
})

// What each connector is (lib/integrations/registry.ts), for the page's form and labels
router.get('/kinds', (c) => c.json({ kinds: Object.values(CONNECTORS).map((k) => ({ kind: k.kind, label: k.label, category: k.category, has_secret: k.hasSecret })) }))

router.post('/', zValidator('json', createSchema), async (c) => {
  const user = c.get('user')
  const body = c.req.valid('json')
  const cleaned = cleanSettings(body.kind, body.settings)
  if (!cleaned.ok) return c.json({ detail: cleaned.error }, 400)
  if (body.kind === 'snipeit' && !body.secret) return c.json({ detail: 'Snipe-IT needs an API token' }, 400)
  if (body.kind === 'custom' && !body.secret) return c.json({ detail: 'A custom API needs its key, token or password' }, 400)
  if ((body.kind === 'azure' || body.kind === 'aws') && !(c.env.OIDC_ISSUER && c.env.OIDC_SIGNING_KEY)) {
    return c.json({ detail: `${body.kind === 'aws' ? 'AWS' : 'Azure'} integrations are not set up on this server` }, 400)
  }
  const db = getDb(c.env)
  const secret = (body.kind === 'snipeit' || body.kind === 'custom') && body.secret ? await sealSecret(body.secret, c.env.INTEGRATION_KEY) : null
  const [row] = await db.insert(integrations).values({
    tenantId: user.tenantId!, kind: body.kind, name: body.name, settings: cleaned.settings,
    secret, secretHint: secret && body.secret ? secretHint(body.secret) : null, createdBy: user.userId,
    createAssets: body.create_assets ?? true,
  }).returning()
  await audit(db, c, { userId: user.userId, tenantId: user.tenantId!, actionType: 'integration.create', targetEntity: row!.integrationId,
    newState: { kind: body.kind, name: body.name, settings: cleaned.settings, create_assets: row!.createAssets } })
  return c.json(out(row!), 201)
})

const patchSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  settings: z.record(z.unknown()).optional(),
  secret: z.string().trim().min(8).max(4096).optional(),
  enabled: z.boolean().optional(),
  create_assets: z.boolean().optional(),
})

router.patch('/:id', zValidator('param', idParam), zValidator('json', patchSchema), async (c) => {
  const user = c.get('user')
  const row = await ownIntegration(c, c.req.valid('param').id)
  if (!row) return c.json({ detail: 'Integration not found' }, 404)
  const body = c.req.valid('json')
  const set: Partial<typeof integrations.$inferInsert> = { updatedAt: new Date() }
  if (body.name !== undefined) set.name = body.name
  if (body.enabled !== undefined) set.enabled = body.enabled
  // Turning it off keeps the assets it already made (they may have been seen since); it only stops new ones
  if (body.create_assets !== undefined) set.createAssets = body.create_assets
  // a spreadsheet has no connection settings (its file name is kept by an upload)
  if (body.settings && !connectorOf(row.kind)?.uploaded) {
    const cleaned = cleanSettings(row.kind, body.settings, row.settings as Record<string, unknown>)
    if (!cleaned.ok) return c.json({ detail: cleaned.error }, 400)
    // the stored key never follows the address to another site (lib/integrations/urlRules.ts)
    if ((row.kind === 'snipeit' || row.kind === 'custom') && row.secret && !body.secret
      && movesStoredSecret(row.settings, cleaned.settings)) {
      return c.json({ detail: SECRET_FOR_NEW_SITE }, 400)
    }
    set.settings = cleaned.settings
  }
  if (body.secret && (row.kind === 'snipeit' || row.kind === 'custom')) {
    set.secret = await sealSecret(body.secret, c.env.INTEGRATION_KEY)
    set.secretHint = secretHint(body.secret)
  }
  const db = getDb(c.env)
  const [updated] = await db.update(integrations).set(set).where(eq(integrations.integrationId, row.integrationId)).returning()
  await audit(db, c, { userId: user.userId, tenantId: row.tenantId, actionType: 'integration.update', targetEntity: row.integrationId,
    previousState: { name: row.name, settings: row.settings, enabled: row.enabled, create_assets: row.createAssets },
    newState: { name: updated!.name, settings: updated!.settings, enabled: updated!.enabled, create_assets: updated!.createAssets, secret_changed: !!body.secret } })
  return c.json(out(updated!))
})

// A custom API before it is saved (or while it is edited): reads the first page and says what came back, where the
// list is, the keys with sample values, a mapping to start from and 5 devices as they would be stored. Writes nothing.
// The key: the one typed, or (editing) the stored one of `integration_id`. Audited, since the server fetched a URL.
const previewSchema = z.object({
  settings: z.record(z.unknown()),
  secret: z.string().trim().min(1).max(4096).optional(),
  integration_id: z.string().uuid().optional(),
})

router.post('/preview', zValidator('json', previewSchema), async (c) => {
  const user = c.get('user')
  const body = c.req.valid('json')
  const conn = cleanConnection(body.settings)
  if (!conn.ok) return c.json({ ok: false, error: conn.error })
  let secret = body.secret ?? null
  if (!secret && body.integration_id) {
    const row = await ownIntegration(c, body.integration_id)
    if (!row || row.kind !== 'custom') return c.json({ detail: 'Integration not found' }, 404)
    // only to the site it was saved for (lib/integrations/urlRules.ts)
    if (row.secret && movesStoredSecret(row.settings, conn.value)) return c.json({ ok: false, error: SECRET_FOR_NEW_SITE })
    if (row.secret) secret = await openSecret(row.secret, c.env.INTEGRATION_KEY)
  }
  if (!secret) return c.json({ ok: false, error: 'Give the key, token or password to sign in with' })
  const r = await previewCustom(conn.value, secret, body.settings)
  await audit(getDb(c.env), c, { userId: user.userId, tenantId: user.tenantId!, actionType: 'integration.preview', targetEntity: body.integration_id ?? null,
    newState: { kind: 'custom', url: conn.value.url, auth: conn.value.auth, ok: r.ok } })
  return c.json(r)
})

// Removing a connection deletes its records; assets are never touched.
router.delete('/:id', zValidator('param', idParam), async (c) => {
  const user = c.get('user')
  const row = await ownIntegration(c, c.req.valid('param').id)
  if (!row) return c.json({ detail: 'Integration not found' }, 404)
  const db = getDb(c.env)
  await db.delete(integrations).where(eq(integrations.integrationId, row.integrationId))
  await syncRetiredAlerts(db, row.tenantId)        // its records are gone: alerts only they raised resolve
  await audit(db, c, { userId: user.userId, tenantId: row.tenantId, actionType: 'integration.delete', targetEntity: row.integrationId,
    previousState: { kind: row.kind, name: row.name, settings: row.settings } })
  return c.json({ detail: 'Integration removed' })
})

// Signs in and reads, writes nothing: the first few records, so the person sees it works.
router.post('/:id/test', zValidator('param', idParam), async (c) => {
  const row = await ownIntegration(c, c.req.valid('param').id)
  if (!row) return c.json({ detail: 'Integration not found' }, 404)
  if (row.kind === 'aws') {
    try {
    // One sign-in; the region search (when no regions are chosen) and the read share its credentials
    const a = await awsCredentials(c.env, row)
    if (!a.ok) return c.json({ ok: false, error: a.error })
    const settings = row.settings as AwsSettings
    let regions = settings.regions ?? []
    let skipped: string[] = []
    if (!regions.length) {
      const f = await refreshAwsRegions(c.env, getDb(c.env), row, a.creds)
      if (!f.ok) return c.json({ ok: false, error: f.error })
      regions = f.regions; skipped = f.skipped
    }
    const read = regions.length ? await readInstances(a.creds, accountOf(settings.role_arn), regions, 50, fetch, { maxCalls: 6, partial: true }) : { ok: true as const, records: [], skipped: [], truncated: false }
    if (!read.ok) return c.json({ ok: false, error: read.error })
    return c.json({ ok: true, count: read.records.length, regions, skipped: [...new Set([...skipped, ...read.skipped])], truncated: !!read.truncated,
      sample: read.records.slice(0, 5).map((x) => ({ name: x.name, asset_tag: x.asset_tag, status: x.status, serial: x.serial })) })
    } catch (err) {
      return c.json({ ok: false, error: String(err instanceof Error ? err.message : err).slice(0, 300) })
    }
  }
  const r = await fetchRecords(c.env, row, 50)
  if (!r.ok) return c.json({ ok: false, error: r.error })
  return c.json({ ok: true, count: r.records.length, sample: r.records.slice(0, 5).map((x) => ({ name: x.name, asset_tag: x.asset_tag, status: x.status, serial: x.serial })) })
})

// "Sync now": at most once a minute per integration.
router.post('/:id/sync', zValidator('param', idParam), async (c) => {
  const user = c.get('user')
  const row = await ownIntegration(c, c.req.valid('param').id)
  if (!row) return c.json({ detail: 'Integration not found' }, 404)
  const key = `integration-sync-now:${row.integrationId}`
  if (await c.env.KV_CACHE.get(key)) return c.json({ detail: 'This integration was synced less than a minute ago' }, 429)
  await c.env.KV_CACHE.put(key, '1', { expirationTtl: 60 })
  const db = getDb(c.env)
  const summary = await syncIntegration(c.env, db, row.integrationId)
  await audit(db, c, { userId: user.userId, tenantId: row.tenantId, actionType: 'integration.sync', targetEntity: row.integrationId, newState: summary })
  return c.json(summary)
})

const listSchema = z.object({
  state: z.enum(['matched', 'unmatched', 'removed']).optional(),
  page: z.coerce.number().int().min(1).default(1),
  page_size: z.coerce.number().int().min(1).max(200).default(50),
})

router.get('/:id/records', zValidator('param', idParam), zValidator('query', listSchema), async (c) => {
  const row = await ownIntegration(c, c.req.valid('param').id)
  if (!row) return c.json({ detail: 'Integration not found' }, 404)
  const { state, page, page_size } = c.req.valid('query')
  const db = getDb(c.env)
  const where = and(eq(sourceRecords.integrationId, row.integrationId), state ? recordState[state] : undefined)
  const [rows, [total], states] = await Promise.all([
    db.select({
      record_id: sourceRecords.recordId, external_id: sourceRecords.externalId, data: sourceRecords.data,
      asset_id: sourceRecords.assetId, matched_by: sourceRecords.matchedBy, first_seen: sourceRecords.firstSeen,
      changed_at: sourceRecords.changedAt, removed_at: sourceRecords.removedAt,
      asset_hostname: assets.hostname, asset_ip: assets.ipAddress,
    }).from(sourceRecords).leftJoin(assets, eq(assets.assetId, sourceRecords.assetId))
      .where(where).orderBy(descPg(sourceRecords.changedAt)).limit(page_size).offset((page - 1) * page_size),
    db.select({ n: count() }).from(sourceRecords).where(where),
    db.select({
      matched: sql<number>`count(*) filter (where ${recordState.matched})`,
      unmatched: sql<number>`count(*) filter (where ${recordState.unmatched})`,
      removed: sql<number>`count(*) filter (where removed_at is not null)`,
    }).from(sourceRecords).where(eq(sourceRecords.integrationId, row.integrationId)),
  ])
  return c.json({ records: rows, total: total?.n ?? 0, page, page_size, states: states[0] })
})

export default router
