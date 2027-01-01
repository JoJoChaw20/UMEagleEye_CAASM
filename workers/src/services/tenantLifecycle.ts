// The end of a tenant: the contract rule (frontend/src/utils/tenantContract.js) applied nightly, and the purge of a
// tenant whose deletion has fallen due (asked for by the platform superadmin, routes/tenants.ts, or by the contract).
//
// The purge removes the tenant's rows from every table that hangs off tenants with ON DELETE CASCADE (read from the
// schema, so a new table is included without a change here; their own children go by their cascades), its reports
// in R2 and their records in KV, and its users' personal details (the rows stay: audit logs and ownership records
// point at them). Graph nodes are deleted with the rest; their triggers queue the vectors' removal
// (kg_vector_outbox), so the search index follows. The tenant row stays as the record that the tenant existed (its
// name, its deletion request) with deleted_at set, and its audit log stays as evidence. D1 allows 1,000 statements a
// run: the rows go 500 at a time within a budget, and a purge that does not finish carries on in the next run.
import { and, eq, gt, isNotNull, isNull, lte, sql, is } from 'drizzle-orm'
import { SQLiteTable, getTableConfig } from 'drizzle-orm/sqlite-core'
import type { Env } from '../types'
import type { DB } from '../db/client'
import * as schema from '../db/schema.d1'
import { auditLogs, backupUsersPre0036D1, mfaRecoveryCodes, tenants, users } from '../db/schema.d1'
import { NO_PASSWORD_HASH } from '../lib/auth'
import { inJson, rawStatement } from '../db/d1Sql'
import { contractStage, malaysiaDate, malaysiaMidnightIso } from '../../../frontend/src/utils/tenantContract.js'
import { listReportMetas } from './reportStore'
import { invalidateAgentHub } from './agentHub'

/** Who asked for a deletion the contract rule planned (tenants.deletion_requested_by, suspension_reason). */
export const BY_CONTRACT = 'contract'

const CHUNK = 500
/** Statements one purge run may use (the nightly unit's limit is 1,000). */
const BUDGET = 300

/** Every table that hangs off tenants with ON DELETE CASCADE, and its tenant column. */
export const TENANT_TABLES: ReadonlyArray<{ name: string; column: string }> = (Object.values(schema) as unknown[])
  .filter((v): v is SQLiteTable => is(v, SQLiteTable))
  .flatMap((table) => {
    const cfg = getTableConfig(table)
    return cfg.foreignKeys.flatMap((fk) => {
      const ref = fk.reference()
      return ref.foreignTable === tenants && fk.onDelete === 'cascade' ? [{ name: cfg.name, column: ref.columns[0]!.name }] : []
    })
  })

const rowsChanged = (r: unknown) => Number((r as { meta?: { changes?: number } })?.meta?.changes ?? 0)

/** The tenant's reports: every file its records name and anything left under its folder, and the records. */
async function purgeReports(env: Env, tenantId: string): Promise<number> {
  let n = 0
  const metas = (await listReportMetas(env.KV_CACHE)).filter((m) => m.tenant_id === tenantId)
  for (const m of metas) {
    await env.REPORTS_BUCKET.delete(m.r2_key)
    await env.KV_CACHE.delete(`report:${m.filename}`)
    n++
  }
  let cursor: string | undefined
  do {
    const page = await env.REPORTS_BUCKET.list({ prefix: `reports/${tenantId}/`, cursor })
    const keys = page.objects.map((o) => o.key)
    if (keys.length) { await env.REPORTS_BUCKET.delete(keys); n += keys.length }
    cursor = page.truncated ? page.cursor : undefined
  } while (cursor)
  return n
}

/**
 * Removes the tenant's data (see the file comment). done false: the budget ran out and the next run carries on; the
 * tenant is marked deleted only when everything is gone.
 */
export async function purgeTenant(env: Env, db: DB, tenantId: string, opts: { budget?: number } = {}): Promise<{ done: boolean; rows: number }> {
  let budget = opts.budget ?? BUDGET
  let rows = 0
  const reports = await purgeReports(env, tenantId)
  // the tables that still hold its rows, in one statement, so a run that carries on does not pay for the empty ones
  budget--
  const left = new Set((await db.all<{ name: string }>(sql.join(TENANT_TABLES.map((t) =>
    sql`SELECT ${t.name} AS name WHERE EXISTS (SELECT 1 FROM ${sql.identifier(t.name)} WHERE ${sql.identifier(t.column)} = ${tenantId})`), sql` UNION ALL `))).map((r) => r.name))
  for (const t of TENANT_TABLES.filter((x) => left.has(x.name))) {
    for (;;) {
      if (budget <= 0) return { done: false, rows }
      budget--
      const changed = rowsChanged(await db.run(sql`DELETE FROM ${sql.identifier(t.name)} WHERE rowid IN
        (SELECT rowid FROM ${sql.identifier(t.name)} WHERE ${sql.identifier(t.column)} = ${tenantId} LIMIT ${CHUNK})`))
      rows += changed
      if (changed < CHUNK) break
    }
  }
  const [row] = await db.select().from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  const ids = (await db.select({ id: users.userId }).from(users).where(eq(users.tenantId, tenantId))).map((u) => u.id)
  await db.batch([
    ...(ids.length ? [
      db.delete(mfaRecoveryCodes).where(inJson(mfaRecoveryCodes.userId, ids)),
      db.delete(backupUsersPre0036D1).where(inJson(backupUsersPre0036D1.user_id, ids)),
    ] : []),
    // the people: no name, email, password, MFA secret or Google link left; the rows stay for the audit log
    db.update(users).set({
      username: sql`'deleted-' || user_id`, email: null, passwordHash: NO_PASSWORD_HASH, googleId: null, totpSecret: null,
      totp_pending_secret: null, mfaPendingSecret: null, mfaEnabled: false, isActive: false, telegramChatId: null,
      actions: [], sessionsValidAfter: new Date(),
    }).where(eq(users.tenantId, tenantId)),
    // the graph's own queue of this tenant's changes (no foreign key): nothing left to apply
    rawStatement(db, sql`DELETE FROM kg_outbox WHERE tenant_id = ${tenantId}`),
    db.update(tenants).set({
      isActive: false, deletedAt: new Date(), slug: `deleted-${tenantId}`, snmpCommunities: null, dpo: null,
    }).where(eq(tenants.tenantId, tenantId)),
    db.insert(auditLogs).values({
      userId: null, tenantId, actionType: 'tenant.deleted', targetEntity: tenantId,
      previousState: { name: row?.name ?? null },
      newState: { requested_by: row?.deletionRequestedBy ?? null, reason: row?.deletionReason ?? null, rows, users: ids.length, reports },
    }),
  ] as unknown as Parameters<typeof db.batch>[0])
  await invalidateAgentHub(env, { tenantId }).catch((err: unknown) => console.error('tenant purge: agent hub', err))
  return { done: true, rows }
}

/** The next deactivated tenant (tenant_id order, after `after`) whose deletion has fallen due and is not done. */
export async function nextDueDeletion(db: DB, now: Date, after: string | null): Promise<{ id: string | null; more: boolean }> {
  const rows = await db.select({ id: tenants.tenantId }).from(tenants)
    // an active tenant never: reactivating clears its deletion, and this holds even if a row says otherwise
    .where(and(eq(tenants.isActive, false), isNull(tenants.deletedAt), isNotNull(tenants.deletionDueAt), lte(tenants.deletionDueAt, now), after ? gt(tenants.tenantId, after) : undefined))
    .orderBy(tenants.tenantId).limit(2)
  return { id: rows[0]?.id ?? null, more: rows.length > 1 }
}

/**
 * The contract rule on `now` (Malaysia date): a tenant 30 days past its end is suspended (suspension_reason
 * 'contract'); one past it with no deletion planned gets one, due on day 90. A tenant deactivated by hand stays so;
 * a deletion already asked for is left as it is. Each change is audited; the agents' cached answers are dropped.
 */
export async function applyContracts(db: DB, now: Date, env?: Env): Promise<{ suspended: number; scheduled: number }> {
  const today = malaysiaDate(now)
  const rows = await db.select().from(tenants).where(and(isNotNull(tenants.contractEnd), isNull(tenants.deletedAt)))
  let suspended = 0, scheduled = 0
  for (const t of rows) {
    const s = contractStage(t.contractEnd, today)
    if (s.stage !== 'suspended' && s.stage !== 'deleting') continue
    const set: Partial<typeof tenants.$inferInsert> = {}
    if (t.isActive) Object.assign(set, { isActive: false, suspensionReason: BY_CONTRACT, deactivatedAt: now })
    if (!t.deletionDueAt) {
      Object.assign(set, { deletionDueAt: new Date(malaysiaMidnightIso(s.deleteOn)), deletionRequestedBy: BY_CONTRACT, deletionReason: `Contract ended on ${s.end}` })
    }
    if (!Object.keys(set).length) continue
    await db.update(tenants).set(set).where(eq(tenants.tenantId, t.tenantId))
    if (set.isActive === false) {
      suspended++
      await db.insert(auditLogs).values({ userId: null, tenantId: t.tenantId, actionType: 'tenant.contract_suspended', targetEntity: t.tenantId, newState: { contract_end: s.end } })
      if (env) await invalidateAgentHub(env, { tenantId: t.tenantId }).catch((err: unknown) => console.error('contract suspension: agent hub', err))
    }
    if (set.deletionDueAt) {
      scheduled++
      await db.insert(auditLogs).values({ userId: null, tenantId: t.tenantId, actionType: 'tenant.deletion_scheduled', targetEntity: t.tenantId, newState: { due: s.deleteOn, by: BY_CONTRACT } })
    }
  }
  return { suspended, scheduled }
}

/**
 * The change new contract dates make to a tenant: the dates, and, when the new end puts it back inside its contract
 * or grace, undoing what the contract rule did (its suspension, its planned deletion). A deactivation or a deletion
 * the platform superadmin asked for stays. `reactivated` / `deletionCancelled` say what it undid.
 */
export function contractChange(t: typeof tenants.$inferSelect, start: string | null, end: string | null, now = new Date()) {
  const set: Partial<typeof tenants.$inferInsert> = { contractStart: start, contractEnd: end }
  const s = contractStage(end, malaysiaDate(now))
  const running = s.stage !== 'suspended' && s.stage !== 'deleting'
  const reactivated = running && t.suspensionReason === BY_CONTRACT
  const deletionCancelled = running && t.deletionRequestedBy === BY_CONTRACT
  if (reactivated) Object.assign(set, { isActive: true, suspensionReason: null, deactivatedAt: null })
  if (deletionCancelled) Object.assign(set, { deletionDueAt: null, deletionRequestedBy: null, deletionReason: null })
  return { set, reactivated, deletionCancelled }
}
