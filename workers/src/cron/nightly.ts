// The nightly job (cron "0 16 * * *", 00:00 Malaysia time), split into units that each run in their own queue
// invocation. D1 counts every statement of an invocation (also each one inside db.batch) toward 1,000, and one
// invocation doing every step for every tenant and connector passes that at modest scale. Same chaining as
// cti_ingest (queues/consumer.ts): the cron sends the first message, the consumer runs ONE unit and sends the next.
//
// A unit is one step for one tenant, one integration connector, or one whole step (not per tenant). Messages are
// sent one at a time, so two units never share an invocation. Delivery is at least once: every unit calls the same
// idempotent function as before (the report file names are fixed per week / month / tenant, so a repeated send
// rewrites the same file; a repeated connector sync finds its records stored and writes only differences).
import { and, eq, gt } from 'drizzle-orm'
import type { DB } from '../db/client'
import type { Env } from '../types'
import { assets, integrations, tenants } from '../db/schema.d1'
import { savePostureSnapshot } from '../services/posture'
import { purgeOldData } from '../services/retention'
import { runAlertHygiene } from '../services/alertHygiene'
import { rescoreAssets } from '../lib/rescore'
import { refreshCveAlertScores } from '../services/alertScores'
import { syncIntegration } from '../services/integrationSync'
import { connectorOf } from '../lib/integrations/registry'
import { archiveStaleDiscovered } from '../services/assetArchive'
import { queueWeeklyScans, refreshSensors } from '../services/discoverySensor'
import { syncRetiredAlerts } from '../services/sourceChecks'
import { refreshTenantBaselines } from '../services/securityBaseline'
import { recordWeeks } from '../services/weekly'
import { refreshRelationships } from '../services/relationshipRefresh'
import { weekRange } from '../lib/weekly'
import { isMonthlyReportDay, monthlyReportName } from '../lib/monthlyReport'
import { recordJob } from '../kg/perf'
import { applyContracts, nextDueDeletion, purgeTenant } from '../services/tenantLifecycle'

/** One nightly message. `cursor` is where the step is (null = its first unit); `acc` carries the step's small counters. */
export interface NightlyJob {
  type: 'nightly'
  step: string
  cursor: string | null
  /** The cron's scheduled time (ISO): date decisions use it, not the clock of a unit that runs minutes later. */
  scheduledAt: string
  acc: Record<string, number>
  /** The first failure of a unit of this step, if any */
  error?: string
}

type Acc = Record<string, number>
interface Ctx { env: Env; db: DB; scheduledAt: Date }
/** What the next unit does: `target` (null = nothing to do) and the cursor after it (null = this is the last unit). */
interface Plan { target: string | null; after: string | null; data?: unknown }

interface Step {
  name: string
  plan(ctx: Ctx, cursor: string | null): Promise<Plan>
  run(ctx: Ctx, target: string, acc: Acc, data?: unknown): Promise<void>
  summary(acc: Acc): string
}

/** Assets one rescore unit writes: its statements (one per asset that moved) stay far under D1's 1,000 per invocation. */
const RESCORE_CHUNK = 500

const WHOLE: Plan = { target: 'all', after: null }
const whole = async (): Promise<Plan> => WHOLE
const add = (acc: Acc, key: string, n: number) => { acc[key] = (acc[key] ?? 0) + n }
const n = (acc: Acc, key: string) => acc[key] ?? 0

/** Cursor value after the last tenant, for a step that has one more unit once the tenants are done. */
const TAIL = '￿'
/** Cursor value before the first tenant, after a unit that comes first. */
const TENANTS = ''

/** The active tenant after `cursor` (tenant_id order) and whether another follows; a suspended one is skipped
 * (services/tenantStatus.ts): its data stays as it was until it is reactivated. */
async function nextTenant(db: DB, cursor: string | null): Promise<{ id: string | null; more: boolean }> {
  const rows = await db.select({ id: tenants.tenantId }).from(tenants)
    .where(and(eq(tenants.isActive, true), cursor ? gt(tenants.tenantId, cursor) : undefined)).orderBy(tenants.tenantId).limit(2)
  return { id: rows[0]?.id ?? null, more: rows.length > 1 }
}

/** Plan for a per-tenant step: one unit per tenant; with `tail` one more unit follows the last tenant. */
function tenantPlan(tail: boolean) {
  return async ({ db }: Ctx, cursor: string | null): Promise<Plan> => {
    if (cursor === TAIL) return { target: TAIL, after: null }
    const t = await nextTenant(db, cursor)
    if (!t.id) return tail ? { target: TAIL, after: null } : { target: null, after: null }
    return { target: t.id, after: t.more ? t.id : tail ? TAIL : null }
  }
}

const STEPS: Step[] = [
  {
    // the contract rule (frontend/src/utils/tenantContract.js): suspends a tenant 30 days past its contract's end and
    // plans its deletion for day 90; first, so the steps after it skip a tenant it suspended
    name: 'tenant-contracts',
    plan: whole,
    async run({ env, db, scheduledAt }, _t, acc) {
      const r = await applyContracts(db, scheduledAt, env)
      acc.suspended = r.suspended; acc.scheduled = r.scheduled
    },
    summary: (a) => `Contracts: ${n(a, 'suspended')} tenant(s) suspended, ${n(a, 'scheduled')} deletion(s) planned`,
  },
  {
    // one unit per tenant whose deletion has fallen due (services/tenantLifecycle.ts); a purge too big for one unit
    // carries on the next night
    name: 'tenant-deletion',
    async plan({ db, scheduledAt }, cursor) {
      const t = await nextDueDeletion(db, scheduledAt, cursor)
      return { target: t.id, after: t.more ? t.id : null }
    },
    async run({ env, db }, target, acc) {
      const r = await purgeTenant(env, db, target)
      add(acc, r.done ? 'deleted' : 'partial', 1)
      add(acc, 'rows', r.rows)
    },
    summary: (a) => `Deleted ${n(a, 'deleted')} tenant(s) (${n(a, 'rows')} rows); ${n(a, 'partial')} to carry on`,
  },
  {
    // the platform-wide snapshot first, then one per tenant (tenant reports read their own trend)
    name: 'posture-snapshot',
    async plan(ctx, cursor) {
      if (cursor === null) return { target: 'platform', after: TENANTS }
      return tenantPlan(false)(ctx, cursor || null)
    },
    async run({ db }, target, acc) {
      if (target === 'platform') { await savePostureSnapshot(db); return }
      await savePostureSnapshot(db, target)
      add(acc, 'tenants', 1)
    },
    summary: (a) => `Posture snapshot saved (platform and ${n(a, 'tenants')} tenant(s))`,
  },
  {
    name: 'retention',
    plan: whole,
    async run({ db }, _t, acc) {
      const p = await purgeOldData(db)
      for (const k of Object.keys(p) as (keyof typeof p)[]) acc[k] = p[k]
    },
    summary: (p) => `Purged ${n(p, 'cti')} stale CTI indicators, ${n(p, 'events')} closed events, ${n(p, 'scans')} old scan records, ${n(p, 'findings')} long-fixed CVE findings, ${n(p, 'publicAddresses')} unused public addresses, ${n(p, 'addresses')} old address rows, ${n(p, 'identifiers')} old identifiers, ${n(p, 'merges')} merge journals past undo, ${n(p, 'drift')} old drift history rows`,
  },
  {
    name: 'alert-hygiene',
    plan: whole,
    async run({ db }, _t, acc) {
      const c = await runAlertHygiene(db)
      acc.cve = c.cve; acc.newDevices = c.newDevices; acc.advisories = c.advisories
    },
    summary: (a) => `Closed ${n(a, 'cve')} CVE alerts without an SBOM, ${n(a, 'newDevices')} reviewed or stale new-device alerts; resolved ${n(a, 'advisories')} advisories of closed alerts`,
  },
  {
    // Criticality is recomputed on every scan, inventory and edit; this applies a scoring-rule change to assets
    // nothing has touched since. Then CVE alerts are rescored with the criticality their asset has now.
    // rescoreAssets writes one statement per asset that moved, so a tenant's assets go RESCORE_CHUNK at a time
    // (cursor "<tenant>|<last asset>" inside a tenant, ">" + tenant once it is done).
    name: 'rescore',
    async plan({ db }, cursor) {
      let tenantId: string | null, afterAsset = ''
      if (cursor?.includes('|')) { [tenantId = null, afterAsset = ''] = cursor.split('|') }
      else tenantId = (await nextTenant(db, cursor?.startsWith('>') ? cursor.slice(1) : null)).id
      if (!tenantId) return { target: null, after: null }
      const ids = (await db.select({ id: assets.assetId }).from(assets)
        .where(and(eq(assets.tenantId, tenantId), afterAsset ? gt(assets.assetId, afterAsset) : undefined))
        .orderBy(assets.assetId).limit(RESCORE_CHUNK + 1)).map((r) => r.id)
      if (ids.length > RESCORE_CHUNK) {
        const chunk = ids.slice(0, RESCORE_CHUNK)
        return { target: tenantId, after: `${tenantId}|${chunk[RESCORE_CHUNK - 1]}`, data: { ids: chunk, last: false } }
      }
      const more = (await nextTenant(db, tenantId)).id !== null
      return { target: tenantId, after: more ? `>${tenantId}` : null, data: { ids, last: true } }
    },
    async run({ db }, id, acc, data) {
      const { ids, last } = data as { ids: string[]; last: boolean }
      if (ids.length) add(acc, 'changed', (await rescoreAssets(db, id, ids)).scoresChanged)
      if (last) add(acc, 'alerts', await refreshCveAlertScores(db, { tenantId: id }))
    },
    summary: (a) => `${n(a, 'changed')} criticality score(s) changed, ${n(a, 'alerts')} CVE alert risk score(s) updated`,
  },
  {
    // Integrations (services/integrationSync.ts): one connector a unit, in integration_id order. A spreadsheet
    // changes when a new version is uploaded, so it is not synced here.
    name: 'integration-sync',
    async plan({ db }, cursor) {
      const rows = await db.select({ id: integrations.integrationId, kind: integrations.kind }).from(integrations)
        .innerJoin(tenants, eq(tenants.tenantId, integrations.tenantId))   // not a suspended tenant's
        .where(and(eq(integrations.enabled, true), eq(tenants.isActive, true), cursor ? gt(integrations.integrationId, cursor) : undefined))
        .orderBy(integrations.integrationId)
      const live = rows.filter((r) => !connectorOf(r.kind)?.uploaded)
      const first = live[0]
      if (!first) return { target: null, after: null }
      return { target: first.id, after: live.length > 1 ? first.id : null }
    },
    async run({ env, db }, id, acc) {
      const s = await syncIntegration(env, db, id)
      add(acc, s.ok ? 'synced' : 'failed', 1)
    },
    summary: (a) => `${n(a, 'synced')} integration(s) synced, ${n(a, 'failed')} failed`,
  },
  {
    // after the syncs, so a register that lists a device keeps it (services/assetArchive.ts)
    name: 'asset-archive',
    plan: whole,
    async run({ db }, _t, acc) {
      const r = await archiveStaleDiscovered(db)
      acc.archived = r.archived; acc.deleted = r.deleted
    },
    summary: (a) => `${n(a, 'archived')} Discovered device(s) archived, ${n(a, 'deleted')} archived device(s) deleted`,
  },
  {
    // each network's sensor chosen again, then a full scan of every network not scanned for a week (the tail unit)
    name: 'discovery',
    plan: tenantPlan(true),
    async run({ env, db }, target, acc) {
      if (target === TAIL) { acc.queued = await queueWeeklyScans(db, env); return }
      if (await refreshSensors(db, env, target)) add(acc, 'changed', 1)
    },
    summary: (a) => `discovery sensors changed in ${n(a, 'changed')} tenant(s); ${n(a, 'queued')} weekly network scan(s) queued`,
  },
  {
    name: 'retired-active',
    plan: tenantPlan(false),
    async run({ db, scheduledAt }, id, acc) {
      const r = await syncRetiredAlerts(db, id, scheduledAt)
      add(acc, 'opened', r.opened); add(acc, 'resolved', r.resolved)
    },
    summary: (a) => `${n(a, 'opened')} Retired but active alert(s) opened, ${n(a, 'resolved')} resolved`,
  },
  {
    // re-judged from each computer's stored inventory ("OS still supported" depends on today's date)
    name: 'security-baseline',
    plan: tenantPlan(false),
    async run({ db, scheduledAt }, id, acc) {
      const r = await refreshTenantBaselines(db, id, scheduledAt)
      add(acc, 'changed', r.changed); add(acc, 'opened', r.opened); add(acc, 'resolved', r.resolved)
    },
    summary: (a) => `${n(a, 'changed')} baseline(s) changed, ${n(a, 'opened')} alert(s) opened, ${n(a, 'resolved')} resolved`,
  },
  {
    // the week that just ended, and any missing before it; each tenant's Weekly Summary queued (in its report language)
    name: 'weekly-history',
    plan: whole,
    async run({ env, db, scheduledAt }, _t, acc) {
      const lang = new Map((await db.select({ id: tenants.tenantId, lang: tenants.reportLanguage }).from(tenants)).map((t) => [t.id, t.lang]))
      const r = await recordWeeks(db, scheduledAt)
      for (const w of r.live) {
        const name = `weekly_${weekRange(w.weekStart)}_${w.tenantId.slice(0, 8)}.pdf`
        await env.ADVISORY_QUEUE.send({ type: 'report', reportType: 'weekly', filename: name, r2Key: name,
          requestedBy: 'schedule', tenantId: w.tenantId, language: lang.get(w.tenantId) ?? 'en' })
      }
      acc.weeks = r.weeks; acc.tenants = r.tenants; acc.live = r.live.length
    },
    summary: (a) => `${n(a, 'weeks')} week(s) recorded for ${n(a, 'tenants')} tenant(s); ${n(a, 'live')} weekly report(s) queued`,
  },
  {
    // on the 1st (Malaysia): each tenant's Monthly report for the month that just ended (RMiT App 5 C.3). Not a
    // step at all on other days (see after()).
    name: 'monthly-report',
    plan: whole,
    async run({ env, db, scheduledAt }, _t, acc) {
      const rows = await db.select({ id: tenants.tenantId, lang: tenants.reportLanguage }).from(tenants)
        .where(eq(tenants.isActive, true)).orderBy(tenants.tenantId)   // not a suspended tenant
      for (const t of rows) {
        const filename = monthlyReportName(scheduledAt, t.id)
        await env.REPORT_QUEUE.send({ type: 'report', reportType: 'monthly', filename,
          r2Key: `reports/${t.id}/${filename}`, requestedBy: 'schedule', tenantId: t.id, language: t.lang ?? 'en' })
      }
      acc.queued = rows.length
    },
    summary: (a) => `${n(a, 'queued')} monthly report(s) queued`,
  },
  {
    // safety net for the relationships (they are also rebuilt when devices come or go)
    name: 'relationships',
    plan: tenantPlan(false),
    async run({ env }, id, acc) {
      add(acc, 'made', (await refreshRelationships(env, id))?.relationships ?? 0)
      add(acc, 'tenants', 1)
    },
    summary: (a) => `${n(a, 'made')} relationship(s) worked out for ${n(a, 'tenants')} tenant(s)`,
  },
]

export const NIGHTLY_STEPS = STEPS.map((s) => s.name)

/** The message that starts the night, sent by the cron. */
export function firstNightlyJob(scheduledTime: number): NightlyJob {
  return { type: 'nightly', step: STEPS[0]!.name, cursor: null, scheduledAt: new Date(scheduledTime).toISOString(), acc: {} }
}

/** The first message of the step after STEPS[i] (null when the night is done). */
function after(i: number, job: NightlyJob): NightlyJob | null {
  for (let j = i + 1; j < STEPS.length; j++) {
    const s = STEPS[j]!
    if (s.name === 'monthly-report' && !isMonthlyReportDay(new Date(job.scheduledAt))) continue
    return { type: 'nightly', step: s.name, cursor: null, scheduledAt: job.scheduledAt, acc: {} }
  }
  return null
}

const KV_TTL = 30 * 86400

/**
 * Runs ONE unit of the night and returns the message for the next one (null when the night is done). A unit that
 * fails is logged, remembered for the step's KV line, and the chain goes on: this never throws for a unit's own
 * failure, so the queue's retry (and its max_retries) cannot end the chain. cron:last:<step> is written after the
 * step's last unit, as the single-run step() wrote it.
 */
export async function runNightlyUnit(env: Env, db: DB, job: NightlyJob): Promise<NightlyJob | null> {
  const i = STEPS.findIndex((s) => s.name === job.step)
  if (i < 0) { console.error(`[nightly] unknown step ${String(job.step).slice(0, 40)}, night ended`); return null }
  const def = STEPS[i]!
  const ctx: Ctx = { env, db, scheduledAt: new Date(job.scheduledAt) }
  const acc: Acc = { ...job.acc }
  let error = job.error
  let ok = true
  let nextCursor: string | null = null
  const started = Date.now()
  let target: string | null = null
  try {
    const plan = await def.plan(ctx, job.cursor)
    target = plan.target
    nextCursor = plan.after
    if (plan.target !== null) await def.run(ctx, plan.target, acc, plan.data)
  } catch (err) {
    ok = false
    error ??= String(err).slice(0, 500)
    console.error(`[${def.name}] failed:`, err)
    // a unit that could not even be chosen cannot be stepped past: the step ends here
    if (target === null) nextCursor = null
  }
  recordJob(env, def.name, Date.now() - started, ok)

  if (nextCursor !== null) return { ...job, cursor: nextCursor, acc, ...(error ? { error } : {}) }

  const at = new Date().toISOString()
  const line = error === undefined
    ? { ok: true, at, summary: def.summary(acc) }
    : { ok: false, at, error }
  if (line.ok) console.log(`[${def.name}] ${line.summary}`)
  await env.KV_CACHE.put(`cron:last:${def.name}`, JSON.stringify(line), { expirationTtl: KV_TTL }).catch(() => {})
  return after(i, job)
}
