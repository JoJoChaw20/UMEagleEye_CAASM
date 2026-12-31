/**
 * services/reportLists.ts: the named lists in the reports (docs/plans/2026-12-31-reports-split-design.md §9), each with
 * the rule of the page it comes from:
 *   act now, top risks    the Alerts list in priority order (P1 and P2, or every open alert), package alerts as one upgrade
 *   late by handler       the fixes past SLA (P1-P3) grouped by who handles them, no one's first
 *   longest late          the fixes past SLA, longest late first
 *   due soon              the Alerts "SLA due in 7 days" view
 *   hotspots              the devices with the most critical threats and fixes
 * A handler is the owner rule's user (lib/eventStatus.ts ownerExpr: the alert's assignee, else its advisory's), shown by
 * username only: never the device owner (assets.owner) and never an email (design §13.7). A deactivated handler keeps the
 * alerts and cannot act on them: handler_inactive marks it. A deleted user's alerts lose their assignee (the foreign key
 * sets it to null), so they are no one's.
 */
import { and, eq, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, descPg, isoShift } from '../db/d1Sql'
import { assets, events } from '../db/schema.d1'
import { isOpenEvent, ownerExpr, unownedCondition } from '../lib/eventStatus'
import { dueAtExpr, dueStatusExpr, priorityExpr, tierExpr } from '../lib/priority'
import { fixTarget } from '../lib/fixTarget'
import { isPackageAlert } from '../lib/packageAlerts'
import type { Lang } from '../lib/language'
import { storyText } from '../lib/storyText'
import { actionText, packageAction, whyAndDue } from '../lib/reportActions'

export interface ReportRow {
  action: string
  asset: string
  tier: 1 | 2 | 3 | 4
  why: string[]
  due: string
  due_status: string | null
  days_late: number | null
  handler: string | null
  handler_inactive: boolean
}

const DAY = 86_400_000
const handlerExpr = sql<string | null>`(SELECT u.username FROM users u WHERE u.user_id = ${ownerExpr})`
const handlerInactiveExpr = sql<number | null>`(SELECT NOT u.is_active FROM users u WHERE u.user_id = ${ownerExpr})`
const lateCond = sql`${NOW_ISO} > ${dueAtExpr}`
const scopeOf = (tenantId: string | undefined) => (tenantId ? eq(assets.tenantId, tenantId) : undefined)
const daysSince = (at: string | Date | null, now = Date.now()) => (at ? Math.max(1, Math.floor((now - new Date(at).getTime()) / DAY)) : null)

const rowFields = {
  type: events.eventType, severity: events.severity, details: events.details,
  assetId: assets.assetId, hostname: assets.hostname, ipAddress: assets.ipAddress,
  isInternetFacing: assets.isInternetFacing, criticalityScore: assets.criticalityScore,
  dueAt: dueAtExpr, dueStatus: dueStatusExpr, tier: tierExpr, handler: handlerExpr, handlerInactive: handlerInactiveExpr,
}

function openRows(db: DB, tenantId: string | undefined, cond: SQL | undefined, order: SQL[], limit: number) {
  return db.select(rowFields).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(scopeOf(tenantId), isOpenEvent(), cond)).orderBy(...order).limit(limit)
}
type Raw = Awaited<ReturnType<typeof openRows>>[number]

function toRow(r: Raw, lang: Lang, action?: string): ReportRow {
  const T = storyText(lang)
  const d = (r.details ?? {}) as Record<string, unknown>
  const { why, due, due_status, tier } = whyAndDue(T, lang, r.type, r.severity, d, r)
  return {
    action: action ?? (r.type === 'cve_detected' && isPackageAlert(d) ? packageAction(T, d) : actionText(T, r.type, d)),
    asset: r.hostname || r.ipAddress || T.unknownAsset,
    tier: tier as ReportRow['tier'], why, due, due_status,
    days_late: due_status === 'overdue' ? daysSince(r.dueAt) : null,
    handler: r.handler ?? null,
    handler_inactive: !!r.handlerInactive,
  }
}

/** Open alerts in the Alerts page's priority order; an older per-CVE alert joins its package's row on the same device. */
async function ranked(db: DB, tenantId: string | undefined, lang: Lang, cond: SQL | undefined, limit: number): Promise<ReportRow[]> {
  const T = storyText(lang)
  const rows = await openRows(db, tenantId, cond, [descPg(priorityExpr), descPg(events.lastSeen)], 400)
  const out: ReportRow[] = []
  const grouped = new Map<string, { idx: number; installed: string | null; fixes: unknown[]; count: number }>()
  for (const r of rows) {
    const d = (r.details ?? {}) as Record<string, unknown>
    const pkg = r.type === 'cve_detected' && !isPackageAlert(d) && typeof d.package_name === 'string' ? d.package_name : null
    const key = pkg ? `${r.assetId}|${pkg}` : null
    if (key && grouped.has(key)) {
      const g = grouped.get(key)!
      g.fixes.push(d.fix_versions); g.count++
      continue
    }
    if (out.length >= limit) continue
    out.push(toRow(r, lang))
    if (key) grouped.set(key, { idx: out.length - 1, installed: typeof d.package_version === 'string' ? d.package_version : null, fixes: [d.fix_versions], count: 1 })
  }
  for (const [key, g] of grouped) {
    const pkg = key.split('|').slice(1).join('|')
    const t = fixTarget(g.installed, g.fixes)
    out[g.idx]!.action = actionText(T, 'cve_detected', {}, { pkg: `${pkg}${g.installed ? ` ${g.installed}` : ''}`, to: t.to, count: g.count })
  }
  return out
}

/** The critical threats (P1 and P2) in the Alerts page's order. */
export function actNowList(db: DB, tenantId: string | undefined, lang: Lang, limit = 15): Promise<ReportRow[]> {
  return ranked(db, tenantId, lang, sql`${tierExpr} <= 2`, limit)
}

/** The first n open alerts in the Alerts page's order. */
export function topRisks(db: DB, tenantId: string | undefined, lang: Lang, n = 3): Promise<ReportRow[]> {
  return ranked(db, tenantId, lang, undefined, n)
}

/** The fixes past SLA (P1-P3) by handler: no one's first, then the most late. */
export async function pastSlaByOwner(db: DB, tenantId: string | undefined) {
  const rows = await db.select({
      handler: handlerExpr,
      inactive: sql<number | null>`max(${handlerInactiveExpr})`,
      late: sql<number>`count(*)`,
      p1: sql<number>`count(*) filter (where ${tierExpr} = 1)`,
      p2: sql<number>`count(*) filter (where ${tierExpr} = 2)`,
      p3: sql<number>`count(*) filter (where ${tierExpr} = 3)`,
      oldestDue: sql<string>`min(${dueAtExpr})`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(scopeOf(tenantId), isOpenEvent(), lateCond, sql`${tierExpr} <= 3`))
    .groupBy(sql`1`)
  const now = Date.now()
  return rows
    .map(r => ({ handler: r.handler ?? null, handler_inactive: !!r.inactive, late: Number(r.late), p1: Number(r.p1), p2: Number(r.p2), p3: Number(r.p3), oldest_days: daysSince(r.oldestDue, now) ?? 0 }))
    .sort((a, b) => (a.handler === null ? -1 : b.handler === null ? 1 : b.late - a.late || a.handler.localeCompare(b.handler)))
}

/** The fixes past SLA (P1-P3), longest late first. */
export async function longestLate(db: DB, tenantId: string | undefined, lang: Lang, n = 10): Promise<ReportRow[]> {
  const rows = await openRows(db, tenantId, and(lateCond, sql`${tierExpr} <= 3`), [sql`${dueAtExpr}`], n)
  return rows.map(r => toRow(r, lang))
}

/** The Alerts "SLA due in 7 days" view: how many, and the first n by due date. */
export async function dueSoon(db: DB, tenantId: string | undefined, lang: Lang, n = 10): Promise<{ count: number; items: ReportRow[] }> {
  const cond = sql`${dueAtExpr} between ${NOW_ISO} and ${isoShift('+7 days')}`
  const [rows, count] = await Promise.all([
    openRows(db, tenantId, cond, [sql`${dueAtExpr}`], n),
    db.select({ n: sql<number>`count(*)` }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scopeOf(tenantId), isOpenEvent(), cond)),
  ])
  return { count: Number(count[0]?.n ?? 0), items: rows.map(r => toRow(r, lang)) }
}

/** The devices with the most critical threats (P1 and P2), then the most fixes (P1-P3); reviews are not counted. */
export async function hotspots(db: DB, tenantId: string | undefined, n: number) {
  const rows = await db.select({
      hostname: assets.hostname, ipAddress: assets.ipAddress, internetFacing: assets.isInternetFacing,
      critical: sql<number>`count(*) filter (where ${tierExpr} <= 2)`,
      fixes: sql<number>`count(*)`,
      handlers: sql<number>`count(distinct ${ownerExpr})`,
      unassigned: sql<number>`count(*) filter (where ${unownedCondition})`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(scopeOf(tenantId), isOpenEvent(), sql`${tierExpr} <= 3`))
    .groupBy(assets.assetId)
    .orderBy(descPg(sql`count(*) filter (where ${tierExpr} <= 2)`), descPg(sql`count(*)`), sql`${assets.criticalityScore} DESC NULLS LAST`, assets.hostname)
    .limit(n)
  const T = storyText('en')
  return rows.map(r => ({
    asset: r.hostname || r.ipAddress || T.unknownAsset, internet_facing: !!r.internetFacing,
    critical_threats: Number(r.critical), fixes: Number(r.fixes), handlers: Number(r.handlers), unassigned: Number(r.unassigned),
  }))
}
