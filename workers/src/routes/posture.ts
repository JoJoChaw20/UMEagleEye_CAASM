import { Hono } from 'hono'
import { eq, and, gte, sql, isNull, or, ne } from 'drizzle-orm'
import { inJson, descPg } from '../db/d1Sql'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { assets, events } from '../db/schema.d1'
import { isOpenEvent, postureScore } from '../lib/eventStatus'
import { inService } from '../lib/assetLifecycle'
import { weeklyView } from '../services/weekly'
import { compareWeeks, isoWeek } from '../lib/weekly'

const app = new Hono<{ Bindings: Env }>()

// ── GET /current ─────────────────────────────────────────────────
// Counts OPEN critical/high alerts (open + in_progress) — the same definition
// the Alerts page, /history and the nightly snapshot use.
app.get('/current', authMiddleware, requireAction('dashboard.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)

    const tenantIdParam = c.req.query('tenant_id')
    const effectiveTenantId = user.role === 'superadmin'
      ? (tenantIdParam ?? undefined)
      : (user.tenantId ?? undefined)
    const tenantCondition = effectiveTenantId ? eq(assets.tenantId, effectiveTenantId) : undefined

    const assetRows = await db
      .select({
        assetId: assets.assetId,
        criticalityScore: assets.criticalityScore,
      })
      .from(assets)
      .where(and(tenantCondition, inService()))   // retired, lost and disposed assets do not count

    const total_assets = assetRows.length
    const total_critical_assets = assetRows.filter((a) => (a.criticalityScore ?? 0) >= 8).length
    const highCriticalityPercent = total_assets > 0 ? total_critical_assets / total_assets : 0

    let criticalCount = 0
    let highCount = 0
    let topRisks: Array<{ event_id: string; severity: string; event_type: string; asset_id: string }> = []
    let sevRows: Array<{ severity: string; eventType: string; count: number }> = []

    if (total_assets > 0) {
      const scoped = and(tenantCondition, isOpenEvent())

      const [sevTypeRows, topRiskRows] = await Promise.all([
        // by severity and alert type: the counts the score uses, and what they are made of
        db
          .select({ severity: events.severity, eventType: events.eventType, count: sql<number>`count(*)` })
          .from(events)
          .innerJoin(assets, eq(events.assetId, assets.assetId))
          .where(and(scoped, inJson(events.severity, ['critical', 'high'])))
          .groupBy(events.severity, events.eventType),
        db
          .select({
            eventId: events.eventId,
            severity: events.severity,
            eventType: events.eventType,
            assetId: events.assetId,
          })
          .from(events)
          .innerJoin(assets, eq(events.assetId, assets.assetId))
          .where(and(scoped, eq(events.severity, 'critical')))
          .orderBy(descPg(events.lastSeen))
          .limit(5),
      ])

      sevRows = sevTypeRows
      criticalCount = sevRows.filter(r => r.severity === 'critical').reduce((s, r) => s + r.count, 0)
      highCount = sevRows.filter(r => r.severity === 'high').reduce((s, r) => s + r.count, 0)
      topRisks = topRiskRows.map((r) => ({
        event_id: r.eventId,
        severity: r.severity,
        event_type: r.eventType,
        asset_id: r.assetId,
      }))
    }

    const score = postureScore(criticalCount, highCount, total_assets, total_critical_assets)

    // What makes up the score (lib/eventStatus.ts postureScore: 100 minus these), so an analyst can explain
    // the number: every rule, also one that takes nothing off, with its count, points per item, cap and the
    // alert types behind the count. 100 + the impacts = the score (before the 0-100 clamp, which they never pass).
    const typesOf = (sev: string) => sevRows.filter(r => r.severity === sev)
      .sort((a, b) => b.count - a.count).slice(0, 3)
      .map(r => ({ event_type: r.eventType, count: r.count }))
    const criticalPercent = Math.round(highCriticalityPercent * 100)
    const score_drivers = [
      { key: 'critical_alerts', label: `${criticalCount} open critical alert${criticalCount === 1 ? '' : 's'}`,
        count: criticalCount, per: 5, max: 40, impact: -Math.min(criticalCount * 5, 40), top_types: typesOf('critical') },
      { key: 'high_alerts', label: `${highCount} open high alert${highCount === 1 ? '' : 's'}`,
        count: highCount, per: 2, max: 20, impact: -Math.min(highCount * 2, 20), top_types: typesOf('high') },
      { key: 'critical_assets', label: `${criticalPercent}% of assets are of critical importance (limit 20%)`,
        count: total_critical_assets, percent: criticalPercent, limit_percent: 20, max: 10,
        impact: highCriticalityPercent > 0.2 ? -10 : 0 },
    ]

    return c.json({
      overall_score: score,
      total_assets,
      total_critical_assets,
      open_critical_events: criticalCount,
      open_high_events: highCount,
      score_drivers,
      top_risks: topRisks,
    })
  } catch (err) {
    console.error('posture GET /current error:', err)
    return c.json({ detail: 'Failed to compute posture' }, 500)
  }
})

// ── GET /history ─────────────────────────────────────────────────
app.get('/history', authMiddleware, requireAction('dashboard.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)

    const raw   = c.req.query('limit') ?? c.req.query('days') ?? '14'
    const limit = Math.min(365, Math.max(1, parseInt(raw)))
    const now   = new Date()
    const since = new Date(now)
    since.setDate(since.getDate() - limit)

    const tenantIdParam = c.req.query('tenant_id')
    const effectiveTenantId = user.role === 'superadmin'
      ? (tenantIdParam ?? undefined)
      : (user.tenantId ?? undefined)
    const tenantCondition = effectiveTenantId ? eq(assets.tenantId, effectiveTenantId) : undefined

    // 2 bulk queries — no per-day loops. An alert counts on a day if it was
    // open at that day's end (raised by then, not yet closed); false positives
    // never count.
    const [allAssets, seriousEvents] = await Promise.all([
      db.select({ criticalityScore: assets.criticalityScore, createdAt: assets.createdAt })
        .from(assets)
        .where(and(tenantCondition, inService())),
      db.select({ severity: events.severity, firstSeen: events.firstSeen, resolvedAt: events.resolvedAt })
        .from(events)
        .innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(and(
          tenantCondition,
          inJson(events.severity, ['critical', 'high']),
          ne(events.status, 'false_positive'),
          or(isNull(events.resolvedAt), gte(events.resolvedAt, since)),
        )),
    ])

    const openAt = (sev: 'critical' | 'high', t: number) => seriousEvents.filter(e =>
      e.severity === sev
      && new Date(e.firstSeen).getTime() <= t
      && (!e.resolvedAt || new Date(e.resolvedAt).getTime() > t)).length

    const items = []
    for (let i = limit - 1; i >= 0; i--) {
      const dayEnd = new Date(now)
      dayEnd.setDate(dayEnd.getDate() - i)
      dayEnd.setHours(23, 59, 59, 999)
      const dayEndMs = Math.min(dayEnd.getTime(), now.getTime())

      const dayAssets   = allAssets.filter(a => a.createdAt && new Date(a.createdAt).getTime() <= dayEndMs)
      const totalAssets = dayAssets.length
      const totalCriticalAssets = dayAssets.filter(a => (a.criticalityScore ?? 0) >= 8).length
      const critCount   = openAt('critical', dayEndMs)
      const highCount   = openAt('high', dayEndMs)

      items.push({
        snapshot_id:           '00000000-0000-0000-0000-000000000000',
        overall_score:         postureScore(critCount, highCount, totalAssets, totalCriticalAssets),
        total_assets:          totalAssets,
        total_critical_assets: totalCriticalAssets,
        open_critical_events:  critCount,
        open_high_events:      highCount,
        top_risks:             [],
        timestamp:             dayEnd.toISOString(),
      })
    }

    return c.json({ items })
  } catch (err) {
    console.error('posture GET /history error:', err)
    return c.json({ detail: 'Failed to fetch posture history' }, 500)
  }
})

// ── GET /weekly ──────────────────────────────────────────────────
// A tenant's weekly history (services/weekly.ts), shown as a card on the Alerts page: its recorded weeks
// newest first, this week so far, and the last finished week against the one before. Per tenant: the
// platform superadmin names one.
app.get('/weekly', authMiddleware, requireAction('alert.view', 'dashboard.view'), async (c) => {
  try {
    const user = c.get('user')
    const tenantId = user.role === 'superadmin' ? c.req.query('tenant_id') : user.tenantId
    if (!tenantId) return c.json({ detail: 'Choose a tenant to see its weekly history' }, 400)
    const weeks = Math.min(52, Math.max(1, parseInt(c.req.query('weeks') ?? '12') || 12))
    const view = await weeklyView(getDb(c.env), tenantId, weeks)
    const last = view.weeks[0]?.metrics ?? null
    const before = view.weeks[1]?.metrics ?? null
    return c.json({
      ...view,
      weeks: view.weeks.map((w) => ({ ...w, iso_week: isoWeek(w.week_start) })),
      current: { ...view.current, iso_week: isoWeek(view.current.week_start) },
      // the last finished week against the one before it
      vs_last_week: last ? compareWeeks(last, before) : [],
    })
  } catch (err) {
    console.error('posture GET /weekly error:', err)
    return c.json({ detail: 'Failed to fetch weekly history' }, 500)
  }
})

export default app
