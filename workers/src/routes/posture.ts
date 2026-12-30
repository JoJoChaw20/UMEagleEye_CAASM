import { Hono } from 'hono'
import { eq, and, sql } from 'drizzle-orm'
import { inJson, descPg } from '../db/d1Sql'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { assets, events } from '../db/schema.d1'
import { isOpenEvent } from '../lib/eventStatus'
import { WEIGHTS, postureHistory, postureOf, riskByType } from '../services/postureScore'
import { inService } from '../lib/assetLifecycle'
import { weeklyView } from '../services/weekly'
import { compareWeeks, isoWeek } from '../lib/weekly'

const app = new Hono<{ Bindings: Env }>()

// ── GET /current ─────────────────────────────────────────────────
// The posture score, version 2 (services/postureScore.ts), with its parts, and the OPEN critical/high
// alert counts (open + in_progress), the same definition the Alerts page uses.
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

    // version 2 (services/postureScore.ts, docs/plans/2026-12-30-posture-score-v2.md): risk per device,
    // on time against the SLA, and coverage; the alert types carrying the most risk explain it
    const [p, contributors] = await Promise.all([postureOf(db, effectiveTenantId), riskByType(db, effectiveTenantId)])

    return c.json({
      overall_score: p.score,
      score_version: p.version,
      parts: { exposure: p.exposure, on_time: p.on_time, coverage: p.coverage },
      weights: WEIGHTS,
      coverage_parts: p.coverage_parts,
      act_now: p.act_now,
      risk_per_100_devices: p.risk_per_100_devices,
      assessed_assets: p.assessed_assets,
      top_types: contributors,
      total_assets,
      total_critical_assets,
      open_critical_events: criticalCount,
      open_high_events: highCount,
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

    const tenantIdParam = c.req.query('tenant_id')
    const effectiveTenantId = user.role === 'superadmin'
      ? (tenantIdParam ?? undefined)
      : (user.tenantId ?? undefined)

    // version 2 per day (services/postureScore.ts postureHistory): exposure and on time from the alerts open at
    // each day's end, coverage today's
    const days = await postureHistory(db, effectiveTenantId, limit, now)
    const items = days.map(({ at, parts }) => ({
      snapshot_id:     '00000000-0000-0000-0000-000000000000',
      overall_score:   parts.score,
      score_version:   parts.version,
      parts:           { exposure: parts.exposure, on_time: parts.on_time, coverage: parts.coverage },
      top_risks:       [],
      timestamp:       at.toISOString(),
    }))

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
