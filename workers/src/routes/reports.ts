import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { eq, and, gte, sql, or, desc } from 'drizzle-orm'
import { inService } from '../lib/assetLifecycle'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { isOpenEvent } from '../lib/eventStatus'
import { assets, events, postureMetrics, advisories, ctiIndicators, scanResults, sboms, tenants, users } from '../db/schema.d1'
import { buildReportData } from '../services/reportData'
import { listReportMetas } from '../services/reportStore'
import type { PortfolioRow } from '../services/reportPortfolio'
import { csvFile } from '../lib/csv'
import { isReportType } from '../lib/reportPeriod'
import { LANGUAGES, langOf } from '../lib/language'
import { postureOf } from '../services/postureScore'

const app = new Hono<{ Bindings: Env }>()


// ── GET /data — synchronous report data for browser-side PDF ─────
app.get('/data', authMiddleware, requireAction('report.view'), async (c) => {
  try {
    const user = c.get('user')
    if (user.role !== 'superadmin' && !user.tenantId) return c.json({ detail: 'Your account is not part of an organisation' }, 403)
    const db   = getDb(c.env)
    // the superadmin's organisation picker chooses whose report it is (empty: every organisation); others always their own
    const tenantId = user.role === 'superadmin' ? (c.req.query('tenant_id') || undefined) : (user.tenantId ?? undefined)
    const type = c.req.query('type') ?? 'executive'
    if (!isReportType(type)) return c.json({ detail: 'Unknown report type' }, 400)
    // an id that names no organisation would give an empty report titled "every organisation"
    if (user.role === 'superadmin' && tenantId) {
      const [org] = await db.select({ id: tenants.tenantId }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
      if (!org) return c.json({ detail: 'Organisation not found' }, 404)
    }
    return c.json(await buildReportData(db, tenantId, type, c.env.KV_CACHE, langOf(c.req.query('lang'))))
  } catch (err) {
    console.error('reports GET /data error:', err)
    return c.json({ detail: 'Failed to fetch report data' }, 500)
  }
})

// ── GET /portfolio.csv — the portfolio summary as a spreadsheet ──
// The platform superadmin's alone: the same rows, in the same order, as the All tenants PDF (services/reportPortfolio.ts),
// with the period on each row so the file stands on its own. No device name or username, as in the PDF.
const LEVEL_WORD = { critical: 'Critical', elevated: 'Needs attention', stable: 'Stable' } as const
const PORTFOLIO_COLUMNS: [string, (r: PortfolioRow) => unknown][] = [
  ['Organisation', (r) => r.organisation], ['Situation', (r) => LEVEL_WORD[r.level]],
  ['Posture', (r) => r.posture], ['Posture at period start', (r) => r.posture_then],
  ['Critical threats', (r) => r.critical_threats], ['Most urgent', (r) => r.most_urgent],
  ['Fixes past SLA', (r) => r.fixes_past_sla], ['Fixes past SLA with no one assigned', (r) => r.fixes_past_sla_unassigned],
  ['SLA attainment %', (r) => r.sla_attainment_pct], ['SLA attainment % (period before)', (r) => r.sla_attainment_then],
  ['Fixed on time %', (r) => r.on_time_pct], ['New', (r) => r.opened], ['Closed', (r) => r.closed],
  ['Backlog change', (r) => r.opened - r.closed], ['Estate watched', (r) => r.estate_watched], ['Devices', (r) => r.devices],
  ['Last device data', (r) => r.last_data], ['Last report of this type', (r) => r.last_report],
]

app.get('/portfolio.csv', authMiddleware, requireAction('report.view'), async (c) => {
  try {
    const user = c.get('user')
    if (user.role !== 'superadmin') return c.json({ detail: 'Only the platform superadmin can export the portfolio summary' }, 403)
    const type = c.req.query('type') ?? 'executive'
    if (!isReportType(type)) return c.json({ detail: 'Unknown report type' }, 400)
    const data = await buildReportData(getDb(c.env), undefined, type, c.env.KV_CACHE)
    const p = data.period
    const rows = (data.portfolio?.tenants ?? []).map((r) => [...PORTFOLIO_COLUMNS.map(([, get]) => get(r)), p.start, p.end])
    const day = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kuala_Lumpur' })
    return new Response(csvFile([...PORTFOLIO_COLUMNS.map(([h]) => h), 'Period start', 'Period end'], rows), {
      headers: { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="portfolio-summary-${type}-${day}.csv"` },
    })
  } catch (err) {
    console.error('reports GET /portfolio.csv error:', err)
    return c.json({ detail: 'Failed to export the portfolio summary' }, 500)
  }
})

// ── POST /generate ───────────────────────────────────────────────
const generateSchema = z.object({
  report_type: z.enum(['weekly', 'monthly', 'executive']),
  // the report's language (lib/language.ts); the requester's own language when not given
  language: z.enum(LANGUAGES).optional(),
})

app.post('/generate', authMiddleware, requireAction('report.generate'), zValidator('json', generateSchema), async (c) => {
  try {
    const user = c.get('user')
    const { report_type } = c.req.valid('json')
    const [me] = await getDb(c.env).select({ language: users.language }).from(users).where(eq(users.userId, user.userId)).limit(1)
    const language = c.req.valid('json').language ?? langOf(me?.language)

    const filename = `report_${report_type}_${Date.now()}.pdf`  // consumer honours this filename
    const r2Key = `reports/${user.tenantId ?? 'global'}/${filename}`

    // Queue report generation
    await c.env.REPORT_QUEUE.send({
      type:        'report',
      reportType:  report_type,
      filename,
      r2Key,
      tenantId:    user.tenantId ?? undefined,
      requestedBy: user.userId,
      language,
    })

    // Store metadata in KV for listing
    const meta = {
      filename,
      report_type,
      language,
      created_at: new Date().toISOString(),
      r2_key: r2Key,
      tenant_id: user.tenantId ?? null,
      requested_by: user.userId,
      status: 'queued',
    }
    await c.env.KV_CACHE.put(`report:${filename}`, JSON.stringify(meta), { expirationTtl: 60 * 60 * 24 * 90 }) // 90 days

    return c.json({ message: 'Report generation queued', filename, report_type, r2_key: r2Key }, 202)
  } catch (err) {
    console.error('reports POST /generate error:', err)
    return c.json({ detail: 'Failed to queue report generation' }, 500)
  }
})

// ── POST /upload — receive PDF blob from browser, store in R2 ────
app.post('/upload', authMiddleware, requireAction('report.generate'), async (c) => {
  try {
    const user = c.get('user')
    const formData = await c.req.formData()
    const file = formData.get('pdf') as File | null
    const reportType = (formData.get('report_type') as string | null) ?? 'executive'

    if (!file || file.size === 0) {
      return c.json({ detail: 'No PDF file provided' }, 400)
    }
    if (!isReportType(reportType)) return c.json({ detail: 'Unknown report type' }, 400)

    // Stored under the uploader's organisation. The platform superadmin is read-only inside organisations (lib/actions.ts
    // decide), so it never reaches here: it builds and downloads a report without storing it (design §13.4, ruling 31 Dec).
    const tenantId: string | null = user.tenantId ?? null

    const filename = `report_${reportType}_${Date.now()}.pdf`
    const r2Key = `reports/${tenantId ?? 'global'}/${filename}`

    const buffer = await file.arrayBuffer()
    await c.env.REPORTS_BUCKET.put(r2Key, buffer, {
      httpMetadata: { contentType: 'application/pdf' },
    })

    const meta = {
      filename,
      report_type: reportType,
      created_at: new Date().toISOString(),
      r2_key: r2Key,
      tenant_id: tenantId,
      requested_by: user.userId,
      status: 'completed',
    }
    await c.env.KV_CACHE.put(`report:${filename}`, JSON.stringify(meta), {
      expirationTtl: 90 * 24 * 3600,
    })

    return c.json({ filename, r2_key: r2Key }, 201)
  } catch (err) {
    console.error('reports POST /upload error:', err)
    return c.json({ detail: 'Failed to upload report' }, 500)
  }
})

// ── GET /list ────────────────────────────────────────────────────
app.get('/list', authMiddleware, requireAction('report.view'), async (c) => {
  try {
    const user = c.get('user')

    // Every organisation's reports (tenant_id null, stored under global) are the superadmin's alone; anyone else sees
    // their own organisation's only
    const reportMetas = (await listReportMetas(c.env.KV_CACHE))
      .filter((meta) => user.role === 'superadmin' || (meta.tenant_id && meta.tenant_id === user.tenantId))

    // Sort by created_at descending
    reportMetas.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())

    return c.json({ total: reportMetas.length, reports: reportMetas })
  } catch (err) {
    console.error('reports GET /list error:', err)
    return c.json({ detail: 'Failed to list reports' }, 500)
  }
})

// ── GET /download/:filename ──────────────────────────────────────
app.get('/download/:filename', authMiddleware, requireAction('report.download'), async (c) => {
  try {
    const user = c.get('user')
    const { filename } = c.req.param()

    // Look up metadata from KV
    const raw = await c.env.KV_CACHE.get(`report:${filename}`)
    if (!raw) {
      return c.json({ detail: 'Report not found' }, 404)
    }

    const meta = JSON.parse(raw) as { r2_key: string; tenant_id: string | null }

    // Tenant check
    if (user.role !== 'superadmin' && user.tenantId && meta.tenant_id !== user.tenantId) {
      return c.json({ detail: 'Report not found' }, 404)
    }

    // Fetch from R2
    const obj = await c.env.REPORTS_BUCKET.get(meta.r2_key)
    if (!obj) {
      return c.json({ detail: 'Report file not yet available or still processing — try again in a few seconds.' }, 404)
    }

    const buffer = await obj.arrayBuffer()
    return c.newResponse(buffer, 200, {
      'Content-Type': 'application/pdf',
      'Content-Disposition': `attachment; filename="${filename}"`,
      'Content-Length': String(buffer.byteLength),
    })
  } catch (err) {
    console.error('reports GET /download error:', err)
    return c.json({ detail: 'Failed to download report' }, 500)
  }
})

// ── DELETE /delete/:filename ─────────────────────────────────────
app.delete('/delete/:filename', authMiddleware, requireAction('report.delete'), async (c) => {
  try {
    const user = c.get('user')
    const { filename } = c.req.param()

    const raw = await c.env.KV_CACHE.get(`report:${filename}`)
    if (!raw) {
      return c.json({ detail: 'Report not found' }, 404)
    }

    const meta = JSON.parse(raw) as { r2_key: string; tenant_id: string | null }

    if (user.role !== 'superadmin' && user.tenantId && meta.tenant_id !== user.tenantId) {
      return c.json({ detail: 'Report not found' }, 404)
    }

    await Promise.all([
      c.env.REPORTS_BUCKET.delete(meta.r2_key),
      c.env.KV_CACHE.delete(`report:${filename}`),
    ])

    return c.json({ message: 'Report deleted' })
  } catch (err) {
    console.error('reports DELETE /delete error:', err)
    return c.json({ detail: 'Failed to delete report' }, 500)
  }
})

// ── POST /snapshot ───────────────────────────────────────────────
app.post('/snapshot', authMiddleware, requireAction('report.snapshot'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)

    const tenantCondition =
      user.role !== 'superadmin' && user.tenantId ? eq(assets.tenantId, user.tenantId) : undefined

    const assetRows = await db
      .select({ assetId: assets.assetId, criticalityScore: assets.criticalityScore })
      .from(assets)
      .where(and(tenantCondition, inService()))   // retired, lost and disposed assets do not count

    const total_assets = assetRows.length
    const total_critical_assets = assetRows.filter((a) => (a.criticalityScore ?? 0) >= 8).length

    let criticalCount = 0
    let topRisks: unknown[] = []

    if (total_assets > 0) {
      // the in-service assets of the tenant, as a join (a list of their ids would be one parameter per asset: D1 allows 100)
      const scoped = and(tenantCondition, inService())

      const [critResult, topRiskRows] = await Promise.all([
        db
          .select({ count: sql<number>`count(*)` })
          .from(events)
          .innerJoin(assets, eq(events.assetId, assets.assetId))
          .where(and(scoped, isOpenEvent(), eq(events.severity, 'critical'))),
        db
          .select({
            eventId: events.eventId,
            severity: events.severity,
            eventType: events.eventType,
            assetId: events.assetId,
          })
          .from(events)
          .innerJoin(assets, eq(events.assetId, assets.assetId))
          .where(and(scoped, isOpenEvent(), eq(events.severity, 'critical')))
          .limit(5),
      ])

      criticalCount = critResult[0]?.count ?? 0
      topRisks = topRiskRows
    }

    // the posture score as the dashboard shows it, version 2 (services/postureScore.ts)
    const score = (await postureOf(db, user.role !== 'superadmin' ? (user.tenantId ?? undefined) : undefined)).score

    const [snapshot] = await db
      .insert(postureMetrics)
      .values({
        tenantId: user.tenantId ?? null,
        overallScore: score,
        totalAssets: total_assets,
        totalCriticalAssets: total_critical_assets,
        openCriticalEvents: criticalCount,
        topRisks,
      })
      .returning()

    return c.json({ message: 'Snapshot saved', snapshot }, 201)
  } catch (err) {
    console.error('reports POST /snapshot error:', err)
    return c.json({ detail: 'Failed to save posture snapshot' }, 500)
  }
})

export default app
