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
import { isPlatformReport, listReportMetas, putReportMeta, reportFileName, type ReportMeta } from '../services/reportStore'
import { identifyReports } from '../services/reportIdentify'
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
    await putReportMeta(c.env.KV_CACHE, meta)   // kept 13 months (services/reportStore.ts)

    return c.json({ message: 'Report generation queued', filename, report_type, r2_key: r2Key }, 202)
  } catch (err) {
    console.error('reports POST /generate error:', err)
    return c.json({ detail: 'Failed to queue report generation' }, 500)
  }
})

/** The form's report language: undefined when not sent, null when it is not one of ours (refused). */
function formLanguage(formData: FormData): string | undefined | null {
  const v = formData.get('language')
  if (v == null || v === '') return undefined
  return (LANGUAGES as readonly string[]).includes(String(v)) ? String(v) : null
}

/** An organisation's name now; null for none (the superadmin's own reports) or one since deleted. */
async function organisationName(env: Env, tenantId: string | null): Promise<string | null> {
  if (!tenantId) return null
  const [org] = await getDb(env).select({ name: tenants.name }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  return org?.name ?? null
}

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
    const language = formLanguage(formData)
    if (language === null) return c.json({ detail: 'Unknown report language' }, 400)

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
      language,
    }
    await putReportMeta(c.env.KV_CACHE, meta)   // kept 13 months (services/reportStore.ts)

    // the record itself: the page lists it at once (KV's list takes a few seconds to show a new key)
    return c.json({ filename, r2_key: r2Key, report: { ...meta, display_name: reportFileName(meta, await organisationName(c.env, tenantId)) } }, 201)
  } catch (err) {
    console.error('reports POST /upload error:', err)
    return c.json({ detail: 'Failed to upload report' }, 500)
  }
})

// ── The platform superadmin's own reports (Reports page, 1. My reports) ──
// What the superadmin downloads (the portfolio summary, or one organisation's report) is kept in the platform area,
// reports/platform/, with no organisation: no organisation lists it, and the superadmin may delete it. Inside the
// organisations the superadmin stays read-only (lib/actions.ts decide): it cannot store or delete their reports.
app.post('/platform/upload', authMiddleware, requireAction('report.view'), async (c) => {
  try {
    const user = c.get('user')
    if (user.role !== 'superadmin') return c.json({ detail: 'Only the platform superadmin keeps reports here' }, 403)
    const formData = await c.req.formData()
    const file = formData.get('pdf') as File | null
    const reportType = (formData.get('report_type') as string | null) ?? 'executive'
    if (!file || file.size === 0) return c.json({ detail: 'No PDF file provided' }, 400)
    if (!isReportType(reportType)) return c.json({ detail: 'Unknown report type' }, 400)
    const language = formLanguage(formData)
    if (language === null) return c.json({ detail: 'Unknown report language' }, 400)
    const title = String(formData.get('title') ?? '').replace(/\s+/g, ' ').trim().slice(0, 120)

    const filename = `platform_${reportType}_${Date.now()}.pdf`
    const r2Key = `reports/platform/${filename}`
    await c.env.REPORTS_BUCKET.put(r2Key, await file.arrayBuffer(), { httpMetadata: { contentType: 'application/pdf' } })
    const report: ReportMeta = {
      filename, report_type: reportType, created_at: new Date().toISOString(), r2_key: r2Key,
      tenant_id: null, scope: 'platform', title: title || undefined, requested_by: user.userId, status: 'completed', language,
    }
    await putReportMeta(c.env.KV_CACHE, report)
    // the record itself: the page lists it at once (KV's list takes a few seconds to show a new key)
    return c.json({ filename, r2_key: r2Key, report }, 201)
  } catch (err) {
    console.error('reports POST /platform/upload error:', err)
    return c.json({ detail: 'Failed to keep the report' }, 500)
  }
})

app.delete('/platform/:filename', authMiddleware, requireAction('report.view'), async (c) => {
  try {
    const user = c.get('user')
    if (user.role !== 'superadmin') return c.json({ detail: 'Only the platform superadmin deletes reports here' }, 403)
    const { filename } = c.req.param()
    const raw = await c.env.KV_CACHE.get(`report:${filename}`)
    const meta = raw ? JSON.parse(raw) as ReportMeta : null
    // an organisation's report is not the superadmin's to delete: as if it were not here
    if (!meta || !isPlatformReport(meta)) return c.json({ detail: 'Report not found' }, 404)
    await Promise.all([c.env.REPORTS_BUCKET.delete(meta.r2_key), c.env.KV_CACHE.delete(`report:${filename}`)])
    return c.json({ message: 'Report deleted' })
  } catch (err) {
    console.error('reports DELETE /platform error:', err)
    return c.json({ detail: 'Failed to delete report' }, 500)
  }
})

// ── GET /list ────────────────────────────────────────────────────
app.get('/list', authMiddleware, requireAction('report.view'), async (c) => {
  try {
    const user = c.get('user')

    // Every organisation's reports (tenant_id null, stored under global) are the superadmin's alone; anyone else sees
    // their own organisation's only
    const listed = (await listReportMetas(c.env.KV_CACHE))
      .filter((meta) => user.role === 'superadmin' || (meta.tenant_id && meta.tenant_id === user.tenantId))
    // the organisations' names now (id to name): what each report is named by, and what old PDFs are read for
    const orgs = new Map(listed.length
      ? (await getDb(c.env).select({ id: tenants.tenantId, name: tenants.name }).from(tenants)).map((t) => [t.id, t.name] as const)
      : [])
    // reports kept before their language and title were recorded: read once from the PDF (services/reportIdentify.ts)
    const identified = c.env.REPORTS_BUCKET && c.env.KV_CACHE
      ? await identifyReports(listed, { bucket: c.env.REPORTS_BUCKET, kv: c.env.KV_CACHE, names: [...orgs.values()] })
      : listed
    // "<organisation>_<file>", old reports included (services/reportStore.ts reportFileName)
    const reportMetas = identified.map((m) => ({ ...m, display_name: reportFileName(m, m.tenant_id ? orgs.get(m.tenant_id) ?? null : null) }))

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

    // downloaded as "<organisation>_<file>" (services/reportStore.ts reportFileName); the stored name stays
    const name = reportFileName({ filename, tenant_id: meta.tenant_id }, await organisationName(c.env, meta.tenant_id))
    const buffer = await obj.arrayBuffer()
    return c.newResponse(buffer, 200, {
      'Content-Type': 'application/pdf',
      'Content-Disposition': `attachment; filename="${name.replace(/[^\x20-\x7e]/g, '_')}"; filename*=UTF-8''${encodeURIComponent(name).replace(/['()*]/g, (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`)}`,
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
