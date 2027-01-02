/**
 * UMEagleEye Workers — SBOM routes
 * Serves SBOM list, stats, single record, and dependency data from D1.
 */

import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { createMiddleware } from 'hono/factory'
import { z } from 'zod'
import { eq, and, isNull, sql, count } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { ciLike, descPg, inJson, jsonMerge, jx, rawStatement, jsonChunks, rows as sqlRows } from '../db/d1Sql'
import { sboms, dependencies, assets, scanResults, agents, tenants, events } from '../db/schema.d1'
import { NOW_ISO } from '../db/d1Sql'
import { dueAtExpr, tierExpr } from '../lib/priority'
import { isOpenEvent, unownedCondition } from '../lib/eventStatus'
import { slaPolicy, slaPolicyAcross } from '../lib/alertRank'
import { buildPackageMap, planPackageBaselineCompletion, type AssetBaseline } from '../services/drift'
import { cveIntelFor, linkCveIndicators, type CveIntel } from '../services/threatIntel'
import { matchIocs } from '../services/iocMatch'
import { isStoredInR2, isDocumentOmitted, licenseNames, sbomObjectKey, sbomSummary } from '../lib/sbomStore'
import { D1_VALUE_TARGET, jsonBytes } from '../lib/valueSize'
import { computerState, SBOM_STALE_HOURS } from '../lib/sbomCoverage'
import { mapSeverity } from '../lib/riskScore'
import { timingSafeEqualStr } from '../lib/mfa'
import { findingKey, planPackageAlerts, type Finding } from '../lib/packageAlerts'
import { loadAlerts, loadPresentFindings, planSettings, planStatements, runBatches } from '../services/packageAlerts'

const app = new Hono<{ Bindings: Env }>()

type User = { role: string; tenantId?: string | null }

/** The SBOM if this user may see it (its asset is in their tenant; superadmins see all). */
async function visibleSbom(db: ReturnType<typeof getDb>, user: User, sbomId: string) {
  const [row] = await db.select({ sbom: sboms, tenantId: assets.tenantId })
    .from(sboms).innerJoin(assets, eq(assets.assetId, sboms.assetId))
    .where(eq(sboms.sbomId, sbomId)).limit(1)
  if (!row) return null
  if (user.role !== 'superadmin' && row.tenantId !== user.tenantId) return null
  return row.sbom
}

function componentCountOf(raw: Record<string, unknown>): number | null {
  return typeof raw.component_count === 'number'
    ? raw.component_count
    : Array.isArray(raw.components) ? (raw.components as unknown[]).length : null
}

// ── GET /stats/summary ───────────────────────────────────────────
// Must be defined BEFORE /:sbomId to avoid being swallowed by the param route
app.get('/stats/summary', authMiddleware, requireAction('sbom.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)

    const tenantIdParam = c.req.query('tenant_id')
    const effectiveTenantId = user.role === 'superadmin'
      ? (tenantIdParam ?? undefined)
      : (user.tenantId ?? undefined)

    // Tenant-scoped: only the SBOMs of the tenant's assets (a subquery, not a list of ids: a tenant has thousands)
    const scope = effectiveTenantId
      ? db.select({ id: assets.assetId }).from(assets).where(eq(assets.tenantId, effectiveTenantId))
      : undefined
    const sbomWhere = scope ? sql`${sboms.assetId} IN ${scope}` : undefined
    const depJoinFilter = scope
      ? and(eq(dependencies.sbomId, sboms.sbomId), sbomWhere)
      : eq(dependencies.sbomId, sboms.sbomId)

    const [totalSboms, totalDeps, assetsWithSbom, latestRow, pmRows] = await Promise.all([
      sbomWhere
        ? db.select({ n: count() }).from(sboms).where(sbomWhere)
        : db.select({ n: count() }).from(sboms),
      scope
        ? db.select({ n: count() }).from(dependencies).innerJoin(sboms, depJoinFilter)
        : db.select({ n: count() }).from(dependencies),
      sbomWhere
        ? db.select({ n: sql<number>`count(distinct ${sboms.assetId})` }).from(sboms).where(sbomWhere)
        : db.select({ n: sql<number>`count(distinct ${sboms.assetId})` }).from(sboms),
      sbomWhere
        ? db.select({ t: sboms.generatedAt }).from(sboms).where(sbomWhere).orderBy(descPg(sboms.generatedAt)).limit(1)
        : db.select({ t: sboms.generatedAt }).from(sboms).orderBy(descPg(sboms.generatedAt)).limit(1),
      scope
        ? db.select({ pm: dependencies.packageManager, n: count() }).from(dependencies).innerJoin(sboms, depJoinFilter).groupBy(dependencies.packageManager)
        : db.select({ pm: dependencies.packageManager, n: count() }).from(dependencies).groupBy(dependencies.packageManager),
    ])

    const byPm: Record<string, number> = {}
    for (const row of pmRows) byPm[row.pm ?? 'system'] = Number(row.n)

    return c.json({
      total_sboms: Number(totalSboms[0]?.n ?? 0),
      total_dependencies: Number(totalDeps[0]?.n ?? 0),
      assets_scanned: Number(assetsWithSbom[0]?.n ?? 0),
      by_package_manager: byPm,
      latest_scan: latestRow[0]?.t ?? null,
    })
  } catch (err) {
    console.error('sbom stats error:', err)
    return c.json({ detail: 'Failed to fetch SBOM stats' }, 500)
  }
})

// ── GET /scans/active ───────────────────────────────────────────
// Restores visible progress after navigation or a browser refresh.
// Must remain above /:sbomId so "scans" is not treated as an SBOM UUID.
app.get('/scans/active', authMiddleware, requireAction('sbom.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const tenantIdParam = c.req.query('tenant_id')
    const effectiveTenantId = user.role === 'superadmin'
      ? (tenantIdParam ?? undefined)
      : (user.tenantId ?? undefined)

    const conditions = [
      eq(scanResults.scanType, 'sbom'),
      inJson(scanResults.status, ['pending', 'running']),
    ]
    if (effectiveTenantId) conditions.push(eq(scanResults.tenantId, effectiveTenantId))

    const rows = await db
      .select({
        scanId: scanResults.scanId,
        assetId: scanResults.subnet,
        status: scanResults.status,
        startedAt: scanResults.startedAt,
        completedAt: scanResults.completedAt,
        failureReason: scanResults.failureReason,
      })
      .from(scanResults)
      .where(and(...conditions))
      .orderBy(descPg(scanResults.startedAt))
      .limit(100)

    return c.json({
      items: rows.map(row => ({
        scan_id: row.scanId,
        asset_id: row.assetId,
        status: row.status,
        started_at: row.startedAt,
        completed_at: row.completedAt,
        failure_reason: row.failureReason,
      })),
    })
  } catch (err) {
    console.error('active SBOM scans error:', err)
    return c.json({ detail: 'Failed to fetch active SBOM scans' }, 500)
  }
})

// ── GET / ────────────────────────────────────────────────────────
app.get('/', authMiddleware, requireAction('sbom.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)

    const page = Math.max(1, parseInt(c.req.query('page') ?? '1'))
    const pageSize = Math.min(100, Math.max(1, parseInt(c.req.query('page_size') ?? '15')))
    const offset = (page - 1) * pageSize
    const assetIdFilter = c.req.query('asset_id')

    // Build conditions: if not superadmin, scope to tenant via asset join
    const conditions = []
    if (assetIdFilter) conditions.push(eq(sboms.assetId, assetIdFilter))

    // For tenant scoping we join assets
    let rows: typeof sboms.$inferSelect[]
    let total = 0

    const tenantIdParam = c.req.query('tenant_id')
    const effectiveTenantId = user.role === 'superadmin'
      ? (tenantIdParam ?? undefined)
      : (user.tenantId ?? undefined)

    if (effectiveTenantId) {
      // Scope by tenant: the SBOMs of the tenant's assets (a subquery, not a list of ids)
      const scopedConditions = [...conditions, sql`${sboms.assetId} IN ${db.select({ id: assets.assetId }).from(assets).where(eq(assets.tenantId, effectiveTenantId))}`]
      const [data, cnt] = await Promise.all([
        db.select().from(sboms).where(and(...scopedConditions)).orderBy(descPg(sboms.generatedAt)).limit(pageSize).offset(offset),
        db.select({ n: count() }).from(sboms).where(and(...scopedConditions)),
      ])
      rows = data
      total = Number(cnt[0]?.n ?? 0)
    } else {
      const whereClause = conditions.length > 0 ? and(...conditions) : undefined
      const [data, cnt] = await Promise.all([
        db.select().from(sboms).where(whereClause).orderBy(descPg(sboms.generatedAt)).limit(pageSize).offset(offset),
        db.select({ n: count() }).from(sboms).where(whereClause),
      ])
      rows = data
      total = Number(cnt[0]?.n ?? 0)
    }

    // The computer each SBOM belongs to, for the table (one query for the page).
    const pageAssetIds = [...new Set(rows.map(r => r.assetId))]
    const assetRows = pageAssetIds.length
      ? await db.select({ assetId: assets.assetId, hostname: assets.hostname, ip: assets.ipAddress })
          .from(assets).where(inJson(assets.assetId, pageAssetIds))
      : []
    const assetById = new Map(assetRows.map(a => [a.assetId, a]))

    const items = rows.map(s => {
      const raw = (s.rawData ?? {}) as Record<string, unknown>
      const asset = assetById.get(s.assetId)
      return {
        sbom_id: s.sbomId,
        asset_id: s.assetId,
        asset_hostname: asset?.hostname ?? null,
        asset_ip: asset?.ip ?? null,
        format: s.format,
        format_version: s.formatVersion,
        tool_used: s.toolUsed,
        generated_by: raw.generated_by ?? null,
        stored_in_r2: isStoredInR2(raw),
        scope: Array.isArray(raw.scope) ? raw.scope : [],
        run: raw.run ?? null,          // how the agent built it (2.2.6+), see sbomSummary
        generated_at: s.generatedAt,
        component_count: componentCountOf(raw),
      }
    })

    return c.json({ items, total, page, page_size: pageSize })
  } catch (err) {
    console.error('sbom list error:', err)
    return c.json({ detail: 'Failed to fetch SBOMs' }, 500)
  }
})

// ── GET /computers ───────────────────────────────────────────────
// The SBOM page's main list: one row per computer, i.e. every asset with a computer's agent
// (kind host: a phone's app and the network agent build no SBOM) plus any other asset that has an SBOM. Computers with an agent but no SBOM are
// listed too (coverage). Each row carries its SBOM summary, its open CVE alerts and its
// latest SBOM job. Query: tenant_id (superadmin). Defined BEFORE /:sbomId.
app.get('/computers', authMiddleware, requireAction('sbom.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const tenantId = user.role === 'superadmin' ? (c.req.query('tenant_id') || null) : (user.tenantId ?? null)
    if (user.role !== 'superadmin' && !tenantId) return c.json({ items: [], stale_hours: SBOM_STALE_HOURS })
    const inTenant = tenantId ? sql`a.tenant_id = ${tenantId}` : sql`true`

    // Each per-computer "latest" is found by a correlated subquery on its key (the Postgres LATERAL joins); the counts are
    // grouped once over the listed computers.
    type ComputerRow = Record<string, unknown> & { run: unknown; scope: unknown; component_count: number | null }
    const result = await sqlRows<ComputerRow>(db, sql`
      WITH comp AS (
        SELECT g.host_asset_id AS asset_id FROM agents g JOIN assets a ON a.asset_id = g.host_asset_id
          WHERE g.retired_at IS NULL AND g.kind = 'host' AND ${inTenant}
        UNION
        SELECT s.asset_id FROM sboms s JOIN assets a ON a.asset_id = s.asset_id WHERE ${inTenant}
        UNION
        -- a computer with an open package alert but no SBOM or agent now (its SBOM deleted, its agent retired): listed, so
        -- the page counts every open package alert the Alerts page shows
        SELECT e.asset_id FROM events e JOIN assets a ON a.asset_id = e.asset_id
          WHERE e.event_type = 'cve_detected' AND e.status IN ('open', 'in_progress') AND ${inTenant}
      ),
      -- CVEs: the present findings of open package alerts
      cve AS (
        SELECT f.asset_id, count(DISTINCT f.cve_id) AS n_open,
               count(DISTINCT f.cve_id) FILTER (WHERE f.severity = 'critical') AS n_critical,
               count(DISTINCT f.cve_id) FILTER (WHERE f.severity = 'high') AS n_high,
               count(DISTINCT f.cve_id) FILTER (WHERE f.kev) AS n_kev
        FROM cve_findings f JOIN events e ON e.event_id = f.event_id
        WHERE f.asset_id IN (SELECT asset_id FROM comp) AND f.fixed_at IS NULL AND NOT f.dismissed AND e.status IN ('open', 'in_progress')
        GROUP BY f.asset_id
      ),
      -- waiting for a fix: present findings with no alert, or whose alert was resolved until a fix ships (lib/packageAlerts.ts)
      waiting AS (
        SELECT f.asset_id, count(DISTINCT f.cve_id) AS n_cves,
               count(DISTINCT COALESCE(f.source_name, f.package_name)) AS n_packages
        FROM cve_findings f LEFT JOIN events e ON e.event_id = f.event_id
        WHERE f.asset_id IN (SELECT asset_id FROM comp) AND f.fixed_at IS NULL AND NOT f.dismissed
          AND (f.event_id IS NULL OR e.status = 'resolved')
        GROUP BY f.asset_id
      ),
      -- packages: those alerts
      pkg AS (
        SELECT e.asset_id, count(*) AS n_open,
               count(*) FILTER (WHERE e.severity = 'critical') AS n_critical,
               count(*) FILTER (WHERE e.severity = 'high') AS n_high
        FROM events e
        WHERE e.asset_id IN (SELECT asset_id FROM comp) AND e.event_type = 'cve_detected' AND e.status IN ('open', 'in_progress')
        GROUP BY e.asset_id
      )
      SELECT a.asset_id, a.hostname, a.ip_address, a.tenant_id,
             ag.agent_id, ag.name AS agent_name, ag.status AS agent_status, ag.version AS agent_version,
             ag.last_heartbeat,
             s.sbom_id, s.generated_at, s.format, s.format_version, s.tool_used,
             s.raw_data->'run' AS run, s.raw_data->'scope' AS scope, s.raw_data->>'generated_by' AS generated_by,
             COALESCE(CAST(s.raw_data->>'component_count' AS INTEGER),
                      CASE WHEN json_type(s.raw_data, '$.components') = 'array'
                           THEN json_array_length(s.raw_data, '$.components') END) AS component_count,
             cve.n_open AS cve_open, cve.n_critical AS cve_critical, cve.n_high AS cve_high, cve.n_kev AS cve_kev,
             pkg.n_open AS pkg_open, pkg.n_critical AS pkg_critical, pkg.n_high AS pkg_high,
             waiting.n_cves AS wait_cves, waiting.n_packages AS wait_packages,
             job.scan_id AS job_id, job.status AS job_status, job.failure_reason AS job_failure,
             job.started_at AS job_started_at, job.completed_at AS job_completed_at, job.network_info->>'sbom_mode' AS job_mode
      FROM comp JOIN assets a ON a.asset_id = comp.asset_id
      LEFT JOIN agents ag ON ag.agent_id = (
        SELECT g.agent_id FROM agents g
        WHERE g.host_asset_id = a.asset_id AND g.retired_at IS NULL AND g.kind = 'host'
        ORDER BY g.last_heartbeat DESC NULLS LAST, g.agent_id LIMIT 1)
      LEFT JOIN sboms s ON s.sbom_id = (
        SELECT s2.sbom_id FROM sboms s2 WHERE s2.asset_id = a.asset_id ORDER BY s2.generated_at DESC NULLS FIRST, s2.sbom_id LIMIT 1)
      LEFT JOIN cve ON cve.asset_id = a.asset_id
      LEFT JOIN pkg ON pkg.asset_id = a.asset_id
      LEFT JOIN waiting ON waiting.asset_id = a.asset_id
      LEFT JOIN scan_results job ON job.scan_id = (
        SELECT r.scan_id FROM scan_results r
        WHERE r.scan_type = 'sbom' AND r.subnet = a.asset_id
        ORDER BY r.started_at DESC NULLS FIRST, r.scan_id LIMIT 1)
      -- every computer, no cap: the page's tiles add the rows up, so a cut list would undercount against the Alerts page
      ORDER BY lower(COALESCE(a.hostname, a.ip_address)) ASC NULLS LAST, a.asset_id`, { run: 'json', scope: 'json', component_count: 'int' })

    // per computer, its package alerts by what the work asks: exploited (P2), fixes (P1-P3) past their target (the Alerts
    // page's Fixes past SLA; a P4, judged unlikely to be exploitable here, is a review), owned by no one
    // (lib/priority.ts, lib/eventStatus.ts: the Alerts page's own rules), and the targets in force
    const ids = result.map((r) => String(r.asset_id))
    const [workRows, policyRows] = await Promise.all([
      ids.length
        ? db.select({
            assetId: events.assetId,
            exploited: sql<number>`count(*) filter (where ${tierExpr} = 2)`,
            overdue: sql<number>`count(*) filter (where ${tierExpr} <= 3 and ${NOW_ISO} > ${dueAtExpr})`,
            unassigned: sql<number>`count(*) filter (where ${unownedCondition})`,
            exploitedUnassigned: sql<number>`count(*) filter (where ${tierExpr} = 2 and ${unownedCondition})`,
            overdueUnassigned: sql<number>`count(*) filter (where ${tierExpr} <= 3 and ${NOW_ISO} > ${dueAtExpr} and ${unownedCondition})`,
          })
          .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
          // by tenant, not by a list of ids: every asset with an open package alert is a listed computer (comp above),
          // and a long id list would make one oversized parameter
          .where(and(tenantId ? eq(assets.tenantId, tenantId) : undefined, eq(events.eventType, 'cve_detected'), isOpenEvent()))
          .groupBy(events.assetId)
        : Promise.resolve([]),
      // one organisation's targets; with none chosen (platform superadmin), every organisation's (slaPolicyAcross)
      tenantId ? db.select({ policy: tenants.slaPolicy }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
        : db.select({ policy: tenants.slaPolicy }).from(tenants),
    ])
    const work = new Map(workRows.map((w) => [w.assetId, w]))
    const now = new Date()
    const items = result.map((r) => {
      const w = work.get(String(r.asset_id))
      const job = r.job_id
        ? {
            scan_id: r.job_id, status: r.job_status, failure_reason: r.job_failure,
            started_at: r.job_started_at, completed_at: r.job_completed_at, mode: r.job_mode,
          }
        : null
      return {
        asset_id: r.asset_id,
        hostname: r.hostname,
        ip_address: r.ip_address,
        tenant_id: r.tenant_id,
        agent: r.agent_id
          ? { agent_id: r.agent_id, name: r.agent_name, status: r.agent_status, version: r.agent_version, last_heartbeat: r.last_heartbeat }
          : null,
        sbom: r.sbom_id
          ? {
              sbom_id: r.sbom_id, generated_at: r.generated_at, format: r.format, format_version: r.format_version,
              tool_used: r.tool_used, generated_by: r.generated_by, component_count: r.component_count,
              run: r.run ?? null, scope: Array.isArray(r.scope) ? r.scope : [],
            }
          : null,
        cves: { open: r.cve_open ?? 0, critical: r.cve_critical ?? 0, high: r.cve_high ?? 0, kev: r.cve_kev ?? 0 },
        // open SBOM alerts: one per vulnerable package
        packages: { open: r.pkg_open ?? 0, critical: r.pkg_critical ?? 0, high: r.pkg_high ?? 0,
          exploited: w?.exploited ?? 0, overdue: w?.overdue ?? 0, unassigned: w?.unassigned ?? 0,
          exploited_unassigned: w?.exploitedUnassigned ?? 0, overdue_unassigned: w?.overdueUnassigned ?? 0 },
        // vulnerable packages with no fix yet and nothing exploited: tracked, not alerted
        awaiting_fix: { packages: r.wait_packages ?? 0, cves: r.wait_cves ?? 0 },
        job,
        state: computerState({
          generatedAt: (r.generated_at as string | null) ?? null,
          job: job ? { status: String(job.status), startedAt: (job.started_at as string | null) ?? null } : null,
        }, now),
      }
    })
    // The tenant's switch for alerts on packages with no fix (PUT /tenants/:id/no-fix-alerts)
    const [setting] = tenantId
      ? await db.select({ on: tenants.noFixAlerts }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
      : []
    return c.json({ items, stale_hours: SBOM_STALE_HOURS,
      ...(tenantId ? { sla_policy: slaPolicy(policyRows[0]?.policy) } : slaPolicyAcross(policyRows.map((r) => r.policy))),
      no_fix_alerts: setting ? setting.on : null, can_set_no_fix: user.role === 'tenant_superadmin' && !!tenantId })
  } catch (err) {
    console.error('sboms GET /computers error:', err)
    return c.json({ detail: 'Failed to fetch computers' }, 500)
  }
})

// ── GET /packages/search ─────────────────────────────────────────
// Which computers have a package: "which machines have authlib 1.6.6?" when a new CVE is
// announced, before any vulnerability database knows it. Searches each asset's latest
// SBOM. Query: q (package name; exact match ranks first, else contains), version
// (optional exact version), tenant_id (superadmin). Defined BEFORE /:sbomId.
app.get('/packages/search', authMiddleware, requireAction('sbom.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const q = (c.req.query('q') ?? '').trim()
    const version = (c.req.query('version') ?? '').trim()
    if (q.length < 2) return c.json({ detail: 'Type at least 2 characters of the package name' }, 400)
    const tenantId = user.role === 'superadmin' ? (c.req.query('tenant_id') ?? null) : (user.tenantId ?? null)
    if (user.role !== 'superadmin' && !tenantId) return c.json({ items: [], total: 0, assets: 0 })

    const LIMIT = 500
    const found = await sqlRows<Record<string, unknown>>(db, sql`
      SELECT d.name, d.version, d.package_manager, d.purl, a.asset_id, a.hostname, a.ip_address,
             a.in_my_assets, s.generated_at
      FROM dependencies d
      JOIN sboms s ON s.sbom_id = d.sbom_id
      JOIN assets a ON a.asset_id = d.asset_id
      WHERE s.generated_at = (SELECT max(s2.generated_at) FROM sboms s2 WHERE s2.asset_id = d.asset_id)
        AND ${tenantId ? sql`a.tenant_id = ${tenantId}` : sql`true`}
        AND ${ciLike(sql`d.name`, '%' + q.replace(/[\\%_]/g, m => '\\' + m) + '%')}
        AND ${version ? sql`d.version = ${version}` : sql`true`}
      ORDER BY (lower(d.name) = lower(${q})) DESC, d.name, d.version, a.hostname ASC NULLS LAST
      LIMIT ${LIMIT + 1}`, { in_my_assets: 'bool' })
    const items = found.slice(0, LIMIT).map(r => ({
      name: r.name, version: r.version, package_manager: r.package_manager, purl: r.purl,
      asset_id: r.asset_id, hostname: r.hostname, ip_address: r.ip_address,
      in_my_assets: r.in_my_assets, sbom_generated_at: r.generated_at,
    }))
    return c.json({
      items,
      total: items.length,
      truncated: found.length > LIMIT,
      assets: new Set(items.map(i => i.asset_id)).size,
    })
  } catch (err) {
    console.error('sboms GET /packages/search error:', err)
    return c.json({ detail: 'Failed to search packages' }, 500)
  }
})

// ── GET /:sbomId ─────────────────────────────────────────────────
// Metadata only; the document itself comes from GET /:sbomId/download.
app.get('/:sbomId', authMiddleware, requireAction('sbom.view'), async (c) => {
  try {
    const db = getDb(c.env)
    const sbom = await visibleSbom(db, c.get('user'), c.req.param('sbomId'))
    if (!sbom) return c.json({ detail: 'SBOM not found' }, 404)
    const raw = (sbom.rawData ?? {}) as Record<string, unknown>

    return c.json({
      sbom_id: sbom.sbomId,
      asset_id: sbom.assetId,
      format: sbom.format,
      format_version: sbom.formatVersion,
      tool_used: sbom.toolUsed,
      generated_by: raw.generated_by ?? null,
      stored_in_r2: isStoredInR2(raw),
      scope: Array.isArray(raw.scope) ? raw.scope : [],
      run: raw.run ?? null,
      generated_at: sbom.generatedAt,
      component_count: componentCountOf(raw),
    })
  } catch (err) {
    console.error('sbom get error:', err)
    return c.json({ detail: 'Failed to fetch SBOM' }, 500)
  }
})

// ── GET /:sbomId/download ─── the CycloneDX document (R2, or the database for old SBOMs) ──
app.get('/:sbomId/download', authMiddleware, requireAction('sbom.download'), async (c) => {
  try {
    const db = getDb(c.env)
    const sbom = await visibleSbom(db, c.get('user'), c.req.param('sbomId'))
    if (!sbom) return c.json({ detail: 'SBOM not found' }, 404)
    const filename = `sbom-${sbom.assetId}.cdx.json`
    const headers = {
      'Content-Type': 'application/vnd.cyclonedx+json',
      'Content-Disposition': `attachment; filename="${filename}"`,
    }
    if (isDocumentOmitted(sbom.rawData)) return c.json({ detail: 'The SBOM file was too large to keep in the database and could not be stored; scan the device again' }, 404)
    if (!isStoredInR2(sbom.rawData)) return new Response(JSON.stringify(sbom.rawData ?? {}, null, 2), { headers })
    const obj = await c.env.REPORTS_BUCKET.get(sbom.r2Path ?? sbomObjectKey(sbom.assetId))
    if (!obj) return c.json({ detail: 'The SBOM file is no longer stored' }, 404)
    return new Response(obj.body, { headers })
  } catch (err) {
    console.error('sbom download error:', err)
    return c.json({ detail: 'Failed to download SBOM' }, 500)
  }
})

// ── GET /:sbomId/dependencies ────────────────────────────────────
app.get('/:sbomId/dependencies', authMiddleware, requireAction('sbom.view'), async (c) => {
  try {
    const db = getDb(c.env)
    const { sbomId } = c.req.param()
    if (!await visibleSbom(db, c.get('user'), sbomId)) return c.json({ detail: 'SBOM not found' }, 404)
    const limit = Math.min(1000, Math.max(1, parseInt(c.req.query('limit') ?? '500')))
    // Paging (the SBOM page's computer panel shows 50 at a time); page 1 when absent
    const page = Math.max(1, parseInt(c.req.query('page') ?? '1') || 1)
    const search = c.req.query('search')
    const pm = c.req.query('package_manager')

    const conditions = [eq(dependencies.sbomId, sbomId)]
    // 'system' = packages with no package manager (the UI's label for them)
    if (pm) conditions.push(pm === 'system' ? isNull(dependencies.packageManager) : eq(dependencies.packageManager, pm))
    if (search) conditions.push(ciLike(dependencies.name, `%${search}%`))

    const [rows, cnt, pmRows] = await Promise.all([
      db.select().from(dependencies).where(and(...conditions))
        .orderBy(dependencies.name, dependencies.version, dependencies.dependencyId).limit(limit).offset((page - 1) * limit),
      db.select({ n: count() }).from(dependencies).where(and(...conditions)),
      // Every package manager in this SBOM (not just the loaded page), for the filter
      db.select({ pm: dependencies.packageManager, n: count() }).from(dependencies)
        .where(eq(dependencies.sbomId, sbomId)).groupBy(dependencies.packageManager),
    ])

    const items = rows.map(d => ({
      dependency_id: d.dependencyId,
      sbom_id: d.sbomId,
      asset_id: d.assetId,
      name: d.name,
      version: d.version,
      package_manager: d.packageManager,
      purl: d.purl,
      // Older SBOMs stored raw CycloneDX licence objects; newer ones store names.
      licenses: Array.isArray(d.licenses) && d.licenses.some(l => typeof l !== 'string') ? licenseNames(d.licenses) : d.licenses,
    }))

    const package_managers = pmRows
      .map(r => ({ package_manager: r.pm ?? 'system', count: Number(r.n) }))
      .sort((a, b) => b.count - a.count)
    return c.json({ items, total: Number(cnt[0]?.n ?? 0), package_managers })
  } catch (err) {
    console.error('sbom deps error:', err)
    return c.json({ detail: 'Failed to fetch dependencies' }, 500)
  }
})

// ── DELETE /by-asset/:assetId ─── tenant admins clean up their tenant's SBOMs ──
app.delete('/by-asset/:assetId', authMiddleware,
  requireAction('sbom.delete'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()

    // Authorize against the asset tenant before deleting any SBOM data.
    const [asset] = await db
      .select({ tenantId: assets.tenantId })
      .from(assets)
      .where(eq(assets.assetId, assetId))
      .limit(1)
    if (!asset || !user.tenantId || asset.tenantId !== user.tenantId) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    // CASCADE on sbomId FK deletes dependencies automatically
    const deleted = await db.delete(sboms).where(eq(sboms.assetId, assetId)).returning({ sbomId: sboms.sbomId })
    await c.env.REPORTS_BUCKET.delete(sbomObjectKey(assetId)).catch(() => {})
    return c.json({ deleted: deleted.length })
  } catch (err) {
    console.error('sbom delete error:', err)
    return c.json({ detail: 'Failed to delete SBOM records' }, 500)
  }
})

// ── Agent endpoints ─────────────────────────────────────────────────────────
// An SBOM always describes the computer the agent runs on: its host asset
// (agents.host_asset_id, bound by the agent's inventory). The scan record's subnet
// column carries that assetId, and every agent endpoint checks the two still agree.

type AgentRow = typeof agents.$inferSelect
type ScanRow = typeof scanResults.$inferSelect

// The agent a request proved to be, by request: `agentFirst` checks the key before the body is parsed, and the
// handler's own authenticateAgent then reuses that answer instead of reading the agent again.
const provedAgents = new WeakMap<object, AgentRow>()

/** Before zValidator on the agent routes: nobody without a right agent key makes the Worker parse a (large) body. */
const agentFirst = createMiddleware<{ Bindings: Env }>(async (c, next) => {
  const agent = await authenticateAgent(c, getDb(c.env))
  if (!agent) return c.json({ detail: 'Invalid agent credentials' }, 401)
  provedAgents.set(c.req.raw, agent)
  await next()
})

async function authenticateAgent(c: { req: { header(name: string): string | undefined; raw?: object } }, db: ReturnType<typeof getDb>): Promise<AgentRow | null> {
  const proved = c.req.raw ? provedAgents.get(c.req.raw) : undefined
  if (proved) return proved
  const authHeader = c.req.header('Authorization')
  const agentId = c.req.header('X-Agent-ID')
  if (!authHeader?.startsWith('Bearer ') || !agentId) return null
  const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(authHeader.slice(7)))
  const incomingKeyHash = Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('')
  const [agent] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
  return agent && timingSafeEqualStr(incomingKeyHash, agent.apiKeyHash) ? agent : null
}

const NOT_BOUND = "This computer's inventory has not reached the server yet, so its SBOM cannot be linked "
  + 'to an asset. Collect the inventory first (Status > Collect inventory now).'

/** The SBOM scan record `scanId` of this agent, if it belongs to the agent's own host. */
async function hostScan(db: ReturnType<typeof getDb>, agent: AgentRow, scanId: string): Promise<{ scan?: ScanRow; error?: [string, 404 | 409] }> {
  const [scan] = await db.select().from(scanResults)
    .where(and(eq(scanResults.scanId, scanId), eq(scanResults.scanType, 'sbom'), eq(scanResults.agentId, agent.agentId)))
    .limit(1)
  if (!scan) return { error: ['SBOM scan not found for this agent', 404] }
  if (!agent.hostAssetId || scan.subnet !== agent.hostAssetId) {
    return { error: ['This SBOM job is for a different device than the one this agent runs on', 409] }
  }
  return { scan }
}

// ── POST /agent-start ─── the agent starts an SBOM run ──────────────────────
// For its daily schedule (no scan_id: a new record is created) and for a job the
// dashboard queued (scan_id: that pending record is marked running). `mode` (agent 2.2.6+):
// a full run lists every folder; a quick (daily) run only the folders that changed. It is
// kept in the record's network_info (unused by SBOM records otherwise) so "Run SBOM" on the
// dashboard can say which kind of run is busy.
const agentStartSchema = z.object({
  trigger: z.enum(['schedule', 'manual', 'dashboard']),
  scan_id: z.string().uuid().optional(),
  mode:    z.enum(['full', 'quick']).default('full'),
})

app.post('/agent-start', agentFirst, zValidator('json', agentStartSchema), async (c) => {
  try {
    const db = getDb(c.env)
    const agent = await authenticateAgent(c, db)
    if (!agent) return c.json({ detail: 'Invalid agent credentials' }, 401)
    if (!agent.hostAssetId) return c.json({ detail: NOT_BOUND }, 409)
    const { trigger, scan_id, mode } = c.req.valid('json')
    const now = new Date()
    const networkInfo = { sbom_mode: mode }

    if (scan_id) {
      const { scan, error } = await hostScan(db, agent, scan_id)
      if (error) {
        if (error[1] === 409) {
          await db.update(scanResults).set({ status: 'failed', completedAt: now, failureReason: error[0] })
            .where(eq(scanResults.scanId, scan_id))
        }
        return c.json({ detail: error[0] }, error[1])
      }
      if (scan!.status !== 'pending') return c.json({ detail: `This SBOM job is already ${scan!.status}` }, 409)
      await db.update(scanResults).set({ status: 'running', startedAt: now, networkInfo }).where(eq(scanResults.scanId, scan_id))
      return c.json({ scan_id, status: 'running' })
    }

    // A full run of its own answers any job still queued for this computer. A quick run
    // does not (it lists only changed folders), so the job waits and runs after it.
    if (mode === 'full') {
      await db.update(scanResults).set({ status: 'cancelled', completedAt: now, failureReason: 'Replaced by a scheduled full SBOM run' })
        .where(and(eq(scanResults.subnet, agent.hostAssetId), eq(scanResults.scanType, 'sbom'), eq(scanResults.status, 'pending')))
    }
    const [scan] = await db.insert(scanResults).values({
      agentId: agent.agentId,
      tenantId: agent.tenantId ?? null,
      scanType: 'sbom',
      subnet: agent.hostAssetId,
      status: 'running',
      rawResults: [],
      networkInfo,
    }).returning({ scanId: scanResults.scanId })
    if (!scan) return c.json({ detail: 'Failed to create scan record' }, 500)
    console.log(`agent ${agent.agentId} started SBOM ${scan.scanId} (${trigger}, ${mode})`)
    return c.json({ scan_id: scan.scanId, status: 'running' }, 201)
  } catch (err) {
    console.error('sbom agent-start error:', err)
    return c.json({ detail: 'Failed to start SBOM scan' }, 500)
  }
})

// ── GET /agent-status/:scanId ─── lets the agent stop a run cancelled on the dashboard ──
app.get('/agent-status/:scanId', async (c) => {
  try {
    const db = getDb(c.env)
    const agent = await authenticateAgent(c, db)
    if (!agent) return c.json({ detail: 'Invalid agent credentials' }, 401)
    const [scan] = await db.select({ status: scanResults.status }).from(scanResults)
      .where(and(eq(scanResults.scanId, c.req.param('scanId')), eq(scanResults.agentId, agent.agentId), eq(scanResults.scanType, 'sbom')))
      .limit(1)
    if (!scan) return c.json({ detail: 'SBOM scan not found for this agent' }, 404)
    return c.json({ status: scan.status })
  } catch (err) {
    console.error('sbom agent-status error:', err)
    return c.json({ detail: 'Failed to read SBOM scan status' }, 500)
  }
})

// ── POST /ingest ─── agent submits the CycloneDX SBOM of its own machine ─────
function licenseJson(raw: unknown): string | null {
  const names = licenseNames(raw)
  return names === null ? null : JSON.stringify(names)
}

function extractPackageManager(purl?: string | null): string | null {
  if (!purl) return null
  const m = purl.match(/^pkg:([^/]+)\//)
  return m ? (m[1] ?? null) : null
}

/** The largest package baseline merged into an asset's baseline_state (the row limit of D1 is 2 MB). */
const MAX_BASELINE_JSON = 1_000_000

const sbomIngestSchema = z.object({
  agent_id: z.string().uuid(),
  scan_id:  z.string().uuid(),
  sbom:     z.record(z.unknown()),
  scope:    z.array(z.string().max(300)).max(50).optional(),   // folders Syft scanned
  // How the agent built it (2.2.6+): full or quick, and the folders whose packages are
  // older than this run (kept from their last listing) or missing (never listed).
  run:      z.object({
    mode:      z.enum(['full', 'quick']),
    seconds:   z.number().int().nonnegative(),
    folders:   z.number().int().nonnegative(),
    listed:    z.number().int().nonnegative(),
    unchanged: z.number().int().nonnegative(),
    kept:      z.array(z.object({ folder: z.string().max(300), listed_at: z.string().max(40).nullable(), reason: z.string().max(300) })).max(50),
    missing:   z.array(z.object({ folder: z.string().max(300), reason: z.string().max(300) })).max(50),
  }).optional(),
})

app.post('/ingest', agentFirst, zValidator('json', sbomIngestSchema), async (c) => {
  try {
    const db = getDb(c.env)
    const agent = await authenticateAgent(c, db)
    if (!agent) return c.json({ detail: 'Invalid agent credentials' }, 401)

    const { scan_id, sbom: sbomJson, scope, run } = c.req.valid('json')
    const { scan: scanRow, error } = await hostScan(db, agent, scan_id)
    if (error) return c.json({ detail: error[0] }, error[1])
    if (scanRow!.status === 'cancelled') {
      return c.json({ detail: 'Scan was cancelled; SBOM output was discarded' }, 409)
    }
    const assetId = agent.hostAssetId!

    // Verify asset exists. Also pull its baseline so the first real SBOM can
    // complete the (unknown) package baseline in the same write — no extra query.
    const [asset] = await db
      .select({ assetId: assets.assetId, baselineState: assets.baselineState })
      .from(assets)
      .where(eq(assets.assetId, assetId))
      .limit(1)
    if (!asset) return c.json({ detail: 'Asset not found' }, 404)

    const formatVersion = String((sbomJson as Record<string, unknown>).specVersion ?? '1.5')
    const components = Array.isArray((sbomJson as Record<string, unknown>).components)
      ? (sbomJson as Record<string, unknown>).components as Record<string, unknown>[]
      : []

    // The document goes to R2 (overwriting this asset's previous one); the database keeps
    // a summary. If R2 is unavailable the document is kept in the database as before.
    const r2Key = sbomObjectKey(assetId)
    let storedInR2 = false
    try {
      await c.env.REPORTS_BUCKET.put(r2Key, JSON.stringify(sbomJson), {
        httpMetadata: { contentType: 'application/vnd.cyclonedx+json' },
        customMetadata: { assetId, scanId: scan_id },
      })
      storedInR2 = true
    } catch (e) {
      console.error('sbom ingest: R2 put failed, keeping the document in the database:', e)
    }

    // Everything below is written in ONE db.batch: one subrequest (the Workers free plan
    // allows 50 per request, and a PC can have thousands of packages) and one transaction,
    // so a failure never leaves a half-stored SBOM. The id is made here so the
    // dependency rows can reference it inside the same batch.
    const sbomId = crypto.randomUUID()
    let documentBytes = 0
    const depRows = components
      .filter(comp => comp.name && comp.version && comp.type !== 'operating-system' && comp.type !== 'file')
      .map(comp => ({
        assetId,
        sbomId,
        name:           String(comp.name).slice(0, 255),
        version:        String(comp.version).slice(0, 100),
        packageManager: extractPackageManager(comp.purl as string | null | undefined),
        purl:           comp.purl ? String(comp.purl).slice(0, 500) : null,
        // a JSON column: the text of the array, or null
        licenses:       licenseJson(comp.licenses),
      }))

    // First real SBOM for an asset whose baseline packages are still unknown →
    // complete baseline_state.packages (+ packages_known) from this scan, so the
    // drift audit has a package baseline to compare against instead of treating
    // every package as new. Partial jsonb merge (|| patch) leaves ports/hostname/
    // os_version/etc. untouched; skipped when baseline is null, already known, or
    // this SBOM carried no packages. Same batch as the scan-complete update, so the
    // drift cron can never observe one without the other.
    const pkgMap = buildPackageMap((sbomJson as Record<string, unknown>).components)
    let completion = planPackageBaselineCompletion(asset.baselineState as AssetBaseline | null, pkgMap)
    // a D1 cell holds at most 2 MB: a package map that large (tens of thousands of distinct names) is not stored; the
    // baseline says so (packages_skipped), and the drift audit keeps treating the packages as unknown
    let skipped: { packages: number; bytes: number } | null = null
    if (completion) {
      const bytes = jsonBytes(completion)
      if (bytes > MAX_BASELINE_JSON || bytes + jsonBytes(asset.baselineState) > D1_VALUE_TARGET) {
        console.warn(`sbom ingest: the package baseline of asset ${assetId} is too large to store (${Object.keys(pkgMap).length} packages)`)
        skipped = { packages: Object.keys(pkgMap).length, bytes }
        completion = null
      }
    }

    const stmts: unknown[] = [
      // Replace any existing SBOMs for this asset — cascade deletes old dependencies
      db.delete(sboms).where(eq(sboms.assetId, assetId)),
      db.insert(sboms).values({
        sbomId,
        assetId,
        format:        'cyclonedx',
        formatVersion,
        // R2 down: the document stays here when it fits one D1 value; a bigger one is left out, and the summary says so
        rawData:       storedInR2 ? sbomSummary(sbomJson, components.length, scope, run)
          : (documentBytes = jsonBytes(sbomJson)) <= D1_VALUE_TARGET ? sbomJson
          : sbomSummary(sbomJson, components.length, scope, run, { omittedBytes: documentBytes }),
        toolUsed:      'syft',
        r2Path:        storedInR2 ? r2Key : null,
      }),
    ]
    // The packages travel as JSON, up to 500 rows in ONE parameter of one statement (D1 allows 100 parameters a statement and
    // 1,000 queries an invocation, and every statement of the batch counts)
    for (const chunk of jsonChunks(depRows.map(d => ({ name: d.name, version: d.version, packageManager: d.packageManager, purl: d.purl, licenses: d.licenses })))) {
      stmts.push(rawStatement(db, sql`
        INSERT INTO dependencies (asset_id, sbom_id, name, version, package_manager, purl, licenses)
        SELECT ${assetId}, ${sbomId}, ${jx('name')}, ${jx('version')}, ${jx('packageManager')}, ${jx('purl')}, ${jx('licenses')}
        FROM json_each(${chunk}) j`))
    }
    // A record the 90-minute window already failed still completes when its SBOM arrives.
    stmts.push(db.update(scanResults)
      .set({ status: 'completed', completedAt: new Date(), failureReason: null, hostsDiscovered: depRows.length })
      .where(eq(scanResults.scanId, scan_id)))
    if (completion || skipped) {
      stmts.push(db.update(assets)
        .set({ baselineState: jsonMerge(assets.baselineState, completion ?? { packages_skipped: skipped }), updatedAt: new Date() })
        .where(eq(assets.assetId, assetId)))
    }
    await db.batch(stmts as [unknown, ...unknown[]] as Parameters<typeof db.batch>[0])
    const sbomRow = { sbomId }
    // Its packages may now be on a watchlist (R6).
    try {
      await matchIocs(db, { assetId })
    } catch (err) {
      console.error('sbom ingest: threat-intel matching failed:', err)
    }
    // ...or published as malware (OSV, services/maliciousPackages.ts): a queue job, OSV is asked there
    await queueMaliciousCheck(c.env, assetId, true)

    return c.json({
      sbom_id: sbomRow.sbomId, dependencies_inserted: depRows.length, stored_in_r2: storedInR2,
      baseline_packages_completed: completion ? Object.keys(pkgMap).length : 0,
    }, 201)
  } catch (err) {
    console.error('sbom ingest error:', err)
    return c.json({ detail: 'Failed to ingest SBOM' }, 500)
  }
})

// ── POST /ingest-cve ── agent submits Grype findings after SBOM scan ──────────
// One finding per (CVE, package version). cve_id is the CVE when Grype knows one (the
// agent takes it from Grype's related vulnerabilities when the match is a GHSA advisory),
// so EPSS and CISA KEV can match it. epss is Grype's own EPSS value when it has one.
// Every finding is stored (cve_findings, no cap); the alerts are one per vulnerable
// package (lib/packageAlerts.ts).

/** The most findings one upload may carry (Ubuntu with its kernels: about 5,100). */
export const MAX_FINDINGS = 10000

const cveIngestSchema = z.object({
  agent_id: z.string().uuid(),
  scan_id:  z.string().uuid(),
  findings: z.array(z.object({
    cve_id:          z.string(),
    advisory_id:     z.string().max(64).nullish(),
    severity:        z.string().default('Unknown'),
    description:     z.string().default(''),
    cvss_base_score: z.number().default(0),
    epss:            z.number().min(0).max(1).nullish(),
    package_name:    z.string(),
    package_version: z.string().default(''),
    package_type:    z.string().max(40).nullish(),
    // the source package of a distribution package (Debian `upstream`): the alert is per source
    source_name:     z.string().max(255).nullish(),
    fix_versions:    z.array(z.string()).default([]),
    cwe_ids:         z.array(z.string()).default([]),
  })).max(MAX_FINDINGS),
  // Every "cve_id::package_name::package_version" Grype reported, when the agent sent only its top
  // findings: a finding left out of `findings` is still present, so it must not be marked fixed.
  // Older agents send "cve_id::package_name", which also keeps a version that is gone.
  present_keys:   z.array(z.string().max(400)).max(100000).optional(),
  total_findings: z.number().int().nonnegative().optional(),
})

const MAX_EPSS_LOOKUPS = 300      // FIRST.org calls are 30 CVEs each: at most 10 subrequests

async function fetchEpssScores(cveIds: string[]): Promise<Map<string, number>> {
  const scores = new Map<string, number>()
  const filtered = cveIds.filter(id => id.startsWith('CVE-'))
  if (filtered.length === 0) return scores

  const chunkSize = 30
  for (let i = 0; i < filtered.length; i += chunkSize) {
    const chunk = filtered.slice(i, i + chunkSize)
    try {
      const resp = await fetch(`https://api.first.org/data/v1/epss?cve=${chunk.join(',')}`)
      if (resp.ok) {
        const data = await resp.json() as { data?: Array<{ cve: string; epss: string }> }
        for (const entry of data.data ?? []) {
          scores.set(entry.cve, parseFloat(entry.epss) || 0)
        }
      }
    } catch {
      // EPSS is best-effort — non-fatal
    }
  }
  return scores
}

/** Queue the malicious-package check of one device; a failure to queue is logged (the nightly run catches up). */
async function queueMaliciousCheck(env: Env, assetId: string, osv: boolean) {
  try {
    await env.ADVISORY_QUEUE.send({ type: 'malicious_packages', assetId, osv })
  } catch (err) {
    console.error('sbom: queueing the malicious-package check failed:', err)
  }
}

app.post('/ingest-cve', agentFirst, zValidator('json', cveIngestSchema), async (c) => {
  try {
    const db = getDb(c.env)
    const agent = await authenticateAgent(c, db)
    if (!agent) return c.json({ detail: 'Invalid agent credentials' }, 401)

    const { scan_id, findings: allFindings, present_keys, total_findings } = c.req.valid('json')
    const { error } = await hostScan(db, agent, scan_id)
    if (error) return c.json({ detail: error[0] }, error[1])
    const assetId = agent.hostAssetId!

    // The asset's criticality (score), its tenant's no-fix switch (lib/packageAlerts.ts) and the inventory facts the
    // package knowledge rules check (lib/packageTriage.ts)
    const { criticality, noFixAlerts, host } = await planSettings(db, assetId)

    // Threat-intel match: CVE IDs named by intel this tenant may use (global feeds such as
    // CISA KEV, its own published events, shared and platform events; services/threatIntel).
    const cvePrefixedIds = [...new Set(allFindings.map(f => f.cve_id).filter(id => id?.startsWith('CVE-')))]
    let intel = new Map<string, CveIntel>()
    try {
      intel = await cveIntelFor(db, agent.tenantId ?? null, cvePrefixedIds)
    } catch (e) {
      console.error('cve ingest: threat-intel lookup failed (alerts stored without it):', e)
    }
    const kevMatches = new Set([...intel].filter(([, v]) => v.kev).map(([id]) => id))

    // EPSS: Grype's own value when it sent one, otherwise FIRST's API (CVE IDs only), the
    // most severe first when there are more than the lookups allow.
    const missingEpss = [...new Set([...allFindings].filter(f => f.epss == null)
      .sort((a, b) => b.cvss_base_score - a.cvss_base_score).map(f => f.cve_id))].slice(0, MAX_EPSS_LOOKUPS)
    const epssMap = await fetchEpssScores(missingEpss)
    for (const f of allFindings) if (f.epss != null) epssMap.set(f.cve_id, f.epss)

    // What the asset has now (2 queries), then this upload as findings: one per CVE and
    // installed version; a dismissal made earlier stays.
    const [existing, stored] = await Promise.all([loadAlerts(db, assetId), loadPresentFindings(db, assetId)])
    const storedByKey = new Map(stored.map(f => [findingKey(f), f]))
    const uploaded = new Map<string, Finding>()
    for (const r of allFindings) {
      if (!r.cve_id || !r.package_name) continue
      const f: Finding = {
        cveId: r.cve_id, advisoryId: r.advisory_id ?? null, packageType: r.package_type ?? null,
        packageName: r.package_name, sourceName: r.source_name ?? null,
        packageVersion: r.package_version, severity: mapSeverity(r.cvss_base_score, r.severity),
        // not looked up (over the cap, or FIRST.org failed): null, filled in by the nightly refresh
        cvss: r.cvss_base_score, epss: epssMap.get(r.cve_id) ?? storedByKey.get(`${r.cve_id}::${r.package_name}::${r.package_version}`)?.epss ?? null,
        fixVersions: r.fix_versions, cweIds: r.cwe_ids,
        description: r.description.slice(0, 500), kev: kevMatches.has(r.cve_id), hasCtiMatch: intel.has(r.cve_id),
        tiEventTitles: intel.get(r.cve_id)?.titles ?? [], dismissed: false,
      }
      f.dismissed = storedByKey.get(findingKey(f))?.dismissed ?? false
      if (!uploaded.has(findingKey(f))) uploaded.set(findingKey(f), f)
    }
    // An agent that cut its upload names the rest in present_keys: those stay present as stored.
    // "cve::package::version::source" (current agents) keeps exactly that finding and says its source
    // package; "cve::package" (older ones) keeps every version of it.
    const named = new Set<string>()
    const sourceOf = new Map<string, string>()
    for (const key of present_keys ?? []) {
      const parts = key.split('::')
      const base = parts.slice(0, 3).join('::')
      named.add(base)
      if (parts[3]) sourceOf.set(base, parts[3].slice(0, 255))
    }
    // a stored finding from before source names: its package's source from this upload, when it says one
    const uploadedSource = new Map([...uploaded.values()].flatMap(f => (f.sourceName ? [[f.packageName, f.sourceName] as const] : [])))
    const kept = stored.filter(f => !uploaded.has(findingKey(f))
      && (named.has(findingKey(f)) || named.has(`${f.cveId}::${f.packageName}`)))
      .map(f => ({ ...f, sourceName: sourceOf.get(findingKey(f)) ?? f.sourceName ?? uploadedSource.get(f.packageName) ?? null }))
    const findings = [...uploaded.values(), ...kept]

    const plan = planPackageAlerts({ findings, existing, criticality, noFixAlerts, host, newId: () => crypto.randomUUID() })
    const now = new Date()
    await runBatches(db, planStatements(db, assetId, plan, findings, now))

    // Link each alert to the feed entries naming its CVEs (shown on the alert).
    await linkCveIndicators(db, { assetId })
    // Findings of embedded malicious code (CWE-506/912) are malware, not a flaw (services/maliciousPackages.ts)
    await queueMaliciousCheck(c.env, assetId, false)

    const created = plan.alerts.filter(a => a.isNew).length
    return c.json({
      events_created: created, events_updated: plan.alerts.length - created, events_resolved: plan.resolve.length,
      events_merged: plan.merge.length, kev_matches: kevMatches.size,
      findings_total: Math.max(total_findings ?? 0, allFindings.length), findings_stored: uploaded.size,
      findings_dropped: 0,
    }, 201)
  } catch (err) {
    console.error('cve ingest error:', err)
    return c.json({ detail: 'Failed to ingest CVE findings' }, 500)
  }
})

export default app
