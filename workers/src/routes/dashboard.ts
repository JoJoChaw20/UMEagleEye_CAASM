/**
 * UMEagleEye Workers — Dashboard summary
 *
 * One call that answers "what is my situation and what do I do next":
 * collection health, the top open alerts by triage priority, attack surface
 * built from the latest scan data, and hygiene work queues.
 */

import { Hono } from 'hono'
import { eq, and, sql, isNull } from 'drizzle-orm'
import { NOW_ISO, inJson, isoShift, rows, descPg } from '../db/d1Sql'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { assets, agents, scanResults, sboms, events, advisories, users, cveFindings, tenants } from '../db/schema.d1'
import { isOpenEvent } from '../lib/eventStatus'
import { emptyPosture, postureByTenant } from '../services/postureScore'
import { dueAtExpr, dueStatusExpr, priorityExpr, rankScoreExpr, tierExpr } from '../lib/priority'
import { DIRECT_INTEL, KEV_ALERT } from '../lib/alertSignals'
import { RISKY_PORTS, compareVersions } from '../lib/exposure'
import { CONCERN_IDS, concernCondition, concernCountColumns } from '../lib/concerns'
import { extractPorts } from '../services/drift'
import { summarizeCoverage, type CoverageAsset } from '../lib/coverage'
import { agentLiveness } from '../lib/agentLiveness'
import { fixTimeSummary } from '../services/fixTime'
import { baselineSummary } from '../services/securityBaseline'
import { LIST_DAYS } from '../services/publicAddresses'
import { inService } from '../lib/assetLifecycle'

const app = new Hono<{ Bindings: Env }>()

const DAY = 86400000
const ASSET_STALE_DAYS = 7
const SEV_RANK: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 }
const PATCH_TOP = 6
/** A json_group_array text as the non-empty strings in it. */
const jsonStrings = (v: unknown): string[] => (JSON.parse(String(v ?? '[]')) as unknown[]).filter((x) => x != null && x !== '').map(String)

app.get('/summary', authMiddleware, requireAction('dashboard.view'), async (c) => {
  try {
    const user = c.get('user')
    const db   = getDb(c.env)
    const tenantIdParam = c.req.query('tenant_id')
    const tenantId = user.role === 'superadmin' ? (tenantIdParam || undefined) : (user.tenantId ?? undefined)
    const assetScope = tenantId ? eq(assets.tenantId, tenantId) : undefined
    const now = Date.now()
    const sevenDaysAgo = new Date(now - 7 * DAY).toISOString()     // a raw sql parameter is never a Date

    const openScope = and(assetScope, isOpenEvent())
    const sevCount = (sev: string) => sql<number>`count(*) filter (where ${events.severity} = ${sev})`
    const isCve = eq(events.eventType, 'cve_detected')
    const pkgName = sql<string>`${events.details}->>'package_name'`

    // SBOM alerts are one per vulnerable package (lib/packageAlerts.ts); older ones one per CVE
    const cveCount = sql<number>`COALESCE(CAST(${events.details}->>'cve_count' AS INTEGER), 1)`
    const isFixable = sql`(CASE WHEN ${events.details}->>'shape' = 'package'
      THEN COALESCE(CAST(${events.details}->>'fixable_count' AS INTEGER), 0) > 0
      ELSE json_type(${events.details}, '$.fix_versions') = 'array' AND json_array_length(${events.details}, '$.fix_versions') > 0 END)`
    const alertEpss = sql`CASE WHEN json_type(${events.details}, '$.max_epss') IN ('integer', 'real') THEN CAST(${events.details}->>'max_epss' AS REAL)
      WHEN json_type(${events.details}, '$.epss_score') IN ('integer', 'real') THEN CAST(${events.details}->>'epss_score' AS REAL) ELSE 0 END`

    const [agentRows, scanRows, assetRows, sbomRows, openBySevAsset, topRows, identityRows,
           concernCounts, concernTops, cveTotals, pkgRows, riskyAssetRows, priorityMetrics, advisoryMetrics, kevRows,
           publicRows] = await Promise.all([
      db.select({ agentId: agents.agentId, name: agents.name, kind: agents.kind, status: agents.status, lastHeartbeat: agents.lastHeartbeat, version: agents.version })
        .from(agents).where(tenantId ? and(eq(agents.tenantId, tenantId), isNull(agents.retiredAt)) : isNull(agents.retiredAt)),
      db.select({
          scanId: scanResults.scanId, scanType: scanResults.scanType, subnet: scanResults.subnet,
          status: scanResults.status, hostsDiscovered: scanResults.hostsDiscovered,
          failureReason: scanResults.failureReason, startedAt: scanResults.startedAt, completedAt: scanResults.completedAt,
        })
        .from(scanResults).where(tenantId ? eq(scanResults.tenantId, tenantId) : undefined)
        .orderBy(descPg(scanResults.startedAt)).limit(20),
      db.select({
          assetId: assets.assetId, hostname: assets.hostname, ip: assets.ipAddress, mac: assets.macAddress,
          vendor: assets.hardwareVendor, owner: assets.owner, deviceType: assets.deviceType, osInfo: assets.osInfo,
          criticality: assets.criticalityScore, internetFacing: assets.isInternetFacing,
          internetFacingOverride: assets.internetFacingOverride,
          lastScanned: assets.lastScanned, createdAt: assets.createdAt, source: assets.source,
          inMyAssets: assets.inMyAssets,
          inventoryAt: assets.inventoryCollectedAt, postureScore: assets.postureScore, postureChecks: assets.postureChecks,
          baselinePercent: assets.securityBaselinePercent,
          // the table named: in a one-table select drizzle writes bare "tenant_id", which here would mean t's own
          baselineTarget: sql<number | null>`(SELECT t.security_baseline_target FROM tenants t WHERE t.tenant_id = "assets"."tenant_id")`,
        })
        // retired, lost and disposed assets leave the counts (lib/assetLifecycle.ts)
        .from(assets).where(and(assetScope, inService())),
      db.selectDistinct({ assetId: sboms.assetId })
        .from(sboms).innerJoin(assets, eq(sboms.assetId, assets.assetId)).where(assetScope),
      db.select({ assetId: events.assetId, severity: events.severity, count: sql<number>`count(*)` })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(and(assetScope, isOpenEvent()))
        .groupBy(events.assetId, events.severity),
      db.select({
          eventId: events.eventId, eventType: events.eventType, severity: events.severity, details: events.details,
          riskScore: events.compositeRiskScore, status: events.status, firstSeen: events.firstSeen, lastSeen: events.lastSeen,
          occurrences: events.occurrences, assignedTo: events.assignedTo, assignee: users.username,
          assetId: assets.assetId, hostname: assets.hostname, owner: assets.owner, ip: assets.ipAddress,
          internetFacing: assets.isInternetFacing, criticality: assets.criticalityScore, deviceType: assets.deviceType,
          priority: priorityExpr, dueAt: dueAtExpr, dueStatus: dueStatusExpr,
        })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
        .leftJoin(users, eq(events.assignedTo, users.userId))
        .where(and(assetScope, isOpenEvent()))
        .orderBy(descPg(priorityExpr), descPg(events.lastSeen)).limit(30),
      db.select({ count: sql<number>`count(*)` })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(and(assetScope, isOpenEvent(), eq(events.eventType, 'config_change'),
          sql`${events.details}->>'changed_attribute' IN ('mac_address','hostname')`)),
      db.select(concernCountColumns)
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(openScope),
      // Top 3 examples per concern, highest priority first
      Promise.all(CONCERN_IDS.map(id => db.select({
          eventId: events.eventId, eventType: events.eventType, severity: events.severity, details: events.details,
          firstSeen: events.firstSeen, hostname: assets.hostname, ip: assets.ipAddress,
          internetFacing: assets.isInternetFacing, criticality: assets.criticalityScore,
        })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(and(openScope, concernCondition(id)))
        .orderBy(descPg(priorityExpr), descPg(events.lastSeen)).limit(3))),
      // CVE backlog shape: vulnerable packages to fix, and the distinct CVEs on each device
      // (summed over devices: one CVE on two computers is two things to fix)
      db.select({
          total: sql<number>`count(*)`,
          // distinct (asset, CVE) pairs of the open package alerts' present findings
          cves: sql<number>`(SELECT count(DISTINCT json_array(f.asset_id, f.cve_id)) FROM cve_findings f
            JOIN events ce ON ce.event_id = f.event_id JOIN assets ca ON ca.asset_id = ce.asset_id
            WHERE ce.status IN ('open', 'in_progress') AND ce.event_type = 'cve_detected' AND ${tenantId ? sql`ca.tenant_id = ${tenantId}` : sql`true`}
              AND f.fixed_at IS NULL AND NOT f.dismissed)`,
          fixable: sql<number>`count(*) filter (where ${isFixable})`,
          critical: sevCount('critical'), high: sevCount('high'), medium: sevCount('medium'), low: sevCount('low'),
          hosts: sql<number>`count(distinct ${events.assetId})`,
        })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(and(openScope, isCve)),
      // Packages behind the most open CVEs
      db.select({
          pkg: pkgName,
          alerts: sql<number>`count(*)`,
          cves: sql<number>`COALESCE(sum(${cveCount}), 0)`,
          hosts: sql<number>`count(distinct ${events.assetId})`,
          critical: sevCount('critical'), high: sevCount('high'),
          maxEpss: sql<number>`max(${alertEpss})`,
          // the distinct values as JSON text; sorted, cut and cleaned below (a Postgres array_agg(distinct) came sorted)
          installed: sql<string>`json_group_array(distinct ${events.details}->>'package_version')`,
          fixes: sql<string>`json_group_array(distinct CASE
            WHEN ${events.details}->>'shape' = 'package' THEN ${events.details}->>'fix_to'
            WHEN json_type(${events.details}, '$.fix_versions') = 'array' AND json_array_length(${events.details}, '$.fix_versions') > 0
            THEN json_extract(${events.details}, '$.fix_versions[' || (json_array_length(${events.details}, '$.fix_versions') - 1) || ']') END)`,
        })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(and(openScope, isCve, sql`${pkgName} IS NOT NULL`))
        .groupBy(pkgName)
        .orderBy(descPg(sql`sum(${cveCount})`)).limit(PATCH_TOP),
      // Assets carrying the most risk: worst single alert, plus a dampened
      // bonus for volume so a host with dozens of criticals still ranks
      db.select({
          assetId: assets.assetId, hostname: assets.hostname, ip: assets.ipAddress, deviceType: assets.deviceType,
          internetFacing: assets.isInternetFacing, criticality: assets.criticalityScore,
          open: sql<number>`count(*)`,
          critical: sevCount('critical'), high: sevCount('high'), medium: sevCount('medium'), low: sevCount('low'),
          topPriority: sql<number>`max(${priorityExpr})`,
          nonCve: sql<number>`count(*) filter (where ${events.eventType} <> 'cve_detected')`,
        })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(openScope)
        .groupBy(assets.assetId)
        ,   // ranked and cut in TypeScript below: ln() is not known to be on D1
      // Dashboard-only aggregate signals use the same open-event and priority rules as the queue.
      db.select({
          // urgent: tier 1 (possible compromise) and tier 2 (exploited), lib/alertRank.ts
          urgent: sql<number>`count(*) filter (where ${tierExpr} <= 2)`,
          urgentNew7d: sql<number>`count(*) filter (where ${tierExpr} <= 2 and ${events.firstSeen} >= ${sevenDaysAgo})`,
          overdue: sql<number>`count(*) filter (where ${NOW_ISO} > ${dueAtExpr})`,
          highRiskExposureAssets: sql<number>`count(distinct ${assets.assetId}) filter (
            where ${assets.isInternetFacing} = true and ${events.severity} in ('critical','high'))`,
          // exploited: SBOM packages and vulnerable services (scan banners) alike
          kevAssets: sql<number>`count(distinct ${assets.assetId}) filter (where ${KEV_ALERT})`,
          // exploited now: the P2 alerts (KEV, malware, exploited Windows updates, exploited R12), as the Alerts P2 card and list
          exploited: sql<number>`count(*) filter (where ${tierExpr} = 2)`,
          exploitedAssets: sql<number>`count(distinct ${assets.assetId}) filter (where ${tierExpr} = 2)`,
          threatIntelMatches: sql<number>`count(*) filter (where ${DIRECT_INTEL})`,
          threatIntelAssets: sql<number>`count(distinct ${assets.assetId}) filter (where ${DIRECT_INTEL})`,
          // vulnerable packages (one SBOM alert each) that rank high: exploited, or a fix scoring 60+
          highPriorityFixGroups: sql<number>`count(distinct json_array(${events.assetId},
            COALESCE(${events.details}->>'package_name', ''), COALESCE(${events.details}->>'package_version', '')))
            filter (where ${events.eventType} = 'cve_detected' and (${tierExpr} <= 2 or ${rankScoreExpr} >= 60))`,
        })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(openScope),
      db.select({
          status: advisories.status,
          count: sql<number>`count(*)`,
          // unassigned work: resolved advisories need no one (Advisories ?assigned_to=none)
          unassigned: sql<number>`count(*) filter (where ${advisories.assignedTo} is null and ${advisories.status} <> 'resolved')`,
          slaBreaches: sql<number>`count(*) filter (where ${advisories.status} = 'open' and
            ${advisories.createdAt} < ${new Date(now - 72 * 60 * 60 * 1000).toISOString()})`,
        })
        .from(advisories).innerJoin(events, eq(advisories.eventId, events.eventId))
        .innerJoin(assets, eq(events.assetId, assets.assetId)).where(assetScope).groupBy(advisories.status),
      // Distinct CVEs on CISA KEV among the open SBOM alerts' present findings
      db.select({ n: sql<number>`count(distinct ${cveFindings.cveId})` })
        .from(cveFindings).innerJoin(events, eq(cveFindings.eventId, events.eventId))
        .innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(and(openScope, eq(cveFindings.kev, true), isNull(cveFindings.fixedAt), eq(cveFindings.dismissed, false))),
      // The organisation's public addresses (D4): how many, and how many are on a blocklist
      rows<{ total: number; ours: number; unconfirmed: number; listed: number }>(db, sql`
        SELECT count(*) AS total,
               count(*) FILTER (WHERE status = 'ours') AS ours,
               count(*) FILTER (WHERE status = 'unconfirmed') AS unconfirmed,
               count(*) FILTER (WHERE status <> 'not_ours' AND COALESCE(json_array_length(blocklists, '$.listings'), 0) > 0) AS listed
        FROM public_addresses
        WHERE ${tenantId ? sql`tenant_id = ${tenantId}` : sql`true`}
          AND (status = 'ours' OR source = 'manual' OR last_seen > ${isoShift(`-${LIST_DAYS} days`)})`),
    ])

    // ── Collection health ──────────────────────────────────────────
    const agentsOut = agentRows.map(a => {
      const status = agentLiveness(a.lastHeartbeat, a.kind, now)
      return {
        agent_id: a.agentId, name: a.name, version: a.version, last_heartbeat: a.lastHeartbeat,
        status, online: status === 'online',
      }
    })
    const lastOf = (type: string) => scanRows.find(s => s.scanType === type && s.status === 'completed')
    const lastActive  = lastOf('active')
    const lastPassive = lastOf('passive')
    const recentFailures = scanRows.filter(s => s.status === 'failed').slice(0, 3)

    // ── Priority actions (top 30 open alerts; UI consolidates CVEs by fix) ─
    const topIds = topRows.map(r => r.eventId)
    const advByEvent = new Map<string, { recommendedAction: string; advisoryId: string; assignee: string | null }>()
    if (topIds.length > 0) {
      // the advisory's assignee too: the Advisories page assigns the advisory, not its alert
      const advRows = await db.select({ eventId: advisories.eventId, advisoryId: advisories.advisoryId, recommendedAction: advisories.recommendedAction,
          assignee: users.username })
        .from(advisories).leftJoin(users, eq(advisories.assignedTo, users.userId))
        .where(inJson(advisories.eventId, topIds)).orderBy(descPg(advisories.createdAt))
      for (const a of advRows) if (!advByEvent.has(a.eventId)) advByEvent.set(a.eventId, a)
    }
    const priority_actions = topRows.map(r => {
      const adv = advByEvent.get(r.eventId)
      return {
        event_id: r.eventId, event_type: r.eventType, severity: r.severity, details: r.details,
        risk_score: r.riskScore != null ? Number(r.riskScore) : null, status: r.status,
        first_seen: r.firstSeen, last_seen: r.lastSeen, occurrences: r.occurrences,
        priority_score: r.priority != null ? Number(r.priority) : null,
        due_at: r.dueAt ? new Date(r.dueAt).toISOString() : null, due_status: r.dueStatus ?? null,
        assigned_to: r.assignedTo, assignee: r.assignee,
        asset: { asset_id: r.assetId, hostname: r.hostname, owner: r.owner, ip: r.ip, internet_facing: r.internetFacing, criticality: r.criticality, device_type: r.deviceType },
        advisory_id: adv?.advisoryId ?? null,
        advisory_assignee: adv?.assignee ?? null,
        recommended_action: adv?.recommendedAction?.slice(0, 280) ?? null,
      }
    })

    // ── Attack surface ─────────────────────────────────────────────
    const worstOpen = new Map<string, string>()
    const openCountByAsset = new Map<string, number>()
    for (const r of openBySevAsset) {
      const cur = worstOpen.get(r.assetId)
      if (!cur || SEV_RANK[r.severity]! > SEV_RANK[cur]!) worstOpen.set(r.assetId, r.severity)
      openCountByAsset.set(r.assetId, (openCountByAsset.get(r.assetId) ?? 0) + r.count)
    }

    const brief = (a: typeof assetRows[number]) => ({ asset_id: a.assetId, hostname: a.hostname, ip: a.ip, device_type: a.deviceType })

    const risky = new Map<number, { port: number; service: string; hosts: ReturnType<typeof brief>[]; internet_facing: number }>()
    const deviceMix: Record<string, number> = { server: 0, workstation: 0, network: 0, iot: 0, mobile: 0, unknown: 0 }
    const osCounts = new Map<string, number>()
    const internetFacing = []
    const networkDevices = []

    for (const a of assetRows) {
      const os = (a.osInfo ?? {}) as Record<string, unknown>
      const ports = extractPorts(os)
      deviceMix[a.deviceType] = (deviceMix[a.deviceType] ?? 0) + 1

      const osName = String(os.name ?? os.os_name ?? os.dhcp_device_hint ?? '').trim()
      if (osName) osCounts.set(osName, (osCounts.get(osName) ?? 0) + 1)

      for (const p of ports) {
        const svc = RISKY_PORTS[p]
        if (!svc) continue
        const entry = risky.get(p) ?? { port: p, service: svc, hosts: [], internet_facing: 0 }
        entry.hosts.push(brief(a))
        if (a.internetFacing) entry.internet_facing++
        risky.set(p, entry)
      }

      if (a.internetFacing) {
        internetFacing.push({
          ...brief(a), ports, confirmed: a.internetFacingOverride !== null,
          worst_open_severity: worstOpen.get(a.assetId) ?? null,
          open_alerts: openCountByAsset.get(a.assetId) ?? 0,
        })
      }

      if (a.deviceType === 'network') {
        const ifaces = Array.isArray(os.snmp_interfaces) ? (os.snmp_interfaces as unknown[]).length : 0
        networkDevices.push({
          ...brief(a), vendor: a.vendor,
          snmp_sysdescr: typeof os.snmp_sysdescr === 'string' ? os.snmp_sysdescr.slice(0, 160) : null,
          interfaces: ifaces,
          snmp_managed: typeof os.snmp_sysdescr === 'string',
          open_alerts: openCountByAsset.get(a.assetId) ?? 0,
        })
      }
    }

    // ── Hygiene queues ─────────────────────────────────────────────
    const withSbom = new Set(sbomRows.map(r => r.assetId))
    const staleCutoff = now - ASSET_STALE_DAYS * DAY
    const newDevices = assetRows
      .filter(a => a.source !== 'manual' && a.createdAt && new Date(a.createdAt).getTime() >= now - 7 * DAY)
      .sort((x, y) => new Date(y.createdAt).getTime() - new Date(x.createdAt).getTime())
    const unidentified = assetRows.filter(a => a.deviceType === 'unknown' || (!a.vendor && !a.hostname))
    const stale = assetRows
      .filter(a => a.source !== 'manual' && (!a.lastScanned || new Date(a.lastScanned).getTime() < staleCutoff))
      .sort((x, y) => (x.lastScanned ? new Date(x.lastScanned).getTime() : 0) - (y.lastScanned ? new Date(y.lastScanned).getTime() : 0))
    const noSbom = assetRows.filter(a => (a.deviceType === 'server' || a.deviceType === 'workstation') && !withSbom.has(a.assetId))

    const listOf = <T,>(rows: T[], map: (r: T) => unknown) => ({ count: rows.length, items: rows.slice(0, 8).map(map) })

    // ── Concerns, patch backlog, at-risk assets ────────────────────
    const counts = (concernCounts[0] ?? {}) as Record<string, number>
    const concerns = CONCERN_IDS.map((id, i) => ({
      id,
      count: counts[id] ?? 0,
      examples: concernTops[i]!.map(r => ({
        event_id: r.eventId, event_type: r.eventType, severity: r.severity, details: r.details, first_seen: r.firstSeen,
        asset: { hostname: r.hostname, ip: r.ip, internet_facing: r.internetFacing, criticality: r.criticality },
      })),
    }))

    const cve = cveTotals[0]
    // Highest fix version per package = the upgrade target that clears all its
    // CVEs. Prefer stable releases; fall back to a pre-release only if that's all.
    const PRERELEASE = /(rc|alpha|beta|dev|pre)|\d(a|b)\d/i
    const highest = (vs: string[]) => {
      const all = vs.filter(Boolean)
      const stable = all.filter(v => !PRERELEASE.test(v))
      return (stable.length ? stable : all).sort(compareVersions).at(-1) ?? null
    }
    const patch_backlog = {
      total: cve?.total ?? 0,                 // vulnerable packages (open SBOM alerts)
      cves: cve?.cves ?? 0,                   // the CVEs they hold
      fixable: cve?.fixable ?? 0,
      hosts: cve?.hosts ?? 0,
      by_severity: { critical: cve?.critical ?? 0, high: cve?.high ?? 0, medium: cve?.medium ?? 0, low: cve?.low ?? 0 },
      packages: pkgRows.map(p => ({
        package: p.pkg, alerts: p.alerts, cves: p.cves, hosts: p.hosts, critical: p.critical, high: p.high,
        max_epss: p.maxEpss, installed: jsonStrings(p.installed).sort().slice(0, 4), upgrade_to: highest(jsonStrings(p.fixes)),
      })),
    }

    // worst single alert, plus a dampened bonus for volume (Postgres ordered by this in SQL)
    const riskScore = (a: typeof riskyAssetRows[number]) => Number(a.topPriority) + 10 * Math.log(1 + a.critical) + 3 * Math.log(1 + a.high)
    const risky_assets = [...riskyAssetRows].sort((x, y) => riskScore(y) - riskScore(x)).slice(0, 6).map(a => ({
      asset_id: a.assetId, hostname: a.hostname, ip: a.ip, device_type: a.deviceType,
      internet_facing: a.internetFacing, criticality: a.criticality, open: a.open,
      by_severity: { critical: a.critical, high: a.high, medium: a.medium, low: a.low },
      top_priority: a.topPriority != null ? Number(a.topPriority) : null,
      non_cve: a.nonCve,
    }))

    return c.json({
      generated_at: new Date(now).toISOString(),
      collection: {
        agents_total:  agentsOut.length,
        agents_online: agentsOut.filter(a => a.online).length,
        agents_degraded: agentsOut.filter(a => a.status === 'degraded').length,
        agents_offline: agentsOut.filter(a => !a.online && a.status !== 'degraded').length,
        agents:        agentsOut,
        last_active_scan:  lastActive  ? { scan_id: lastActive.scanId, subnet: lastActive.subnet, hosts: lastActive.hostsDiscovered, completed_at: lastActive.completedAt } : null,
        last_passive_scan: lastPassive ? { scan_id: lastPassive.scanId, hosts: lastPassive.hostsDiscovered, completed_at: lastPassive.completedAt } : null,
        recent_failures:   recentFailures.map(s => ({ scan_id: s.scanId, scan_type: s.scanType, subnet: s.subnet, reason: s.failureReason, started_at: s.startedAt })),
      },
      priority_actions,
      concerns,
      patch_backlog,
      risky_assets,
      attack_surface: {
        risky_services: [...risky.values()]
          .sort((x, y) => y.internet_facing - x.internet_facing || y.hosts.length - x.hosts.length)
          .map(r => ({ port: r.port, service: r.service, host_count: r.hosts.length, internet_facing: r.internet_facing, hosts: r.hosts.slice(0, 10) })),
        internet_facing: internetFacing
          .sort((x, y) => (SEV_RANK[y.worst_open_severity ?? ''] ?? 0) - (SEV_RANK[x.worst_open_severity ?? ''] ?? 0))
          .slice(0, 10),
        internet_facing_total: internetFacing.length,
        internet_facing_risky: internetFacing.filter(a => a.ports.some(p => RISKY_PORTS[p])).length,
        internet_facing_inferred: internetFacing.filter(a => !a.confirmed).length,
        device_mix: deviceMix,
        top_os: [...osCounts.entries()].sort((x, y) => y[1] - x[1]).slice(0, 6).map(([name, count]) => ({ name, count })),
        network_devices: networkDevices.slice(0, 12),
        network_devices_total: networkDevices.length,
        network_devices_unmanaged: networkDevices.filter(n => !n.snmp_managed).length,
        public_addresses: (publicRows[0] ?? { total: 0, ours: 0, unconfirmed: 0, listed: 0 }),
      },
      hygiene: {
        new_devices_7d: listOf(newDevices, a => ({ ...brief(a), vendor: a.vendor, mac: a.mac, first_seen: a.createdAt })),
        unidentified:   listOf(unidentified, a => ({ ...brief(a), vendor: a.vendor, mac: a.mac })),
        stale_assets:   listOf(stale, a => ({ ...brief(a), last_scanned: a.lastScanned })),
        no_sbom:        listOf(noSbom, a => ({ ...brief(a), criticality: a.criticality })),
        identity_changes_open: identityRows[0]?.count ?? 0,
        stale_after_days: ASSET_STALE_DAYS,
      },
      // Agent coverage and endpoint posture, always with how many assets they cover.
      coverage: summarizeCoverage(assetRows.map((a): CoverageAsset => ({
        asset_id: a.assetId, hostname: a.hostname, ip: a.ip, device_type: a.deviceType, criticality: a.criticality,
        inventory_at: a.inventoryAt, posture_score: a.postureScore, posture_checks: a.postureChecks,
        baseline_percent: a.baselinePercent == null ? null : Number(a.baselinePercent), baseline_target: a.baselineTarget,
      }))),
      overview: {
        known_assets: assetRows.length,
        // the Inventory's two tabs (in service, as its counts): My Assets and Discovered
        my_assets: assetRows.filter(a => a.inMyAssets).length,
        discovered_assets: assetRows.filter(a => !a.inMyAssets).length,
        new_assets_7d: newDevices.length,
        assets_without_owner: assetRows.filter(a => !a.owner?.trim()).length,
        urgent_issues: priorityMetrics[0]?.urgent ?? 0,
        urgent_issues_new_7d: priorityMetrics[0]?.urgentNew7d ?? 0,
        high_risk_exposure_assets: priorityMetrics[0]?.highRiskExposureAssets ?? 0,
        kev_cves: kevRows[0]?.n ?? 0,
        kev_assets: priorityMetrics[0]?.kevAssets ?? 0,
        exploited_alerts: priorityMetrics[0]?.exploited ?? 0,
        exploited_assets: priorityMetrics[0]?.exploitedAssets ?? 0,
        threat_intel_matches: priorityMetrics[0]?.threatIntelMatches ?? 0,
        threat_intel_assets: priorityMetrics[0]?.threatIntelAssets ?? 0,
        high_priority_fix_groups: priorityMetrics[0]?.highPriorityFixGroups ?? 0,
      },
      remediation: {
        by_status: Object.fromEntries(advisoryMetrics.map(a => [a.status, a.count])),
        unassigned: advisoryMetrics.reduce((sum, a) => sum + a.unassigned, 0),
        // open alerts past their fix-time target (the same rule as the Alerts page and reports)
        sla_breaches: priorityMetrics[0]?.overdue ?? 0,
        advisories_open_over_72h: advisoryMetrics.reduce((sum, a) => sum + a.slaBreaches, 0),
      },
      // the management view: work waiting, overdue and due in 7 days, on-time %, measured time to resolve
      fix_time: await fixTimeSummary(db, tenantId),
      // the security baseline: % of checks passed across computers, and how many reach the target
      security_baseline: await baselineSummary(db, tenantId),
    })
  } catch (err) {
    console.error('dashboard GET /summary error:', err)
    return c.json({ detail: 'Failed to build dashboard summary' }, 500)
  }
})

// ── GET /tenants ─────────────────────────────────────────────────
// The platform superadmin's "All Tenants" view: one row per organisation, so figures are compared side
// by side rather than added together. Each figure follows the same rule as that tenant's own dashboard:
// posture (/posture/current), critical threats (tier 1-2), overdue security fixes (tier 1-3 past SLA,
// services/fixTime.ts), unreviewed devices (in service, not in My Assets), agents reporting.
// Four grouped queries, whatever the number of tenants.
app.get('/tenants', authMiddleware, requireAction('dashboard.view'), async (c) => {
  try {
    const user = c.get('user')
    if (user.role !== 'superadmin') return c.json({ detail: 'Only the platform superadmin compares tenants' }, 403)
    const db = getDb(c.env)
    const now = Date.now()
    const sevCount = (sev: string) => sql<number>`count(*) filter (where ${events.severity} = ${sev})`

    const [tenantRows, assetRows, eventRows, agentRows, scanRowsAll, postureBy] = await Promise.all([
      // a deleted tenant (its row kept as the record) is not compared
      db.select({ tenantId: tenants.tenantId, name: tenants.name, isActive: tenants.isActive }).from(tenants).where(isNull(tenants.deletedAt)),
      db.select({
          tenantId: assets.tenantId,
          total: sql<number>`count(*)`,
          mine: sql<number>`count(*) filter (where ${assets.inMyAssets})`,
          critical: sql<number>`count(*) filter (where COALESCE(${assets.criticalityScore}, 0) >= 8)`,
          untyped: sql<number>`count(*) filter (where ${assets.deviceType} = 'unknown')`,
        })
        .from(assets).where(inService()).groupBy(assets.tenantId),
      db.select({
          tenantId: assets.tenantId,
          open: sql<number>`count(*)`,
          critical: sevCount('critical'),
          high: sevCount('high'),
          urgent: sql<number>`count(*) filter (where ${tierExpr} <= 2)`,
          overdueFixes: sql<number>`count(*) filter (where ${NOW_ISO} > ${dueAtExpr} and ${tierExpr} <= 3)`,
        })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(isOpenEvent()).groupBy(assets.tenantId),
      db.select({ tenantId: agents.tenantId, kind: agents.kind, lastHeartbeat: agents.lastHeartbeat })
        .from(agents).where(isNull(agents.retiredAt)),
      // each tenant's 20 latest scans: the ones its own dashboard reads (GET /summary collection)
      rows<{ tenant_id: string; scan_type: string; subnet: string | null; status: string; failure_reason: string | null; started_at: string; completed_at: string | null }>(db, sql`
        SELECT tenant_id, scan_type, subnet, status, failure_reason, started_at, completed_at FROM (
          SELECT tenant_id, scan_type, subnet, status, failure_reason, started_at, completed_at,
                 row_number() OVER (PARTITION BY tenant_id ORDER BY started_at DESC) AS rn
          FROM scan_results WHERE tenant_id IS NOT NULL)
        WHERE rn <= 20`),
      // each tenant's posture score, version 2 (services/postureScore.ts), as its own dashboard shows it
      postureByTenant(db),
    ])

    const assetBy = new Map(assetRows.map((r) => [r.tenantId, r]))
    const eventBy = new Map(eventRows.map((r) => [r.tenantId, r]))
    const agentBy = new Map<string, { total: number; online: number; late: number; offline: number }>()
    for (const a of agentRows) {
      if (!a.tenantId) continue
      const cur = agentBy.get(a.tenantId) ?? { total: 0, online: 0, late: 0, offline: 0 }
      cur.total++
      const live = agentLiveness(a.lastHeartbeat, a.kind, now)
      if (live === 'online') cur.online++
      else if (live === 'degraded') cur.late++
      else cur.offline++
      agentBy.set(a.tenantId, cur)
    }
    const scansBy = new Map<string, typeof scanRowsAll>()
    for (const s of scanRowsAll) scansBy.set(s.tenant_id, [...(scansBy.get(s.tenant_id) ?? []), s])
    // The dashboard's Monitoring rule (DataHealth.jsx): a failed active or passive scan stands until the
    // latest completed scan of its type (an active one of the same subnet) finished after it started.
    const failedScan = (scans: typeof scanRowsAll, type: 'active' | 'passive') => {
      const sorted = [...scans].sort((x, y) => Date.parse(y.started_at) - Date.parse(x.started_at))
      const last = sorted.find((s) => s.scan_type === type && s.status === 'completed')
      // the 3 latest failures of any type, as GET /summary collection.recent_failures
      const f = sorted.filter((s) => s.status === 'failed').slice(0, 3).find((s) => s.scan_type === type
        && !(last?.completed_at && Date.parse(last.completed_at) > Date.parse(s.started_at) && (type !== 'active' || last.subnet === s.subnet)))
      return f ? { subnet: f.subnet, reason: f.failure_reason, started_at: f.started_at } : null
    }

    const items = tenantRows.map((t) => {
      const a = assetBy.get(t.tenantId)
      const e = eventBy.get(t.tenantId)
      const ag = agentBy.get(t.tenantId) ?? { total: 0, online: 0, late: 0, offline: 0 }
      const total = a?.total ?? 0
      const scans = scansBy.get(t.tenantId) ?? []
      const failedActive = failedScan(scans, 'active')
      const failedPassive = failedScan(scans, 'passive')
      return {
        tenant_id: t.tenantId,
        name: t.name,
        is_active: t.isActive,
        posture_score: (postureBy.get(t.tenantId) ?? emptyPosture()).score,
        open_alerts: e?.open ?? 0,
        open_critical: e?.critical ?? 0,
        open_high: e?.high ?? 0,
        critical_threats: e?.urgent ?? 0,
        overdue_fixes: e?.overdueFixes ?? 0,
        assets: total,
        my_assets: a?.mine ?? 0,
        unreviewed_devices: total - (a?.mine ?? 0),
        untyped_devices: a?.untyped ?? 0,
        agents_total: ag.total,
        agents_online: ag.online,
        // whether the figures are current (the Monitoring card's rule); monitored: any agent or scan at all
        monitoring: {
          monitored: ag.total > 0 || scans.length > 0,
          interrupted: ag.late + ag.offline > 0 || !!failedActive || !!failedPassive,
          agents_late: ag.late,
          agents_offline: ag.offline,
          failed_active: failedActive,
          failed_passive: failedPassive,
        },
      }
    })
      // the most in need first: worst posture, then the most critical threats
      .sort((x, y) => x.posture_score - y.posture_score || y.critical_threats - x.critical_threats || x.name.localeCompare(y.name))

    return c.json({ generated_at: new Date(now).toISOString(), items })
  } catch (err) {
    console.error('dashboard GET /tenants error:', err)
    return c.json({ detail: 'Failed to compare tenants' }, 500)
  }
})

export default app
