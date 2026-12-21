// The figures behind the Frameworks page (lib/frameworks/measures.ts), gathered once per tenant from the same
// definitions as the lists each row links to: the Inventory gap filters (routes/assets.ts), the dashboard's
// counts (routes/dashboard.ts), the cross-checks with connected tools (services/sourceChecks.ts), fix time
// (services/fixTime.ts), the security baseline (services/securityBaseline.ts), the SBOM page's computer states
// (lib/sbomCoverage.ts), Discovery's networks (lib/discoveryNetworks.ts) and the Threat Intel sources line.
//
// Kept for a few minutes in the Worker's memory, not in KV: KV allows 1,000 writes a day for the whole account
// (the MyCERT lock once used up its deletes), and opening the page wakes the database anyway, as any page does.

import { and, eq, gte, isNull, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, notInJson, rows } from '../db/d1Sql'
import { agents, assets, breachRegister, events, scanResults, tenants } from '../db/schema.d1'
import { isOpenEvent } from '../lib/eventStatus'
import { monthlyReportName } from '../lib/monthlyReport'
import { KEV_ALERT } from '../lib/alertSignals'
import { DEFAULT_TARGET } from '../lib/baseline'
import { buildNetworks } from '../lib/discoveryNetworks'
import { computerState } from '../lib/sbomCoverage'
import { dueAtExpr, tierExpr } from '../lib/priority'
import { breachDeadlines, readDpo } from '../lib/breach'
import { personalDataReasons, portsOf } from '../lib/personalData'
import { lastSeenOf, seenWithin } from '../lib/sourceChecks'
import { removableMediaState } from '../lib/removableMedia'
import { inService, inServiceValue } from '../lib/assetLifecycle'
import { ACTIVE_NETWORK_DAYS, ASSESSMENT_DAYS, UNSEEN_DAYS, type Measures } from '../lib/frameworks/measures'
import { fixTimeSummary } from './fixTime'
import { baselineSummary, tenantTarget } from './securityBaseline'
import { sourceCheckSql, sourceSummary } from './sourceChecks'
import { ACTIVE_FEEDS, LAST_INGEST_KEY, type LastIngest } from './cti'
import { policyOf, tenantPolicies } from './agentPolicy'

// SQLite's -> gives JSON text where Postgres gave the value: read it back
const parseJson = (v: unknown) => (typeof v === 'string' ? JSON.parse(v) : v)
const CACHE_MS = 5 * 60_000
const cache = new Map<string, { at: number; m: Measures }>()
const DAY = 86400_000

/** The Monthly reports' listing entries (routes/reports.ts, queues/consumer.ts): report:report_monthly_* */
const MONTHLY_PREFIX = 'report:report_monthly_'

/** kv: KV_CACHE, for the sources line and the Monthly reports' listing (null reads both as unknown). */
export async function frameworkMeasures(kv: KVNamespace | null, db: DB, tenantId: string | undefined, now = new Date()): Promise<Measures> {
  const key = tenantId ?? 'all'
  const hit = cache.get(key)
  if (hit && now.getTime() - hit.at < CACHE_MS) return hit.m
  const m = await gather(kv, db, tenantId, now)
  cache.set(key, { at: now.getTime(), m })
  return m
}

/** opts.monthlyReport 'quick': instead of the Monthly reports' listing (up to 3 KV lists and 200 reads, too many for
 *  the chat's subrequest budget), read only the two automatic reports of the 1st (this month's and last month's run,
 *  2 KV reads). Found: the same answer as the listing in the usual case. Not found: a report made by hand may still
 *  exist, so the rows say it was not checked, never that no report exists. */
export async function gather(kv: KVNamespace | null, db: DB, tenantId: string | undefined, now: Date, opts: { monthlyReport?: 'full' | 'quick' } = {}): Promise<Measures> {
  const quick = opts.monthlyReport === 'quick'
  const inTenant = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const tenantSql = tenantId ? sql`a.tenant_id = ${tenantId}` : sql`true`
  const since = new Date(now.getTime() - ASSESSMENT_DAYS * DAY)

  const [
    [assetRow], [alertRow], fix, baseline, target, sources, sbomRows, records, hostAgents, lastIngest, monthlyAt, [retiredRow],
  ] = await Promise.all([
    db.select({
      total: sql<number>`count(*)`,
      computers: sql<number>`count(*) filter (where ${assets.deviceType} in ('server', 'workstation'))`,
      // the Inventory gap no_agent: servers and PCs no agent reports for
      computersWithAgent: sql<number>`count(*) filter (where ${assets.deviceType} in ('server', 'workstation') and ${assets.endpointInventory} is not null)`,
      myAssets: sql<number>`count(*) filter (where ${assets.inMyAssets})`,
      // the Inventory gap owner, inside My Assets
      myAssetsNoOwner: sql<number>`count(*) filter (where ${assets.inMyAssets} and nullif(trim(${assets.owner}), '') is null)`,
      // ISO A.5.12: importance left automatic, no person classified it
      myAssetsImportanceAuto: sql<number>`count(*) filter (where ${assets.inMyAssets} and ${assets.criticalityOverride} is null)`,
      // a computer whose stored baseline fails "OS still supported" (win/linux/mac.os_supported)
      unsupportedOs: sql<number>`count(*) filter (where exists (
        select 1 from json_each(case when json_type(${assets.securityBaseline}, '$.checks') = 'array'
          then ${assets.securityBaseline}->'checks' else '[]' end) c
        where json_extract(c.value, '$.id') GLOB '*.os_supported' and json_extract(c.value, '$.state') = 'fail'))`,
    }).from(assets).where(and(inTenant, inService())),   // retired, lost and disposed assets do not count
    db.select({
      newDevices: sql<number>`count(*) filter (where ${events.eventType} = 'new_device')`,
      exploited: sql<number>`count(*) filter (where ${KEV_ALERT})`,
      cve: sql<number>`count(*) filter (where ${events.eventType} = 'cve_detected')`,
      sightings: sql<number>`count(*) filter (where ${events.eventType} = 'cti_match' and ${events.details}->>'match_kind' = 'sighting')`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(and(inTenant, isOpenEvent())),
    fixTimeSummary(db, tenantId),
    baselineSummary(db, tenantId),
    tenantId ? tenantTarget(db, tenantId) : Promise.resolve(DEFAULT_TARGET),
    sourceSummary(db, tenantId),
    // The SBOM page's computers (routes/sbom.ts GET /computers): an agent's host or an asset with an SBOM,
    // with the newest SBOM and the newest SBOM job
    rows<{ generated_at: string | null; job_status: string | null; job_started_at: string | null }>(db, sql`
      WITH comp AS (
        SELECT g.host_asset_id AS asset_id FROM agents g JOIN assets a ON a.asset_id = g.host_asset_id
          WHERE g.retired_at IS NULL AND g.kind = 'host' AND ${tenantSql}
        UNION
        SELECT s.asset_id FROM sboms s JOIN assets a ON a.asset_id = s.asset_id WHERE ${tenantSql}
      )
      SELECT (SELECT max(s.generated_at) FROM sboms s WHERE s.asset_id = comp.asset_id) AS generated_at,
             job.status AS job_status, job.started_at AS job_started_at
      FROM comp
      LEFT JOIN (
        SELECT r.subnet AS asset_id, r.status, r.started_at,
               row_number() OVER (PARTITION BY r.subnet ORDER BY r.started_at DESC) AS rn
        FROM scan_results r WHERE r.scan_type = 'sbom' AND r.subnet IN (SELECT asset_id FROM comp)
      ) job ON job.asset_id = comp.asset_id AND job.rn = 1`),
    // Discovery records of the assessment window: the networks, and their last full scan
    db.select({
      scanId: scanResults.scanId, agentId: scanResults.agentId, scanType: scanResults.scanType,
      subnet: scanResults.subnet, status: scanResults.status, hostsDiscovered: scanResults.hostsDiscovered,
      networkInfo: scanResults.networkInfo, startedAt: scanResults.startedAt, completedAt: scanResults.completedAt,
    }).from(scanResults)
      .where(and(notInJson(scanResults.scanType, ['sbom', 'inventory']), gte(scanResults.startedAt, since),
        tenantId ? eq(scanResults.tenantId, tenantId) : undefined))
      .limit(5000),
    db.select({ kind: agents.kind, policy: agents.policy, reported: agents.reported, tenantId: agents.tenantId })
      .from(agents).where(and(eq(agents.kind, 'host'), isNull(agents.retiredAt), tenantId ? eq(agents.tenantId, tenantId) : undefined)),
    kv ? kv.get<LastIngest>(LAST_INGEST_KEY, 'json').catch(() => null) : Promise.resolve(null),
    !kv ? Promise.resolve(null) : quick ? lastAutomaticMonthlyReport(kv, tenantId, now) : lastMonthlyReport(kv, tenantId),
    db.select({ n: sql<number>`count(*)` }).from(assets).where(and(inTenant, sourceCheckSql('retired_active'))),
  ])

  const sbomStates = sbomRows
    .map((r) => computerState({ generatedAt: r.generated_at, job: r.job_status ? { status: r.job_status, startedAt: r.job_started_at } : null }, now))

  const activeSince = now.getTime() - ACTIVE_NETWORK_DAYS * DAY
  const networks = buildNetworks(records, new Map(), []).filter((x) => Date.parse(x.latest_at) >= activeSince)

  const policies = await tenantPolicies(db, hostAgents.map((a) => a.tenantId))
  const agentsOn = hostAgents.filter((a) => policyOf(a, policies.get(a.tenantId ?? '') ?? null).effective.sightings === true).length

  const weakest = baseline.by_group.filter((g) => g.percent != null).sort((x, y) => x.percent! - y.percent!)[0]
  const pdpa = await gatherPdpa(db, tenantId, now, target, sources.integrations > 0)

  return {
    generated_at: now.toISOString(),
    assets: {
      total: assetRow?.total ?? 0,
      computers: assetRow?.computers ?? 0,
      computers_with_agent: assetRow?.computersWithAgent ?? 0,
      my_assets: assetRow?.myAssets ?? 0,
      my_assets_no_owner: assetRow?.myAssetsNoOwner ?? 0,
      my_assets_importance_auto: assetRow?.myAssetsImportanceAuto ?? 0,
    },
    sources: {
      tools: sources.integrations,
      confirmed: sources.confirmed,
      confirmed_percent: sources.confirmed_percent,
      listed_only: sources.listed_only.total,
      not_seen: sources.checks.not_seen,
      not_in_register: sources.checks.not_in_register,
      // the Retired but active finding: a register's record, or the asset's own status (no register needed)
      retired_active: retiredRow?.n ?? 0,
    },
    new_devices_open: alertRow?.newDevices ?? 0,
    baseline: {
      percent: baseline.percent,
      assessed: baseline.assessed,
      at_target: baseline.at_target,
      target,
      weakest: weakest ? { title: weakest.title, paras: weakest.paras, percent: weakest.percent! } : null,
      groups: Object.fromEntries(baseline.by_group.map((g) => [g.group, g.percent])),
    },
    pdpa,
    vulns: { open_cve_alerts: alertRow?.cve ?? 0, exploited_open: alertRow?.exploited ?? 0, unsupported_os: assetRow?.unsupportedOs ?? 0 },
    fix: {
      overdue: fix.overdue.count,
      due_7d: fix.due_7d.count,
      on_time_pct: fix.on_time_30d.pct,
      on_time_resolved: fix.on_time_30d.resolved,
      time_to_resolve: fix.time_to_resolve,
    },
    sbom: { computers: sbomStates.length, current: sbomStates.filter((s) => s === 'ok' || s === 'running' || s === 'queued').length },
    networks: {
      active: networks.length,
      mapped_by_network_agent: networks.filter((x) => x.mapped_by.length > 0).length,
      not_assessed: networks.filter((x) => !x.last_full_scan).map((x) => ({ subnet: x.subnet, last_full_scan_at: null })),
    },
    feeds: ACTIVE_FEEDS.map((source) => ({
      source, ok: lastIngest?.feeds?.[source]?.ok ?? null, last_ok_at: lastIngest?.feeds?.[source]?.last_ok_at ?? null,
    })),
    sightings: { open: alertRow?.sightings ?? 0, host_agents: hostAgents.length, agents_on: agentsOn },
    // without KV nothing was read; the quick read proves only a report it found
    monthly_report: { last_at: monthlyAt, checked: !!kv && (!quick || monthlyAt != null) },
  }
}

/** An asset a person marked as holding personal data (assets.personal_data, lib/personalData.ts). */
export const MARKED_PERSONAL = sql`"assets"."personal_data" IN ('personal', 'sensitive')`

/** The PDPA figures: marked systems and their alerts, possible compromises, the breach register, the DPO. */
async function gatherPdpa(db: DB, tenantId: string | undefined, now: Date, target: number, tools: boolean): Promise<Measures['pdpa']> {
  const inTenant = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const tier1 = sql`${tierExpr} = 1`
  const [assetRows, [alertRow], breaches, dpoRows] = await Promise.all([
    db.select({
      hostname: assets.hostname, deviceType: assets.deviceType, vendor: assets.hardwareVendor,
      ports: sql<unknown>`${assets.osInfo}->'ports'`.mapWith(parseJson), personalData: assets.personalData,
      internetFacing: assets.isInternetFacing, lastScanned: assets.lastScanned, inventoryAt: assets.inventoryCollectedAt,
      baselinePercent: assets.securityBaselinePercent,
      // marked retired by a person counts without a register too
      retiredActive: sql<boolean>`(${sourceCheckSql('retired_active')})`.mapWith(Boolean),
      // only the USB storage facts of the agent's inventory, not the whole document
      hasInventory: sql<boolean>`${assets.endpointInventory} is not null`.mapWith(Boolean),
      removable: sql<unknown>`${assets.endpointInventory}->'baseline'->'removable_media'`.mapWith(parseJson),
      lifecycle: assets.lifecycle,
    }).from(assets).where(inTenant),
    db.select({
      exploited: sql<number>`count(*) filter (where ${MARKED_PERSONAL} and ${KEV_ALERT})`,
      critical: sql<number>`count(*) filter (where ${MARKED_PERSONAL} and ${events.severity} = 'critical')`,
      overdue: sql<number>`count(*) filter (where ${MARKED_PERSONAL} and ${NOW_ISO} > ${dueAtExpr})`,
      exposure: sql<number>`count(*) filter (where ${MARKED_PERSONAL} and ${events.eventType} = 'exposure')`,
      compromise: sql<number>`count(*) filter (where ${tier1})`,
      compromiseMarked: sql<number>`count(*) filter (where ${tier1} and ${MARKED_PERSONAL})`,
      unassessed: sql<number>`count(*) filter (where ${tier1} and not exists (
        select 1 from breach_register b where b.event_id = ${events.eventId}))`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(and(inTenant, isOpenEvent())),
    db.select({
      awareAt: breachRegister.awareAt, occurredAt: breachRegister.occurredAt, sensitive: breachRegister.sensitive,
      peopleAffected: breachRegister.peopleAffected, harmCriteria: breachRegister.harmCriteria,
      commissionerNotifiedAt: breachRegister.commissionerNotifiedAt, subjectsNotifiedAt: breachRegister.subjectsNotifiedAt,
      noNoticeReason: breachRegister.noNoticeReason,
    }).from(breachRegister).where(tenantId ? eq(breachRegister.tenantId, tenantId) : undefined),
    tenantId ? db.select({ dpo: tenants.dpo }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1) : Promise.resolve([]),
  ])

  // Retired, lost and disposed assets leave the counts, except the one row that is about them
  const markedAll = assetRows.filter((a) => a.personalData === 'personal' || a.personalData === 'sensitive')
  const inUse = assetRows.filter((a) => inServiceValue(a.lifecycle))
  const marked = markedAll.filter((a) => inServiceValue(a.lifecycle))
  const assessed = marked.filter((a) => a.baselinePercent != null)
  const deadlines = breaches.map((b) => breachDeadlines({ ...b, harmCriteria: Array.isArray(b.harmCriteria) ? b.harmCriteria as string[] : [] }, now))
  const usb = inUse.filter((a) => a.hasInventory && (a.deviceType === 'server' || a.deviceType === 'workstation'))
    .map((a) => removableMediaState({ baseline: { removable_media: a.removable } }).state)
  const usbCount = (s: string) => usb.filter((x) => x === s).length
  return {
    marked: marked.length,
    sensitive: marked.filter((a) => a.personalData === 'sensitive').length,
    suggested: inUse.filter((a) => a.personalData == null && personalDataReasons({
      hostname: a.hostname, deviceType: a.deviceType, vendor: a.vendor, ports: portsOf(a.ports),
    }).length > 0).length,
    marked_assessed: assessed.length,
    marked_below_target: assessed.filter((a) => Number(a.baselinePercent) < target).length,
    marked_exploited: alertRow?.exploited ?? 0,
    marked_critical: alertRow?.critical ?? 0,
    marked_overdue: alertRow?.overdue ?? 0,
    marked_internet_facing: marked.filter((a) => a.internetFacing).length,
    marked_exposure_alerts: alertRow?.exposure ?? 0,
    marked_retired_active: markedAll.filter((a) => a.retiredActive).length,
    marked_unseen_30d: marked.filter((a) => !seenWithin(lastSeenOf(a.lastScanned, a.inventoryAt), UNSEEN_DAYS, now)).length,
    compromise_open: alertRow?.compromise ?? 0,
    compromise_on_marked: alertRow?.compromiseMarked ?? 0,
    compromise_unassessed: alertRow?.unassessed ?? 0,
    breaches: breaches.length,
    breaches_open: deadlines.filter((d) => d.open).length,
    breaches_overdue: deadlines.filter((d) => d.overdue).length,
    dpo: readDpo(dpoRows[0]?.dpo),
    removable: {
      computers: usb.length, blocked: usbCount('blocked'), read_only: usbCount('read_only'),
      encryption_required: usbCount('encryption_required'), allowed: usbCount('allowed'), unknown: usbCount('unknown'),
    },
  }
}

/** When the tenant's newest completed Monthly report was made (made by hand or on the 1st), or null. */
/** The newest of the two automatic Monthly reports (this month's run on the 1st and last month's), by their names
 *  (lib/monthlyReport.ts monthlyReportName); null when neither is there, or for all tenants at once. */
export async function lastAutomaticMonthlyReport(kv: KVNamespace, tenantId: string | undefined, now: Date): Promise<string | null> {
  if (!tenantId) return null
  const my = new Date(now.getTime() + 8 * 3600_000)
  const monthAgo = new Date(Date.UTC(my.getUTCFullYear(), my.getUTCMonth() - 1, 15))   // mid last month, any time zone
  try {
    const metas = await Promise.all([now, monthAgo].map((d) =>
      kv.get<{ tenant_id: string | null; status: string; created_at: string }>(`report:${monthlyReportName(d, tenantId)}`, 'json')))
    return metas.filter((m) => m && m.status === 'completed' && m.tenant_id === tenantId).map((m) => m!.created_at).sort().pop() ?? null
  } catch {
    return null
  }
}

async function lastMonthlyReport(kv: KVNamespace, tenantId: string | undefined): Promise<string | null> {
  try {
    const names: string[] = []
    let cursor: string | undefined
    for (let page = 0; page < 3; page++) {
      const list = await kv.list({ prefix: MONTHLY_PREFIX, cursor })
      names.push(...list.keys.map((k) => k.name))
      if (list.list_complete) break
      cursor = list.cursor
    }
    // Kept 90 days: a few a month per tenant. Names do not sort by date (report_monthly_<ms> by hand,
    // report_monthly_<yyyy-mm>_<tenant> on the 1st), so each entry is read; capped all the same.
    let latest: string | null = null
    for (const name of names.slice(0, 200)) {
      const meta = await kv.get<{ tenant_id: string | null; status: string; created_at: string }>(name, 'json')
      if (!meta || meta.status !== 'completed' || (tenantId && meta.tenant_id !== tenantId)) continue
      if (!latest || meta.created_at > latest) latest = meta.created_at
    }
    return latest
  } catch {
    return null
  }
}

/** Forget cached figures: one tenant's after a change it made (a marking, the DPO record, the register), or all. */
export function clearFrameworkCache(tenantId?: string) {
  if (tenantId) { cache.delete(tenantId); cache.delete('all') } else cache.clear()
}
