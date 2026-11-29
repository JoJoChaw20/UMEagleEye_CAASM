// The figures behind the Frameworks page (lib/frameworks/measures.ts), gathered once per tenant from the same
// definitions as the lists each row links to: the Inventory gap filters (routes/assets.ts), the dashboard's
// counts (routes/dashboard.ts), the cross-checks with connected tools (services/sourceChecks.ts), fix time
// (services/fixTime.ts), the security baseline (services/securityBaseline.ts), the SBOM page's computer states
// (lib/sbomCoverage.ts), Discovery's networks (lib/discoveryNetworks.ts) and the Threat Intel sources line.
//
// Kept for a few minutes in the Worker's memory, not in KV: KV allows 1,000 writes a day for the whole account
// (the MyCERT lock once used up its deletes), and opening the page wakes the database anyway, as any page does.

import { and, eq, gte, isNull, notInArray, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { agents, assets, events, scanResults } from '../db/schema'
import { isOpenEvent } from '../lib/eventStatus'
import { KEV_ALERT } from '../lib/alertSignals'
import { DEFAULT_TARGET } from '../lib/baseline'
import { buildNetworks } from '../lib/discoveryNetworks'
import { computerState } from '../lib/sbomCoverage'
import { ACTIVE_NETWORK_DAYS, ASSESSMENT_DAYS, type Measures } from '../lib/frameworks/measures'
import { fixTimeSummary } from './fixTime'
import { baselineSummary, tenantTarget } from './securityBaseline'
import { sourceSummary } from './sourceChecks'
import { ACTIVE_FEEDS, LAST_INGEST_KEY, type LastIngest } from './cti'
import { policyOf, tenantPolicies } from './agentPolicy'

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

async function gather(kv: KVNamespace | null, db: DB, tenantId: string | undefined, now: Date): Promise<Measures> {
  const inTenant = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const tenantSql = tenantId ? sql`a.tenant_id = ${tenantId}::uuid` : sql`true`
  const since = new Date(now.getTime() - ASSESSMENT_DAYS * DAY)

  const [
    [assetRow], [alertRow], fix, baseline, target, sources, sbomRows, records, hostAgents, lastIngest, monthlyAt,
  ] = await Promise.all([
    db.select({
      total: sql<number>`count(*)::int`,
      computers: sql<number>`count(*) filter (where ${assets.deviceType} in ('server', 'workstation'))::int`,
      // the Inventory gap no_agent: servers and PCs no agent reports for
      computersWithAgent: sql<number>`count(*) filter (where ${assets.deviceType} in ('server', 'workstation') and ${assets.endpointInventory} is not null)::int`,
      myAssets: sql<number>`count(*) filter (where ${assets.inMyAssets})::int`,
      // the Inventory gap owner, inside My Assets
      myAssetsNoOwner: sql<number>`count(*) filter (where ${assets.inMyAssets} and nullif(btrim(${assets.owner}), '') is null)::int`,
      // a computer whose stored baseline fails "OS still supported" (win/linux/mac.os_supported)
      unsupportedOs: sql<number>`count(*) filter (where exists (
        select 1 from jsonb_array_elements(case when jsonb_typeof(${assets.securityBaseline}->'checks') = 'array'
          then ${assets.securityBaseline}->'checks' else '[]'::jsonb end) c
        where c->>'id' like '%.os_supported' and c->>'state' = 'fail'))::int`,
    }).from(assets).where(inTenant),
    db.select({
      newDevices: sql<number>`count(*) filter (where ${events.eventType} = 'new_device')::int`,
      exploited: sql<number>`count(*) filter (where ${KEV_ALERT})::int`,
      cve: sql<number>`count(*) filter (where ${events.eventType} = 'cve_detected')::int`,
      sightings: sql<number>`count(*) filter (where ${events.eventType} = 'cti_match' and ${events.details}->>'match_kind' = 'sighting')::int`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(and(inTenant, isOpenEvent())),
    fixTimeSummary(db, tenantId),
    baselineSummary(db, tenantId),
    tenantId ? tenantTarget(db, tenantId) : Promise.resolve(DEFAULT_TARGET),
    sourceSummary(db, tenantId),
    // The SBOM page's computers (routes/sbom.ts GET /computers): an agent's host or an asset with an SBOM,
    // with the newest SBOM and the newest SBOM job
    db.execute(sql`
      WITH comp AS (
        SELECT g.host_asset_id AS asset_id FROM agents g JOIN assets a ON a.asset_id = g.host_asset_id
          WHERE g.retired_at IS NULL AND g.kind = 'host' AND ${tenantSql}
        UNION
        SELECT s.asset_id FROM sboms s JOIN assets a ON a.asset_id = s.asset_id WHERE ${tenantSql}
      )
      SELECT (SELECT max(s.generated_at) FROM sboms s WHERE s.asset_id = comp.asset_id) AS generated_at,
             job.status AS job_status, job.started_at AS job_started_at
      FROM comp
      LEFT JOIN LATERAL (
        SELECT r.status, r.started_at FROM scan_results r
        WHERE r.scan_type = 'sbom' AND r.subnet = comp.asset_id::text
        ORDER BY r.started_at DESC LIMIT 1
      ) job ON true`),
    // Discovery records of the assessment window: the networks, and their last full scan
    db.select({
      scanId: scanResults.scanId, agentId: scanResults.agentId, scanType: scanResults.scanType,
      subnet: scanResults.subnet, status: scanResults.status, hostsDiscovered: scanResults.hostsDiscovered,
      networkInfo: scanResults.networkInfo, startedAt: scanResults.startedAt, completedAt: scanResults.completedAt,
    }).from(scanResults)
      .where(and(notInArray(scanResults.scanType, ['sbom', 'inventory']), gte(scanResults.startedAt, since),
        tenantId ? eq(scanResults.tenantId, tenantId) : undefined))
      .limit(5000),
    db.select({ kind: agents.kind, policy: agents.policy, reported: agents.reported, tenantId: agents.tenantId })
      .from(agents).where(and(eq(agents.kind, 'host'), isNull(agents.retiredAt), tenantId ? eq(agents.tenantId, tenantId) : undefined)),
    kv ? kv.get<LastIngest>(LAST_INGEST_KEY, 'json').catch(() => null) : Promise.resolve(null),
    kv ? lastMonthlyReport(kv, tenantId) : Promise.resolve(null),
  ])

  const sbomStates = (sbomRows.rows as { generated_at: string | null; job_status: string | null; job_started_at: string | null }[])
    .map((r) => computerState({ generatedAt: r.generated_at, job: r.job_status ? { status: r.job_status, startedAt: r.job_started_at } : null }, now))

  const activeSince = now.getTime() - ACTIVE_NETWORK_DAYS * DAY
  const networks = buildNetworks(records, new Map(), []).filter((x) => Date.parse(x.latest_at) >= activeSince)

  const policies = await tenantPolicies(db, hostAgents.map((a) => a.tenantId))
  const agentsOn = hostAgents.filter((a) => policyOf(a, policies.get(a.tenantId ?? '') ?? null).effective.sightings === true).length

  const weakest = baseline.by_group.filter((g) => g.percent != null).sort((x, y) => x.percent! - y.percent!)[0]

  return {
    generated_at: now.toISOString(),
    assets: {
      total: assetRow?.total ?? 0,
      computers: assetRow?.computers ?? 0,
      computers_with_agent: assetRow?.computersWithAgent ?? 0,
      my_assets: assetRow?.myAssets ?? 0,
      my_assets_no_owner: assetRow?.myAssetsNoOwner ?? 0,
    },
    sources: {
      tools: sources.integrations,
      confirmed: sources.confirmed,
      confirmed_percent: sources.confirmed_percent,
      listed_only: sources.listed_only.total,
      not_seen: sources.checks.not_seen,
      not_in_register: sources.checks.not_in_register,
      retired_active: sources.checks.retired_active,
    },
    new_devices_open: alertRow?.newDevices ?? 0,
    baseline: {
      percent: baseline.percent,
      assessed: baseline.assessed,
      at_target: baseline.at_target,
      target,
      weakest: weakest ? { title: weakest.title, paras: weakest.paras, percent: weakest.percent! } : null,
    },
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
    monthly_report: { last_at: monthlyAt },
  }
}

/** When the tenant's newest completed Monthly report was made (made by hand or on the 1st), or null. */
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

/** Forget a tenant's cached figures (tests). */
export function clearFrameworkCache() { cache.clear() }
