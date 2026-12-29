/**
 * sections.ts - the chat's get_section lookups: alert rules (SLA targets), report history, integrations,
 * the threat feed and the public addresses, read live. The tenant comes from the signed-in user, never from
 * the model; each section needs the permission its page needs. Each default loader makes at most
 * SECTION_SUBREQUESTS queries and never reads the integrations' secret.
 */
import { and, eq, isNull, or, sql } from 'drizzle-orm'
import { getDb } from '../db/client'
import { ciLike, descPg, escapeLike } from '../db/d1Sql'
import { assets, breachRegister, ctiIndicators, dependencies, events, integrations, publicAddresses, tenants, weeklySnapshots } from '../db/schema.d1'
import { licenceClass, licenceNames, type LicenceClass } from '../lib/licenceClass'
import { decide } from '../lib/actions'
import { ACK_KEYS, SLA_DEFAULTS, cleanSlaPolicy, type ResolutionKey, type SlaKey } from '../lib/alertRank'
import { evaluateFramework } from '../lib/frameworks/measures'
import { PDPA } from '../lib/frameworks/pdpa'
import { RMIT_ORG } from '../lib/frameworks/rmitOrg'
import { ISO27001 } from '../lib/frameworks/iso27001'
import type { ToolUser } from '../mcp/tools'
import { gather } from '../services/frameworkMeasures'
import { ACTIVE_FEEDS, LAST_INGEST_KEY, type LastIngest } from '../services/cti'
import { listMycertAdvisories, mycertSummary } from '../services/mycertAdvisories'
import { listPublicAddresses } from '../services/publicAddresses'
import { SLA_LISTS, slaAlertList, slaPerformance, type SlaList } from '../services/slaPerformance'
import type { Env } from '../types'
import { intelTenant } from './intelRunner'
import { FRAMEWORK_IDS, SECTION_NAMES, type FrameworkId, type SectionName } from './sectionNames'
import { rolesView } from './rolesSection'

/** Re-exported so existing importers keep working; the values live in the leaf module sectionNames.ts. */
export { FRAMEWORK_IDS, SECTION_NAMES, type FrameworkId, type SectionName }

/** The most database queries one section makes by default (the Worker's subrequest budget is shared with the chat). */
export const SECTION_SUBREQUESTS = 3

/** The most queries (and KV reads) each section makes: get_section reserves the asked section's own, so a cheap
 *  section still fits when the chat's budget is nearly spent and a heavy one (sla_performance) is refused instead. */
export const SECTION_COSTS: Record<SectionName, number> = {
  alert_rules: 1, report_history: 1, integrations: 1, threat_feed: 4, public_addresses: 2,
  // slaPerformance runs 8 statements, slaAlertList 2
  sla_performance: 10,
  mycert: 1,
  licences: 4,
  alert_facts: 2,
  // code constants only (kg/rolesSection.ts)
  roles: 0,
}
/** A section's cost; an unknown name gets the default (the tool call fails its schema check before anything runs). */
export function sectionCost(section: string): number {
  return (SECTION_COSTS as Record<string, number>)[section] ?? SECTION_SUBREQUESTS
}

export type SectionLoader = (tenantId: string | undefined, value?: string) => Promise<unknown>
export type SectionLoaders = Record<SectionName, SectionLoader>

const PERMISSION = {
  alert_rules: 'alert.view', report_history: 'report.view', threat_feed: 'cti.view', public_addresses: 'network.view',
  sla_performance: 'alert.view', mycert: 'cti.view', licences: 'sbom.view', alert_facts: 'alert.view', roles: 'chatbot.use',
} as const

/** The SLA targets in force: the defaults with the tenant's own values over them (unknown keys ignored). Resolution
 *  targets (time to fix) in hours and in days (hours / 24, to one decimal) so an answer can read "7 days"; response
 *  targets (time until a person first acts, per priority P1-P4) in hours only, since they are hours long. */
export function slaTargets(policy: Record<string, unknown>): {
  targets_hours: Record<ResolutionKey, number>; targets_days: Record<ResolutionKey, number>
  response_hours: Record<'P1' | 'P2' | 'P3' | 'P4', number>; custom: SlaKey[]
} {
  const own = cleanSlaPolicy(policy)
  const all = { ...SLA_DEFAULTS, ...own }
  const resolution = Object.entries(all).filter(([k]) => !(ACK_KEYS as readonly string[]).includes(k))
  const targets_hours = Object.fromEntries(resolution) as Record<ResolutionKey, number>
  const targets_days = Object.fromEntries(resolution.map(([k, h]) => [k, Math.round((h / 24) * 10) / 10])) as Record<ResolutionKey, number>
  const response_hours = { P1: all.ack_p1, P2: all.ack_p2, P3: all.ack_p3, P4: all.ack_p4 }
  return { targets_hours, targets_days, response_hours, custom: Object.keys(own) as SlaKey[] }
}

/** The figures report_history sends per week (lib/weekly.ts WeekMetrics): score, devices and alerts. The whole
 *  metrics blob of 12 weeks is about 7,400 characters and the chat passes at most 6,000 of a tool result. */
const REPORT_WEEK_FIGURES = ['posture_score', 'assets_total', 'open_end', 'overdue_end', 'new', 'resolved', 'on_time_pct', 'kev_open_end'] as const

/** report_history's result: per week its start, the trend figures (null when the week predates one) and backfilled. */
export function reportHistoryView(rows: { weekStart: string; metrics: unknown; backfilled: boolean }[]) {
  return {
    weeks: rows.map(r => {
      const m = (r.metrics ?? {}) as Record<string, unknown>
      const week: Record<string, unknown> = { week_start: r.weekStart }
      for (const k of REPORT_WEEK_FIGURES) week[k] = typeof m[k] === 'number' ? m[k] : null
      week.backfilled = r.backfilled
      return week
    }),
  }
}

type IntegrationRow = typeof integrations.$inferSelect
/** The safe view of an integration: no secret, no hint of it, no connection settings. */
export function integrationSummary(row: IntegrationRow) {
  return {
    name: row.name,
    kind: row.kind,
    enabled: row.enabled,
    last_sync_at: row.lastSyncAt ? row.lastSyncAt.toISOString() : null,
    last_sync_ok: row.lastSyncOk,
    last_error: row.lastError,
    last_counts: row.lastCounts,
  }
}

const count = (rows: { k: string | null; n: number }[]) => Object.fromEntries(rows.map(r => [r.k ?? 'unknown', Number(r.n)]))

function defaultLoaders(env: Env): SectionLoaders {
  const db = () => getDb(env)
  return {
    async alert_rules(tenantId) {
      const [t] = await db().select({ p: tenants.slaPolicy }).from(tenants).where(eq(tenants.tenantId, tenantId!)).limit(1)
      return slaTargets((t?.p ?? {}) as Record<string, unknown>)
    },
    async report_history(tenantId) {
      const rows = await db().select({ weekStart: weeklySnapshots.weekStart, metrics: weeklySnapshots.metrics, backfilled: weeklySnapshots.backfilled })
        .from(weeklySnapshots).where(eq(weeklySnapshots.tenantId, tenantId!)).orderBy(descPg(weeklySnapshots.weekStart)).limit(12)
      return reportHistoryView(rows)
    },
    async integrations(tenantId) {
      // Every column but the secret.
      const rows = await db().select({
        integrationId: integrations.integrationId, tenantId: integrations.tenantId, kind: integrations.kind, name: integrations.name,
        enabled: integrations.enabled, lastSyncAt: integrations.lastSyncAt, lastSyncOk: integrations.lastSyncOk,
        lastError: integrations.lastError, lastCounts: integrations.lastCounts,
      }).from(integrations).where(eq(integrations.tenantId, tenantId!)).orderBy(integrations.name).limit(50)
      return { integrations: rows.map(r => integrationSummary(r as IntegrationRow)) }
    },
    async threat_feed(tenantId, value) {
      const scope = tenantId ? or(isNull(ctiIndicators.tenantId), eq(ctiIndicators.tenantId, tenantId)) : undefined
      const n = sql<number>`count(*)`
      const byType = await db().select({ k: ctiIndicators.indicatorType, n }).from(ctiIndicators).where(scope).groupBy(ctiIndicators.indicatorType)
      const bySource = await db().select({ k: ctiIndicators.source, n }).from(ctiIndicators).where(scope).groupBy(ctiIndicators.source)
      const out: Record<string, unknown> = { total: byType.reduce((s, r) => s + Number(r.n), 0), by_type: count(byType), by_source: count(bySource) }
      // when each feed the nightly run loads last loaded (the Threat Intel page's feed health): one KV read
      const last = await env.KV_CACHE.get<LastIngest>(LAST_INGEST_KEY, 'json').catch(() => null)
      out.feeds = ACTIVE_FEEDS.map(source => ({ source, ok: last?.feeds?.[source]?.ok ?? null, last_ok_at: last?.feeds?.[source]?.last_ok_at ?? null }))
      out.last_ingest_at = last?.at ?? null
      if (value && tenantId) {
        const [m] = await db().select({
          indicator_type: ctiIndicators.indicatorType, source: ctiIndicators.source, malware_family: ctiIndicators.malwareFamily,
          confidence_score: ctiIndicators.confidenceScore, first_seen: ctiIndicators.firstSeen, last_seen: ctiIndicators.lastSeen,
        }).from(ctiIndicators).where(and(scope, sql`lower(${ctiIndicators.value}) = lower(${value})`)).orderBy(descPg(ctiIndicators.lastSeen)).limit(1)
        out.match = m ?? null
      }
      return out
    },
    async public_addresses(tenantId) {
      if (!tenantId) {
        const byStatus = await db().select({ k: publicAddresses.status, n: sql<number>`count(*)` }).from(publicAddresses).groupBy(publicAddresses.status)
        return { counts: { by_status: count(byStatus) } }
      }
      const rows = await listPublicAddresses(db(), tenantId)
      return { items: rows.map(r => ({ ip: r.ip, source: r.source, status: r.status, blocklists: r.blocklists, last_seen: r.last_seen })) }
    },
    // The Alerts > SLA performance page's figures (MTTA, MTTR, % met per P1-P4), and the first 10 of one of its lists:
    // value "breached" (default), "no_response" or "at_risk"; "90" or "90d" for 90 days instead of 30.
    async sla_performance(tenantId, value) {
      const days = /^90d?$/i.test(value ?? '') ? 90 : 30
      const kind: SlaList = (SLA_LISTS as readonly string[]).includes(value ?? '') ? value as SlaList : 'breached'
      const [summary, list] = await Promise.all([slaPerformance(db(), tenantId, days), slaAlertList(db(), tenantId, kind, 1, 10)])
      return { ...summary, list: { kind, total: list.total, items: list.items } }
    },
    // The MyCERT page's advisories: its summary tiles, then the 10 newest (or those matching value: an MA id, a CVE or
    // title words, as the page's search). With no company (Platform Superadmin), the summary only.
    async mycert(tenantId, value) {
      const all = await listMycertAdvisories(db(), tenantId ? sql`a.tenant_id = ${tenantId}` : sql`1 = 1`)
      const summary = mycertSummary(all)
      if (!tenantId) return { summary }
      const q = value?.trim().toLowerCase()
      const found = q ? all.filter(a => a.id.toLowerCase().includes(q) || a.title.toLowerCase().includes(q) || a._cves.some(v => v.toLowerCase() === q)) : all
      return {
        summary, total: found.length,
        items: found.slice(0, 10).map(a => ({ id: a.id, headline: a.headline, published_at: a.published_at, threat_level: a.threat_level, exploited_cves: a.exploited_cves, devices: a.devices, alerts: a.alerts, url: a.url })),
      }
    },
    // Open-source licences in the company's SBOMs, counted in SQL so a large fleet is counted whole: the totals; each
    // distinct stored licence list, classed here (lib/licenceClass.ts); per class the distinct packages and devices;
    // then the top 20 packages, strong copyleft first. Four statements.
    async licences(tenantId, value) {
      const mine = and(eq(dependencies.assetId, assets.assetId), eq(assets.tenantId, tenantId!))
      const lic = sql<string | null>`${dependencies.licenses}` // the stored JSON text, unparsed, to group and compare
      const inList = (texts: string[]) => sql`${lic} IN (SELECT value FROM json_each(${JSON.stringify(texts)}))`
      const [totals] = await db().select({ packages: sql<number>`count(DISTINCT ${dependencies.name} || '@' || ${dependencies.version})`, devices: sql<number>`count(DISTINCT ${dependencies.assetId})` })
        .from(dependencies).innerJoin(assets, mine)
      const lists = await db().select({ lic }).from(dependencies).innerJoin(assets, mine).groupBy(lic).orderBy(sql`count(*) DESC`).limit(LICENCE_LISTS)
      const q = value?.trim().toLowerCase() || undefined
      const g = licenceGroups(lists.map(r => r.lic), q)
      const wanted = or(isNull(dependencies.licenses), inList(g.flagged))
      const rank = sql<number>`CASE WHEN ${inList(g.strong)} THEN 0 WHEN ${inList(g.weak)} THEN 1 ELSE 2 END`
      const per = await db().select({ rank, packages: sql<number>`count(DISTINCT ${dependencies.name} || '@' || ${dependencies.version})`, devices: sql<number>`count(DISTINCT ${dependencies.assetId})` })
        .from(dependencies).innerJoin(assets, mine).where(wanted).groupBy(rank)
      const picked = q ? and(wanted, or(inList(g.matched), ciLike(dependencies.name, `${escapeLike(q)}%`))) : wanted
      const top = await db().select({ name: dependencies.name, version: dependencies.version, lic, devices: sql<number>`count(DISTINCT ${dependencies.assetId})` })
        .from(dependencies).innerJoin(assets, mine).where(picked).groupBy(dependencies.name, dependencies.version, lic)
        .orderBy(rank, sql`count(DISTINCT ${dependencies.assetId}) DESC`, dependencies.name).limit(20)
      const classes = { copyleft_strong: { packages: 0, devices: 0 }, copyleft_weak: { packages: 0, devices: 0 }, unknown: { packages: 0, devices: 0 } }
      const byRank = ['copyleft_strong', 'copyleft_weak', 'unknown'] as const
      for (const r of per) classes[byRank[Number(r.rank)]!] = { packages: Number(r.packages), devices: Number(r.devices) }
      const items = top.map(r => {
        const names = licenceNames(parseJson(r.lic))
        return { package: r.name, version: r.version, licences: names, class: licenceClass(names), devices: Number(r.devices) }
      })
      return { totals: { packages: Number(totals?.packages ?? 0), devices: Number(totals?.devices ?? 0) }, classes, items, ...(lists.length >= LICENCE_LISTS ? { truncated: true } : {}) }
    },
    async roles(_tenantId, value) {
      return rolesView(value)
    },
    // One alert of this company: its status and only the triage, malware and threat-intel match facts of its details.
    // With no id: the package alerts the AI triage judged in the last 30 days, per verdict, closed or only marked.
    async alert_facts(tenantId, value) {
      if (value !== undefined) {
        if (!UUID.test(value)) return { error: ALERT_NOT_FOUND }
        const [row] = await db().select({ eventId: events.eventId, eventType: events.eventType, status: events.status, severity: events.severity, resolutionNote: events.resolutionNote, details: events.details })
          .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
          .where(and(eq(events.eventId, value.toLowerCase()), eq(assets.tenantId, tenantId!))).limit(1)
        return row ? { alert: alertFactsView(row) } : { error: ALERT_NOT_FOUND }
      }
      const since = new Date(Date.now() - 30 * 86_400_000).toISOString()
      const verdict = sql<string | null>`json_extract(${events.details}, '$.ai_triage.exploitability')`
      const closed = sql<number | null>`json_extract(${events.details}, '$.ai_triage.closed')`
      const rows = await db().select({ verdict, closed, n: sql<number>`count(*)` })
        .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
        .where(and(eq(assets.tenantId, tenantId!), eq(events.eventType, 'cve_detected'), sql`json_extract(${events.details}, '$.ai_triage.at') >= ${since}`))
        .groupBy(verdict, closed)
      const ai_triage_30d: Record<string, { closed: number; marked: number }> = {}
      for (const r of rows) {
        const k = r.verdict ?? 'unknown'
        const c = (ai_triage_30d[k] ??= { closed: 0, marked: 0 })
        if (Number(r.closed) === 1) c.closed += Number(r.n); else c.marked += Number(r.n)
      }
      return { ai_triage_30d }
    },
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
/** The same answer for a bad id, an unknown one and another company's: nothing says which. */
export const ALERT_NOT_FOUND = 'Alert not found'

/** One alert's facts for the chat: status and only these keys of its details (never the rest, which can hold raw
 *  scanner output): the AI triage verdict, the malware flag and scope, the threat-intel match kind and rule, the package. */
export function alertFactsView(row: { eventId: string; eventType: string; status: string; severity: string | null; resolutionNote: string | null; details: unknown }) {
  const d = (row.details && typeof row.details === 'object' ? row.details : {}) as Record<string, unknown>
  const t = (d.ai_triage && typeof d.ai_triage === 'object' ? d.ai_triage : null) as Record<string, unknown> | null
  const str = (v: unknown) => (typeof v === 'string' && v ? v : null)
  return {
    event_id: row.eventId, event_type: row.eventType, status: row.status, severity: row.severity, resolution_note: row.resolutionNote ?? null,
    ai_triage: t ? { verdict: str(t.exploitability), confidence: str(t.confidence), reason: str(t.reason), closed: t.closed === true, at: str(t.at) } : null,
    malware: d.malware === true || d.match_kind === 'malicious_package',
    malware_scope: str(d.malware_scope) ?? str(d.match_scope),
    match_kind: str(d.match_kind), rule: str(d.rule),
    package: str(d.package_name) ?? str(d.installed_name) ?? str(d.package),
  }
}

/** The most distinct licence lists the licences section classes (one company's; a fleet has hundreds). Past it the
 *  rarest are left out and the result says truncated. */
const LICENCE_LISTS = 2000

const parseJson = (text: string | null): unknown => {
  if (text === null) return null
  try { return JSON.parse(text) } catch { return null }
}

/** One company's distinct stored licence lists (JSON text; null, no licence, is left to SQL) sorted into strong and
 *  weak copyleft, and flagged (those two plus unknown, the ones the section lists); matched: the lists with a licence
 *  name containing q, so "gpl" finds GPL-3.0-only and GPLv2+. "Other" lists (MIT, Apache) are only in the totals. */
export function licenceGroups(texts: (string | null)[], q?: string) {
  const strong: string[] = [], weak: string[] = [], unknown: string[] = [], matched: string[] = []
  for (const t of texts) {
    if (t === null) continue
    const names = licenceNames(parseJson(t))
    const cls: LicenceClass = licenceClass(names)
    if (cls === 'other') continue
    ;(cls === 'copyleft_strong' ? strong : cls === 'copyleft_weak' ? weak : unknown).push(t)
    if (q && names.some(n => n.toLowerCase().includes(q))) matched.push(t)
  }
  return { strong, weak, flagged: [...strong, ...weak, ...unknown], matched }
}

/** Sections a Platform Superadmin must pick a company for (no all-company figures). */
const NEEDS_COMPANY: ReadonlySet<SectionName> = new Set<SectionName>(['alert_rules', 'report_history', 'sla_performance', 'licences', 'alert_facts'])

/** The chat's get_section. Scope as coverageRunner: the user's own company; the Platform Superadmin the picked one
 *  or none, and then counts only for the feed and the addresses, nothing for the integrations. */
export function sectionsRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, loaders?: SectionLoaders) {
  return async (section: SectionName, args: { value?: string }): Promise<unknown> => {
    const platform = user.role === 'superadmin'
    if (!platform && !user.tenantId) return { error: 'No organisation.' }
    if (section === 'integrations') {
      if (platform) return { error: "Only the organisation's Tenant Superadmin can see integrations." }
      if (user.role !== 'tenant_superadmin') return { error: "Only the organisation's Tenant Superadmin can see integrations." }
    } else if (!decide(user, PERMISSION[section]).ok) {
      return { error: 'This user\'s role cannot see that section.' }
    }
    const tenantId = intelTenant(user, pickedTenant)
    if (platform && !tenantId && NEEDS_COMPANY.has(section)) return { error: 'Pick an organisation to see this.' }
    // a Platform Superadmin with a company picked gets that company's view, value included; with none, no value
    // (roles is the catalogue, not company data, so its value always applies)
    const value = platform && !tenantId && section !== 'roles' ? undefined : args.value?.trim().slice(0, 300) || undefined
    try {
      const r = await (loaders ?? defaultLoaders(env))[section](tenantId, value)
      if (platform && section === 'public_addresses' && r && typeof r === 'object' && 'items' in r) {
        const by_status: Record<string, number> = {}
        for (const i of (r as { items: { status: string }[] }).items) by_status[i.status] = (by_status[i.status] ?? 0) + 1
        return { counts: { by_status } }
      }
      return r
    } catch (err) {
      console.error(`[kg-section] ${section} failed:`, err instanceof Error ? err.message : err)
      return { error: 'The section failed; answer without it.' }
    }
  }
}

/**
 * The most database queries one frameworks lookup makes, from gather() and every helper it calls, one each
 * (KV reads count too):
 *   gather: assets 1, open alerts 1, fixTimeSummary 3, baselineSummary 1 (+1 tenantTarget when it finds no rows),
 *     tenantTarget 1, sourceSummary 1 (+3 when a tool is connected), SBOM computers 1, discovery records 1,
 *     host agents 1, retired-but-active count 1, tenantPolicies 1  = 17
 *   KV: the feeds' last run 1, the two automatic Monthly reports 2  =  3
 *   gatherPdpa: assets 1, alerts 1, breach register 1, DPO 1      =  4
 *   17 + 3 + 4 = 24, plus 1 for the breach-count query, plus 1 margin.
 */
export const FRAMEWORKS_SUBREQUESTS = 26

export type FrameworksResult = {
  frameworks: ReturnType<typeof evaluateFramework>[]
  breaches: { total: number; commissioner_notified: number; subjects_notified: number }
}

/** gather() directly, not frameworkMeasures, so the chat's figures stay out of the 5-minute cache the Compliance page
 *  shares. It reads the feeds' last run from KV (one read: without it every source looked "never loaded" and the
 *  assistant said threat intelligence needed attention when the page did not), and the Monthly report the quick way
 *  (the two automatic ones by name), never the full listing that would spend the budget. */
export function loadFrameworksForChat(env: Env) {
  return async (tenantId: string | undefined): Promise<FrameworksResult> => {
    const db = getDb(env)
    const now = new Date()
    const m = await gather(env.KV_CACHE ?? null, db, tenantId, now, { monthlyReport: 'quick' })
    // Counts only: never a breach's title, people affected, chronology or any other column.
    const [b] = await db.select({
      total: sql<number>`count(*)`,
      commissioner: sql<number>`count(${breachRegister.commissionerNotifiedAt})`,
      subjects: sql<number>`count(${breachRegister.subjectsNotifiedAt})`,
    }).from(breachRegister).where(tenantId ? eq(breachRegister.tenantId, tenantId) : undefined)
    return {
      frameworks: [evaluateFramework(RMIT_ORG, m, now), evaluateFramework(PDPA, m, now), evaluateFramework(ISO27001, m, now)],
      breaches: { total: b?.total ?? 0, commissioner_notified: b?.commissioner ?? 0, subjects_notified: b?.subjects ?? 0 },
    }
  }
}

/**
 * The chat's view of a frameworks result: the breach counts first, then per framework its counts and each row's
 * id, ref, title, status, figure and detail (asks, rule, link, intro and outside stay on the Frameworks page).
 * The full result is about 16,000 characters and the chat passes at most RESULT_CHARS (6,000) of a tool result,
 * so without this PDPA and the breach counts never reached the model. When an organisation with many rows to
 * flag still does not fit in maxChars, it sheds, in turn: the detail of rows that are ok, the row ids, long
 * details (cut to 80 characters), the ok rows (their number stays in counts), and last every row (counts only).
 * Anything not in that shape passes as is.
 */
export function frameworksChatView(result: unknown, maxChars = 5800): unknown {
  if (!result || typeof result !== 'object' || !Array.isArray((result as { frameworks?: unknown }).frameworks)) return result
  const r = result as { frameworks: Record<string, unknown>[]; breaches?: unknown }
  const view = (level: number) => {
    const frameworks = r.frameworks.map(f => {
      const out: Record<string, unknown> = { framework: f.framework, title: f.title, counts: f.counts }
      if (Array.isArray(f.rows) && level < 5) {
        out.rows = (f.rows as Record<string, unknown>[]).filter(row => level < 4 || row.status !== 'ok').map(row => {
          const slim: Record<string, unknown> = level < 2 ? { id: row.id } : {}
          Object.assign(slim, { ref: row.ref, title: row.title, status: row.status, figure: row.figure })
          if (row.detail != null && !(level >= 1 && row.status === 'ok')) {
            const d = String(row.detail)
            slim.detail = level >= 3 && d.length > 80 ? `${d.slice(0, 79)}…` : d
          }
          return slim
        })
      }
      return out
    })
    return 'breaches' in r ? { breaches: r.breaches, frameworks } : { frameworks }
  }
  // Measured as resultText measures it: every `<` is sent as <.
  const size = (v: unknown) => JSON.stringify(v).replace(/</g, '\\u003c').length
  for (let level = 0; level < 5; level++) {
    const v = view(level)
    if (size(v) <= maxChars) return v
  }
  return view(5)
}

/** The chat's frameworks lookup (RMiT, PDPA and ISO 27001 rows, breach counts). Needs report.view. Scope as sectionsRunner:
 *  the user's own company; the Platform Superadmin the picked one, or none and then each framework's counts only.
 *  framework narrows the result to one of them (the same queries run either way). */
export function frameworksRunner(
  env: Env, user: ToolUser, pickedTenant: string | null | undefined,
  load: (tenantId: string | undefined) => Promise<FrameworksResult> = loadFrameworksForChat(env),
) {
  return async (framework?: FrameworkId): Promise<unknown> => {
    const platform = user.role === 'superadmin'
    if (!platform && !user.tenantId) return { error: 'No organisation.' }
    if (!decide(user, 'report.view').ok) return { error: "This user's role cannot see that section." }
    const tenantId = intelTenant(user, pickedTenant)
    try {
      const loaded = await load(tenantId)
      const r = framework ? { ...loaded, frameworks: loaded.frameworks.filter(f => f.framework === framework) } : loaded
      if (platform && !tenantId) return { frameworks: r.frameworks.map(f => ({ framework: f.framework, title: f.title, counts: f.counts })) }
      return r
    } catch (err) {
      console.error('[kg-section] frameworks failed:', err instanceof Error ? err.message : err)
      return { error: 'Frameworks failed; answer without it.' }
    }
  }
}
