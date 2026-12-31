/**
 * services/reportData.ts: what each report shows (docs/plans/2026-12-31-reports-split-design.md §9, §10), for one
 * organisation or, for the platform superadmin, every organisation. Used by GET /reports/data (the browser builds the PDF)
 * and by the report queue (the Worker builds it), so both PDFs are the same; the layouts are frontend/src/utils/report*.js.
 *
 * Every organisation together (no tenantId, the platform superadmin's All tenants) is the portfolio summary instead
 * (services/reportPortfolio.ts): one row per organisation, no device names or usernames.
 *
 * Every type carries the common part (organisation, period, state as of now, verdict, guide targets) and only its own
 * part, and runs only the services that part needs:
 *   executive  top 3 risks, decisions, posture over 30 days, opened against fixed, compliance at a glance
 *   weekly     act now, late fixes by handler, due soon, the week's changes, week against week, SBOM, threat intel
 *   monthly    scorecard, trends, deadlines by priority, hotspots, coverage, vulnerabilities, threat intel, frameworks
 * State figures are as of now and equal their pages (services/reportState.ts); period figures cover the closed period
 * (lib/reportPeriod.ts) with the same SQL as their pages. People appear by username only (design §13.7).
 */
import { and, eq, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { assets, events, tenants } from '../db/schema.d1'
import { inService, lastSeenExpr } from '../lib/assetLifecycle'
import { slaPolicy, type ResolutionKey } from '../lib/alertRank'
import { isOpenEvent } from '../lib/eventStatus'
import { evaluateFramework } from '../lib/frameworks/measures'
import { ISO27001 } from '../lib/frameworks/iso27001'
import { PDPA } from '../lib/frameworks/pdpa'
import { RMIT_ORG } from '../lib/frameworks/rmitOrg'
import type { Lang } from '../lib/language'
import { NOW_ISO } from '../db/d1Sql'
import { dueAtExpr, tierExpr } from '../lib/priority'
import { reportPeriod, type ReportPeriod, type ReportType } from '../lib/reportPeriod'
import { GUIDE_TARGETS, decisions, verdictLevel, type Decision, type Level } from '../lib/reportRules'
import { addWeeks, compareWeeks, weekBounds, weekStartOf, type Change, type WeekMetrics } from '../lib/weekly'
import { coverageFindings } from './coverageFindings'
import { frameworkMeasures } from './frameworkMeasures'
import { postureHistory } from './postureScore'
import { dailyScores, scoreAt } from './postureAt'
import { portfolioSummary, type Portfolio } from './reportPortfolio'
import { actNowList, dueSoon, hotspots, longestLate, pastSlaByOwner, topRisks, type ReportRow } from './reportLists'
import { intelInWindow, sbomSummary, threatIntelSummary } from './reportDomains'
import { periodFacts, type PeriodFacts } from './reportPeriodFacts'
import { reportState, type ReportState } from './reportState'
import { baselineSummary } from './securityBaseline'
import { computeWeeks, computeWindows } from './weekly'

const DAY = 86_400_000
const MYT_OFFSET_MS = 8 * 3_600_000
type Pair = { now: number | null; then: number | null }
const FRAMEWORKS = [['rmit', RMIT_ORG], ['pdpa', PDPA], ['iso', ISO27001]] as const

/** The Malaysia date of an instant. */
const mytDate = (ms: number) => new Date(ms + MYT_OFFSET_MS).toISOString().slice(0, 10)
const RESOLUTION_KEYS: ResolutionKey[] = ['compromise', 'kev_exposed', 'kev', 'critical', 'high', 'medium', 'low', 'review']

/** The month's trend spans: 7 days from the 1st, the last one shorter, none outside the month (Monday weeks would reach
 *  into the months either side). */
function monthSpans(p: ReportPeriod) {
  const out: Array<{ key: string; s: string; e: string }> = []
  const end = Date.parse(p.end)
  for (let s = Date.parse(p.start); s < end; s += 7 * DAY) {
    const e = Math.min(s + 7 * DAY, end)
    out.push({ key: mytDate(s), s: new Date(s).toISOString(), e: new Date(e).toISOString() })
  }
  return out
}

/** The organisation's fix deadlines in force, in hours, as [strictest, loosest] (one organisation's: the two equal; the
 *  text also reads a range). */
async function slaHours(db: DB, tenantId: string) {
  const rows = await db.select({ policy: tenants.slaPolicy }).from(tenants).where(eq(tenants.tenantId, tenantId))
  const own = slaPolicy(rows[0]?.policy)
  return Object.fromEntries(RESOLUTION_KEYS.map((k) => [k, [own[k], own[k]]])) as Record<ResolutionKey, [number, number]>
}


/** Open reviews (P4) by kind: how many, and how many past their deadline. */
async function reviewsByKind(db: DB, tenantId: string | undefined) {
  const rows = await db.select({
      kind: events.eventType, open: sql<number>`count(*)`, late: sql<number>`count(*) filter (where ${NOW_ISO} > ${dueAtExpr})`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(tenantId ? eq(assets.tenantId, tenantId) : undefined, isOpenEvent(), sql`${tierExpr} = 4`))
    .groupBy(events.eventType)
  return rows.map((r) => ({ kind: r.kind, open: Number(r.open), late: Number(r.late) }))
}

async function frameworkResults(kv: KVNamespace | null, db: DB, tenantId: string | undefined, now: Date) {
  const m = await frameworkMeasures(kv, db, tenantId, now)
  return Object.fromEntries(FRAMEWORKS.map(([k, f]) => [k, evaluateFramework(f, m, now)])) as Record<'rmit' | 'pdpa' | 'iso', ReturnType<typeof evaluateFramework>>
}

async function executivePart(db: DB, tenantId: string | undefined, kv: KVNamespace | null, lang: Lang, p: ReportPeriod, state: ReportState, now: Date) {
  const [risks, facts, prev, scores, sbom, reviews, fw] = await Promise.all([
    topRisks(db, tenantId, lang, 3),
    periodFacts(db, tenantId, p.start, p.end),
    periodFacts(db, tenantId, p.prevStart, p.prevEnd),
    postureHistory(db, tenantId, 31, now),
    sbomSummary(db, tenantId),
    reviewsByKind(db, tenantId),
    frameworkResults(kv, db, tenantId, now),
  ])
  const compliance = FRAMEWORKS.map(([k]) => ({
    framework: k,
    attention: fw[k].counts.attention ?? 0,
    titles: fw[k].rows.filter((r) => r.status === 'attention').slice(0, 5).map((r) => r.title),
    // the rows' ids, so a Malay report can show the translated titles (frontend/src/utils/reportText.js frameworkRow)
    ids: fw[k].rows.filter((r) => r.status === 'attention').slice(0, 5).map((r) => r.id),
  }))
  const asks: Decision[] = decisions({
    unassignedThreats: state.by_tier_unassigned[1] + state.by_tier_unassigned[2],
    // the urgent change window is for the P2s on an internet-facing device (counted: most urgent less every P1 lost
    // them when a P1 sat on a retired device, which the Alerts cards count and the posture card does not)
    mostUrgentInternet: state.urgent_internet,
    fixesPastSla: state.fixes_past_sla,
    fixedPerWeek: facts.fixes_resolved / (p.days / 7),
    openedPerWeek: facts.fixes_opened / (p.days / 7),
    notChecked: Math.max(0, sbom.coverage.computers - sbom.coverage.checked),
    newDevices: reviews.find((r) => r.kind === 'new_device')?.open ?? 0,
    complianceAttention: compliance.reduce((n, c) => n + c.attention, 0),
  })
  return {
    top_risks: risks, decisions: asks,
    posture_then: scores[0]?.parts.score ?? null,
    posture_history: scores.slice(1).map((h) => ({ at: h.at.toISOString(), score: h.parts.score })),
    // the backlog: opened against closed (fixed, or set aside as a false alarm or an accepted risk), as the Weekly
    opened_30d: facts.opened, fixed_30d: facts.resolved, closed_30d: facts.resolved + facts.closed_other,
    on_time_pct: facts.on_time_pct, on_time_then: prev.on_time_pct,
    // the counts behind the earlier figure: the PDF says them when they are few ("up 80 points" on one fix)
    on_time_then_of: { on_time: prev.resolved_on_time, of: prev.fixes_resolved },
    compliance,
  }
}

async function weeklyPart(db: DB, tenantId: string | undefined, kv: KVNamespace | null, lang: Lang, p: ReportPeriod, state: ReportState, now: Date) {
  const ws = weekStartOf(new Date(p.start))
  const prevWs = addWeeks(ws, -1)
  const [actNow, byOwner, longest, soon, facts, prev, weeks, scores, sbom, intel, reviews] = await Promise.all([
    actNowList(db, tenantId, lang),
    pastSlaByOwner(db, tenantId),
    longestLate(db, tenantId, lang, 10),
    dueSoon(db, tenantId, lang, 10),
    periodFacts(db, tenantId, p.start, p.end),
    periodFacts(db, tenantId, p.prevStart, p.prevEnd),
    // the two weeks, live with the recorded weeks' SQL; recorded weeks are per organisation (design §13.5)
    tenantId ? computeWeeks(db, tenantId, [prevWs, ws]) : Promise.resolve(null),
    tenantId ? dailyScores(db, tenantId, p.prevStart, now) : Promise.resolve([]),
    sbomSummary(db, tenantId),
    threatIntelSummary(db, kv, tenantId),
    reviewsByKind(db, tenantId),
  ])
  let weekVsWeek: Change[] | null = null
  if (weeks?.get(ws)) {
    // the posture row is the v2 score at each week's end, not the old daily snapshot (design §13.2)
    const withScore = (m: WeekMetrics | undefined, w: string) => m && ({ ...m, posture_score: scoreAt(scores, weekBounds(w).end.toISOString()) })
    weekVsWeek = compareWeeks(withScore(weeks.get(ws), ws)!, withScore(weeks.get(prevWs), prevWs) ?? null)
  }
  const pair = (now: number | null, then: number | null): Pair => ({ now, then })
  return {
    // state tiles carry no arrow (design §13.1): then is null
    tiles: {
      p1: pair(state.by_tier[1], null), p2: pair(state.by_tier[2], null), fixes_past_sla: pair(state.fixes_past_sla, null),
      new: pair(facts.opened, prev.opened), resolved: pair(facts.resolved, prev.resolved), on_time_pct: pair(facts.on_time_pct, prev.on_time_pct),
      on_time_then_of: { on_time: prev.resolved_on_time, of: prev.fixes_resolved },
    },
    act_now: actNow, late_by_owner: byOwner, longest_late: longest, due_soon: soon,
    changes: { ...facts.changes, opened: facts.opened, closed: facts.resolved + facts.closed_other, fixed: facts.resolved },
    week_vs_week: weekVsWeek,
    sbom, threat_intel: intel,
    reviews_by_kind: Object.fromEntries(reviews.filter((r) => r.late > 0).map((r) => [r.kind, r.late])) as Record<string, number>,
  }
}

async function monthlyPart(db: DB, tenantId: string | undefined, kv: KVNamespace | null, lang: Lang, p: ReportPeriod, state: ReportState, now: Date) {
  // the month's 7-day spans, and the 7 days ending at its start (open work then, for the scorecard's last month)
  const spans = monthSpans(p)
  const atStart = { key: 'start', s: new Date(Date.parse(p.start) - 7 * DAY).toISOString(), e: p.start }
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const inMonth = (col: unknown) => sql`(${col} >= ${p.start} and ${col} < ${p.end})`
  // out of service in the month: retired, lost or disposed then, or archived then and not seen since (services/weekly.ts)
  const removedInMonth = sql`((${assets.lifecycle} IN ('retired', 'lost', 'disposed') AND ${inMonth(sql`COALESCE(${assets.lifecycleAt}, ${assets.updatedAt})`)})
    OR (${inMonth(assets.archivedAt)} AND COALESCE(${lastSeenExpr()}, '') <= ${assets.archivedAt}))`
  const [facts, prev, scores, weeks, spots, longest, sbom, intel, intelMonth, coverage, baseline, devices, byKind, fw, sla] = await Promise.all([
    periodFacts(db, tenantId, p.start, p.end),
    periodFacts(db, tenantId, p.prevStart, p.prevEnd),
    dailyScores(db, tenantId, p.prevEnd, now),
    tenantId ? computeWindows(db, tenantId, [...spans, atStart]) : Promise.resolve(null),
    hotspots(db, tenantId, 10),
    longestLate(db, tenantId, lang, 10),
    sbomSummary(db, tenantId, 10),
    threatIntelSummary(db, kv, tenantId),
    intelInWindow(db, tenantId, p.start, p.end),
    coverageFindings(db, tenantId, now),
    baselineSummary(db, tenantId),
    db.select({
        inUse: sql<number>`count(*) filter (where ${inService()})`,
        added: sql<number>`count(*) filter (where ${inMonth(assets.createdAt)})`,
        removed: sql<number>`count(*) filter (where ${removedInMonth})`,
      }).from(assets).where(scope),
    // flaws attackers are using (P2), by kind of alert
    db.select({ kind: events.eventType, n: sql<number>`count(*)` }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, isOpenEvent(), sql`${tierExpr} = 2`)).groupBy(events.eventType),
    frameworkResults(kv, db, tenantId, now),
    tenantId ? slaHours(db, tenantId) : Promise.resolve(null),
  ])
  const then = weeks?.get(atStart.key) ?? null
  const cov = state.posture.coverage_parts
  return {
    scorecard: [
      { key: 'posture', now: scoreAt(scores, p.end), then: scoreAt(scores, p.start), guide: GUIDE_TARGETS.posture },
      { key: 'critical_threats', now: state.critical_threats, then: then ? then.open_by_tier[1] + then.open_by_tier[2] : null, guide: GUIDE_TARGETS.critical_threats },
      { key: 'fixes_past_sla', now: state.fixes_past_sla, then: then?.overdue_fix_end ?? null, guide: GUIDE_TARGETS.fixes_past_sla },
      { key: 'sla_attainment', now: facts.attainment_pct, then: prev.attainment_pct, guide: GUIDE_TARGETS.sla_attainment_pct },
      { key: 'on_time', now: facts.on_time_pct, then: prev.on_time_pct, guide: null },
      { key: 'median_fix', now: facts.median_fix_hours, then: prev.median_fix_hours, guide: null },
    ] as Array<{ key: 'posture' | 'critical_threats' | 'fixes_past_sla' | 'sla_attainment' | 'on_time' | 'median_fix'; now: number | null; then: number | null; guide: number | null }>,
    trends: {
      posture_daily: scores.filter((s) => Date.parse(s.at) >= Date.parse(p.start) && Date.parse(s.at) < Date.parse(p.end) + MYT_OFFSET_MS),
      // week_start and week_end: the span's first and last day, Malaysia time
      weeks: weeks ? spans.map((w) => {
        const m = weeks.get(w.key)!
        return { week_start: w.key, week_end: mytDate(Date.parse(w.e) - 1), opened: m.new, resolved: m.resolved, open_by_tier: m.open_by_tier }
      }) : null,
    },
    by_priority: facts.by_priority,
    hotspots: spots,
    coverage: {
      devices: Number(devices[0]?.inUse ?? 0), added: Number(devices[0]?.added ?? 0), removed: Number(devices[0]?.removed ?? 0),
      confirmed: coverage.confirmed, typed: cov.typed, seen_7d: cov.seen_7d, agents: cov.agents,
      software_checked: sbom.coverage,
      no_owner: coverage.counts.no_owner ?? 0, not_seen_30d: coverage.counts.not_seen ?? 0,
      baseline_pct: baseline.percent,
    },
    vulnerabilities: {
      new: facts.packages.opened, fixed: facts.packages.closed,
      exploited: sbom.exploited, overdue: sbom.overdue, vulnerable: sbom.vulnerable,
      top_upgrades: sbom.top_upgrades,
      exploited_by_kind: Object.fromEntries(byKind.map((r) => [r.kind, Number(r.n)])) as Record<string, number>,
    },
    threat_intel: { ...intel, ...intelMonth, mycert_touching: facts.changes.mycert_touching, new: facts.changes.new_intel },
    frameworks: fw,
    longest_late: longest,
    sla_hours: sla,
  }
}

export interface ReportData {
  report_type: ReportType
  language: Lang
  generated_at: string
  organisation: string | null
  period: ReportPeriod
  state: ReportState
  verdict: { level: Level }
  guide: typeof GUIDE_TARGETS
  executive?: Awaited<ReturnType<typeof executivePart>>
  weekly?: Awaited<ReturnType<typeof weeklyPart>>
  monthly?: Awaited<ReturnType<typeof monthlyPart>>
  /** every organisation (the platform superadmin's All tenants): one row each, never their alerts merged */
  portfolio?: Portfolio
}
export type { ReportRow, PeriodFacts }

/** kv: KV_CACHE, for the feed health and the frameworks' sources line (null: shown as unknown). */
export async function buildReportData(db: DB, tenantId: string | undefined, reportType: ReportType, kv: KVNamespace | null = null, lang: Lang = 'en', now = new Date()): Promise<ReportData> {
  const period = reportPeriod(reportType, now)
  const [state, org] = await Promise.all([
    reportState(db, tenantId),
    tenantId ? db.select({ name: tenants.name }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1) : Promise.resolve([]),
  ])
  const base: ReportData = {
    report_type: reportType, language: lang, generated_at: now.toISOString(),
    organisation: org[0]?.name ?? null,
    period, state,
    verdict: { level: verdictLevel({ p1: state.by_tier[1], p2: state.by_tier[2], mostUrgent: state.most_urgent, fixesPastSla: state.fixes_past_sla }) },
    guide: GUIDE_TARGETS,
  }
  if (!tenantId) {
    // every organisation: the portfolio summary for this type's period; the situation is the worst organisation's
    base.portfolio = await portfolioSummary(db, kv, reportType, period, now)
    const levels = base.portfolio.tenants.map((t) => t.level)
    base.verdict = { level: levels.includes('critical') ? 'critical' : levels.includes('elevated') ? 'elevated' : 'stable' }
    return base
  }
  if (reportType === 'executive') base.executive = await executivePart(db, tenantId, kv, lang, period, state, now)
  else if (reportType === 'weekly') base.weekly = await weeklyPart(db, tenantId, kv, lang, period, state, now)
  else base.monthly = await monthlyPart(db, tenantId, kv, lang, period, state, now)
  return base
}
