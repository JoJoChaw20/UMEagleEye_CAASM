// The Monthly report (docs/plans/2026-12-31-reports-split-design.md §9.3): for management and auditors, 4 to 6 pages.
// Situation, scorecard, 1. Trends, 2. Deadlines by priority, 3. Where the risk sits, 4. Devices and how much we can see,
// 5. Software with known flaws, 6. Warning signs, 7. Compliance, 8. The 10 longest-late fixes, then how the figures are made.
import { C, TIER_COLOR } from './reportPdfKit.js'
import { reportDate } from './reportText.js'
import { lateTable, upgradesTable } from './reportWeekly.js'

// which way is better, and how each scorecard figure is written
const SCORE = {
  posture: { better: 'up' }, critical_threats: { better: 'down' }, fixes_past_sla: { better: 'down' },
  sla_attainment: { better: 'up', pct: true }, on_time: { better: 'up', pct: true }, median_fix: { better: 'down', hours: true },
}

export function buildMonthly(kit, data, t) {
  const mo = data.monthly, term = kit.term
  const fmt = (key, v) => (v == null ? '-' : SCORE[key].pct ? `${v}%` : SCORE[key].hours ? t.hours(v) : String(v))
  // each measure's own label, with only the term's explanation added when this is the term's first mention
  const why = (key) => (term(key) === t.term[key][0] ? '' : t.term[key][1])
  const explain = { posture: why('posture'), critical_threats: why('criticalThreats'), fixes_past_sla: why('fixesPastSla'),
    sla_attainment: why('slaAttainment'), on_time: '', median_fix: why('mttr') }

  // Scorecard: this month, guide, last month, change
  kit.section('', t.section.scorecard)
  kit.table([
    { label: t.col.measure, w: 0.4, get: (r) => `${t.month.score[r.key]}${explain[r.key] ? ` (${explain[r.key]})` : ''}`, bold: true, color: () => C.ink },
    { label: t.col.thisMonth, w: 0.15, align: 'right', get: (r) => fmt(r.key, r.now), bold: true },
    { label: t.col.guide, w: 0.12, align: 'right', get: (r) => (r.guide == null ? '-' : fmt(r.key, r.guide)) },
    { label: t.col.lastMonth, w: 0.15, align: 'right', get: (r) => fmt(r.key, r.then) },
    { label: t.col.change, w: 0.18, align: 'right', get: (r) => change(kit, r).text || '-', color: (r) => change(kit, r).color, bold: true },
  ], mo.scorecard)
  kit.paragraph(t.guideNote, 7.5, C.muted)

  // 1. Trends
  kit.section(1, t.section.trends)
  kit.subheading(t.month.trendsPosture)
  const daily = mo.trends.posture_daily ?? []
  kit.lineChart(daily.map((d) => ({ value: d.score })), {
    h: 26, first: daily[0] ? reportDate(daily[0].at, kit.lang) : '', last: daily.length ? reportDate(daily[daily.length - 1].at, kit.lang) : '',
  })
  if (!mo.trends.weeks) kit.paragraph(t.month.noWeeks, 9, C.muted)
  else {
    // each span's first and last day: 1-7 Nov (the spans stay inside the month)
    const day = (d) => reportDate(`${d}T00:00:00+08:00`, kit.lang).replace(/\s\d{4}$/, '')
    const weekLabel = (w) => (w.week_end && w.week_end !== w.week_start ? `${day(w.week_start).split(' ')[0]}-${day(w.week_end)}` : day(w.week_start))
    kit.subheading(t.month.trendsWeeks)
    kit.pairedBars(mo.trends.weeks.map((w) => ({ label: weekLabel(w), a: w.opened, b: w.resolved })), { aLabel: t.label.newProblems, bLabel: t.label.fixedProblems })
    kit.subheading(t.month.trendsTiers)
    kit.table([
      { label: t.col.weekStart, w: 0.32, get: (w) => weekLabel(w), bold: true, color: () => C.ink },
      ...[1, 2, 3, 4].map((n) => ({ label: `P${n}`, w: 0.17, align: 'right', get: (w) => w.open_by_tier[n] ?? 0, color: () => TIER_COLOR[n] })),
    ], mo.trends.weeks)
  }

  // 2. Deadlines by priority (the SLA performance page, for the month)
  kit.section(2, t.section.deadlines)
  kit.table([
    { label: t.col.priority, w: 0.2, get: (r) => term(`p${r.tier}`), bold: true, color: (r) => TIER_COLOR[r.tier] },
    { label: t.col.fellDue, w: 0.09, align: 'right', get: (r) => r.fell_due },
    { label: t.col.met, w: 0.08, align: 'right', get: (r) => r.met },
    { label: t.col.shareMet, w: 0.1, align: 'right', get: (r) => (r.attainment_pct == null ? '-' : `${r.attainment_pct}%`), bold: true,
      color: (r) => (r.attainment_pct == null ? C.muted : r.attainment_pct >= 95 ? C.green : r.attainment_pct >= 70 ? C.amber : C.red) },
    { label: term('mttr'), w: 0.17, align: 'right', get: (r) => (r.median_fix_hours == null ? '-' : t.hours(r.median_fix_hours)) },
    { label: `${t.col.lateNow}: ${t.col.d0_30}`, w: 0.12, align: 'right', get: (r) => r.late_now.d0_30 },
    { label: t.col.d31_90, w: 0.12, align: 'right', get: (r) => r.late_now.d31_90 },
    { label: t.col.d90p, w: 0.12, align: 'right', get: (r) => r.late_now.d90p, color: (r) => (r.late_now.d90p ? C.red : C.body) },
  ], mo.by_priority)

  // 3. Where the risk sits
  kit.section(3, t.section.risk)
  kit.table([
    { label: t.col.device, w: 0.32, get: (r) => r.asset, bold: true, color: () => C.ink },
    { label: t.col.criticalThreats, w: 0.14, align: 'right', get: (r) => r.critical_threats, color: (r) => (r.critical_threats ? C.red : C.muted) },
    { label: t.col.fixes, w: 0.14, align: 'right', get: (r) => r.fixes },
    { label: term('internetFacing'), w: 0.16, get: (r) => (r.internet_facing ? t.yes : t.no), color: (r) => (r.internet_facing ? C.red : C.body) },
    { label: t.col.handlers, w: 0.24, get: (r) => t.month.handlers(r.handlers, r.unassigned), color: (r) => (r.handlers ? C.body : C.amber) },
  ], mo.hotspots, { empty: t.noneOpen })
  const kinds = Object.entries(mo.vulnerabilities.exploited_by_kind ?? {})
  kit.subheading(t.month.exploitedHead)
  kit.bullets(kinds.length ? kinds.map(([k, n]) => `${t.alertType[k] ?? k}: ${n}`) : [t.noneOpen])

  // 4. Devices and how much we can see
  const cv = mo.coverage
  kit.section(4, t.section.devices)
  kit.bullets([
    t.month.devicesLine(cv.devices, cv.added, cv.removed ?? 0),
    t.month.confirmedLine(cv.confirmed.count, cv.confirmed.total),
    t.month.typedLine(cv.typed.count, cv.typed.total),
    t.month.seenLine(cv.seen_7d.count, cv.seen_7d.total),
    ...(cv.agents ? [t.month.agentsLine(cv.agents.online, cv.agents.deployed)] : []),
    t.month.checkedLine(cv.software_checked.checked, cv.software_checked.computers),
    t.month.noOwnerLine(cv.no_owner), t.month.notSeenLine(cv.not_seen_30d),
    t.month.baselineLine(cv.baseline_pct),
  ])

  // 5. Software with known flaws
  const vu = mo.vulnerabilities
  kit.section(5, t.section.vulns)
  kit.bullets([t.month.vulnNew(vu.new), t.month.vulnFixed(vu.fixed), t.month.vulnExploited(vu.exploited), t.month.vulnOpen(vu.vulnerable)])
  if (vu.top_upgrades.length) {
    kit.subheading(t.week.topUpgrades(vu.top_upgrades.length))
    upgradesTable(kit, t, vu.top_upgrades)
  }

  // 6. Warning signs
  const ti = mo.threat_intel
  kit.section(6, t.section.intelMonth)
  kit.bullets([
    t.month.mycertLine(ti.mycert_published, ti.mycert_touching),
    t.month.intelLine(ti.new, ti.closed),
    t.week.intelOpen(ti.open), t.week.intelOverdue(ti.overdue), t.week.intelUnassigned(ti.unassigned),
  ])
  kit.subheading(t.week.feedsHead)
  kit.bullets(ti.feeds.map((f) => ({ text: t.week.feed(f), color: f.ok === false ? C.red : C.body })), 8.5)

  // 7. Compliance: every point, as on the Compliance page
  kit.section(7, t.section.frameworks)
  const fw = mo.frameworks
  frameworkSection(kit, t, fw.rmit, t.fw.rmitHeading, t.fw.rmitOutside)
  frameworkSection(kit, t, fw.pdpa, t.fw.pdpaHeading, t.fw.pdpaOutside)
  frameworkSection(kit, t, fw.iso, t.fw.isoHeading, fw.iso?.coverage ? t.fw.isoOutside(fw.iso.coverage) : '')
  // the rows keep the Compliance page's on-time measure (every alert), unlike the scorecard's fixes
  kit.paragraph(t.fw.onTimeNote, 7.5, C.muted)

  // 8. The 10 longest-late fixes
  kit.section(8, t.section.longest10)
  if (mo.longest_late.length) lateTable(kit, t, mo.longest_late)
  else kit.paragraph(t.week.noneLate, 9, C.muted)

  // Appendix
  kit.section('', t.section.appendix)
  kit.bullets([...t.month.appendix, ...(mo.sla_hours ? [t.month.slaLine(mo.sla_hours)] : [])], 8)
}

function change(kit, r) {
  const unit = SCORE[r.key].pct ? kit.t.pointsUnit : ''
  return kit.change(r.now, r.then, SCORE[r.key].better, unit)
}

/** One framework: its counts, then every row with what UMEagleEye shows and its status. */
function frameworkSection(kit, t, fw, heading, outsideNote) {
  if (!fw) return
  const STATUS_COLOR = { attention: C.amber, partial: C.muted, ok: C.green, info: C.muted }
  kit.subheading(heading)
  kit.tiles([
    { value: String(fw.counts.attention ?? 0), label: t.fw.needAttention, color: fw.counts.attention ? C.amber : C.green },
    { value: String(fw.counts.partial ?? 0), label: t.fw.partial },
    { value: String(fw.counts.ok ?? 0), label: t.fw.ok, color: C.green },
  ], 3)
  kit.table([
    { label: t.col.requirement, w: 0.3, get: (r) => `${t.frameworkRow[r.id] ?? r.title} (${r.ref})`, bold: true, color: () => C.ink },
    { label: t.col.shows, w: 0.53, get: (r) => (r.detail ? `${r.figure}. ${r.detail}` : r.figure) },
    { label: t.col.status, w: 0.17, get: (r) => t.fw.status[r.status] ?? r.status, color: (r) => STATUS_COLOR[r.status] ?? C.body, bold: true },
  ], fw.rows, { empty: t.fw.empty })
  kit.paragraph(`${t.fw.evidence(false)}${t.fw.rowsInEnglish}${outsideNote} ${fw.issue}.`, 7.5, C.muted)
}
