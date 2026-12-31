// The Weekly summary (docs/plans/2026-12-31-reports-split-design.md §9.2): for the team lead, 3 to 4 pages.
// Situation, six tiles, 1. Act now, 2. Late fixes by person, 3. Due in 7 days, 4. What changed, 5. Week against week,
// 6. Software with known flaws, 7. Warning signs, then the reviews past their deadline.
import { C, TIER_COLOR } from './reportPdfKit.js'
import { fewFixes } from './reportText.js'

export function buildWeekly(kit, data, t) {
  const st = data.state, wk = data.weekly, term = kit.term
  const handler = (r) => t.handlerName(r)
  const dueColor = (r) => (r.due_status === 'overdue' ? C.red : r.due_status === 'due_soon' ? C.amber : C.body)
  const pct = (v) => (v == null ? '-' : `${v}%`)
  const vs = (c) => (c.text ? { ...c, text: `${c.text} ${t.vsPrev.weekly}` } : c)

  kit.tiles([
    // the first three are open work now; the other three are the closed week's
    { value: String(wk.tiles.p1.now), label: term('p1'), why: `${t.tile.openNow} ${t.tile.p1}`, color: wk.tiles.p1.now ? C.red : C.ink },
    { value: String(wk.tiles.p2.now), label: term('p2'), why: `${t.tile.openNow} ${t.tile.p2}`, color: wk.tiles.p2.now ? C.red : C.ink },
    { value: String(wk.tiles.fixes_past_sla.now), label: term('fixesPastSla'), why: `${t.tile.openNow} ${t.tile.fixesPastSla(st.fixes_past_sla_unassigned)}`,
      color: wk.tiles.fixes_past_sla.now ? C.amber : C.ink },
    { value: String(wk.tiles.new.now), label: t.label.newProblems, why: t.tile.newProblems, change: vs(kit.change(wk.tiles.new.now, wk.tiles.new.then, 'down')) },
    { value: String(wk.tiles.resolved.now), label: t.label.fixedProblems, why: t.tile.fixed, change: vs(kit.change(wk.tiles.resolved.now, wk.tiles.resolved.then, 'up')) },
    { value: pct(wk.tiles.on_time_pct.now), label: t.label.fixesOnTime, why: t.tile.onTime,
      change: fewFixes(vs(kit.change(wk.tiles.on_time_pct.now, wk.tiles.on_time_pct.then, 'up', t.pointsUnit)), wk.tiles.on_time_then_of, t) },
  ], 3)

  // 1. Act now: every open P1 and P2, as on the Alerts page
  kit.section(1, t.section.actNow)
  kit.table([
    { label: t.col.no, w: 0.05, get: (r) => r.n, bold: true },
    { label: t.col.what, w: 0.3, get: (r) => r.action, bold: true, color: () => C.ink },
    { label: t.col.device, w: 0.17, get: (r) => r.asset },
    { label: t.col.why, w: 0.2, get: (r) => r.why },
    { label: t.col.deadline, w: 0.14, get: (r) => r.due, bold: true, color: dueColor },
    { label: t.col.handledBy, w: 0.14, get: handler, color: (r) => (r.handler ? C.body : C.amber) },
  ], wk.act_now.map((r, i) => ({ ...r, n: i + 1 })), { empty: t.noneOpen })
  // the list is capped (services/reportLists.ts actNowList): say so when there are more
  if (wk.act_now.length < st.critical_threats) kit.paragraph(t.week.actNowMore(wk.act_now.length, st.critical_threats), 8, C.muted)

  // 2. Late fixes by person, then the longest late by name
  kit.section(2, t.section.lateByOwner)
  kit.table([
    { label: t.col.handledBy, w: 0.34, get: handler, bold: true, color: (r) => (r.handler ? C.ink : C.amber) },
    { label: t.col.lateFixes, w: 0.14, align: 'right', get: (r) => r.late, bold: true },
    { label: 'P1', w: 0.1, align: 'right', get: (r) => r.p1, color: (r) => (r.p1 ? TIER_COLOR[1] : C.muted) },
    { label: 'P2', w: 0.1, align: 'right', get: (r) => r.p2, color: (r) => (r.p2 ? TIER_COLOR[2] : C.muted) },
    { label: 'P3', w: 0.1, align: 'right', get: (r) => r.p3 },
    { label: t.col.oldest, w: 0.22, align: 'right', get: (r) => t.daysLate(r.oldest_days), color: () => C.red },
  ], wk.late_by_owner, { empty: t.week.noneLate })
  if (wk.longest_late.length) {
    kit.subheading(t.section.longest[0])
    kit.paragraph(t.section.longest[1], 8.5, C.muted)
    lateTable(kit, t, wk.longest_late)
  }

  // 3. Due in the next 7 days
  kit.section(3, t.section.dueSoon)
  kit.paragraph(t.week.dueCount(wk.due_soon.count), 9)
  if (wk.due_soon.items.length) {
    kit.table([
      { label: t.col.what, w: 0.38, get: (r) => r.action, bold: true, color: () => C.ink },
      { label: t.col.device, w: 0.22, get: (r) => r.asset },
      { label: t.col.deadline, w: 0.2, get: (r) => r.due, bold: true, color: dueColor },
      { label: t.col.handledBy, w: 0.2, get: handler, color: (r) => (r.handler ? C.body : C.amber) },
    ], wk.due_soon.items)
  }

  // 4. What changed this week
  const ch = wk.changes
  kit.section(4, t.section.changes)
  kit.bullets([
    t.week.newDevices(ch.new_devices), t.week.newPorts(ch.new_ports), t.week.identity(ch.identity_changes),
    t.week.newExploited(ch.new_exploited), t.week.newIntel(ch.new_intel), t.week.mycert(ch.mycert_touching),
    t.week.backlog(ch.opened, ch.closed, ch.fixed),
  ])

  // 5. This week against last week
  kit.section(5, t.section.weekVsWeek)
  if (!wk.week_vs_week) kit.paragraph(t.week.noWeekTable, 9, C.muted)
  else {
    const n = (v) => (v == null ? '-' : String(v))
    const tone = (c) => (c.trend === 'better' ? C.green : c.trend === 'worse' ? C.red : C.muted)
    kit.table([
      { label: t.col.measure, w: 0.46, get: (r) => t.week.measures[r.key] ?? r.label, bold: true, color: () => C.ink },
      { label: t.col.thisWeek, w: 0.18, align: 'right', get: (r) => n(r.now) },
      { label: t.col.lastWeek, w: 0.18, align: 'right', get: (r) => n(r.then) },
      { label: t.col.change, w: 0.18, align: 'right', get: (r) => (r.delta == null ? '-' : `${r.delta > 0 ? '+' : ''}${r.delta}`), color: tone, bold: true },
    ], wk.week_vs_week)
  }

  // 6. Software with known flaws (the SBOM page)
  kit.section(6, t.section.sbom)
  const sb = wk.sbom
  kit.bullets([
    t.week.sbomExploited(sb.exploited), t.week.sbomOverdue(sb.overdue), t.week.sbomVulnerable(sb.vulnerable),
    t.week.checked(sb.coverage.checked, sb.coverage.computers),
  ])
  if (sb.top_upgrades.length) {
    kit.subheading(t.week.topUpgrades(sb.top_upgrades.length))
    upgradesTable(kit, t, sb.top_upgrades)
  }

  // 7. Warning signs (the Threat intel page)
  kit.section(7, t.section.intel)
  const ti = wk.threat_intel
  kit.bullets([t.week.intelOpen(ti.open), t.week.intelOverdue(ti.overdue), t.week.intelUnassigned(ti.unassigned)])
  kit.subheading(t.week.feedsHead)
  kit.bullets(ti.feeds.map((f) => ({ text: t.week.feed(f), color: f.ok === false ? C.red : C.body })), 8.5)

  // Appendix: the reviews (P4) past their deadline, kept apart from the fixes
  kit.section('', t.section.reviews)
  const reviews = Object.entries(wk.reviews_by_kind ?? {})
  if (!reviews.length) kit.paragraph(t.week.noReviews, 9, C.muted)
  else kit.table([
    { label: t.col.kind, w: 0.7, get: ([k]) => t.alertType[k] ?? k, bold: true, color: () => C.ink },
    { label: t.col.count, w: 0.3, align: 'right', get: ([, n]) => n },
  ], reviews)
}

/** The longest-late fixes: what, where, how late, who. */
export function lateTable(kit, t, rows) {
  kit.table([
    { label: t.col.what, w: 0.42, get: (r) => r.action, bold: true, color: () => C.ink },
    { label: t.col.device, w: 0.22, get: (r) => r.asset },
    { label: t.col.daysLate, w: 0.14, align: 'right', get: (r) => r.days_late ?? '-', bold: true, color: () => C.red },
    { label: t.col.handledBy, w: 0.22, get: (r) => t.handlerName(r), color: (r) => (r.handler ? C.body : C.amber) },
  ], rows)
}

/** The upgrades that clear the most computers. */
export function upgradesTable(kit, t, rows) {
  kit.table([
    { label: t.col.software, w: 0.5, get: (r) => r.package, bold: true, color: () => C.ink },
    { label: t.col.upgradeTo, w: 0.3, get: (r) => r.fix_to ?? t.noneYet },
    { label: t.col.computers, w: 0.2, align: 'right', get: (r) => r.computers },
  ], rows)
}
