// The Executive briefing (docs/plans/2026-12-31-reports-split-design.md §9.1): for the director, 1 to 2 pages.
// Situation, four tiles, 1. Top 3 risks, 2. Decisions needed, 3. Is it getting better, 4. Compliance at a glance.
import { C } from './reportPdfKit.js'
import { fewFixes, reportDate } from './reportText.js'

export function buildExecutive(kit, data, t) {
  const st = data.state, ex = data.executive, term = kit.term
  const score = st.posture?.score ?? 0
  const handler = (r) => t.handlerName(r)

  kit.tiles([
    { value: String(score), label: term('posture'), why: t.tile.posture,
      color: score >= 80 ? C.green : score >= 50 ? C.amber : C.red,
      change: withPeriod(kit.change(score, ex.posture_then, 'up'), t.vsPrev.executive) },
    { value: String(st.critical_threats), label: term('criticalThreats'), why: t.tile.criticalThreats(st.most_urgent),
      color: st.critical_threats ? C.red : C.ink },
    { value: String(st.fixes_past_sla), label: term('fixesPastSla'), why: t.tile.fixesPastSla(st.fixes_past_sla_unassigned),
      color: st.fixes_past_sla ? C.amber : C.ink },
    { value: ex.on_time_pct == null ? '-' : `${ex.on_time_pct}%`, label: t.label.fixesOnTime, why: t.tile.onTime,
      change: fewFixes(withPeriod(kit.change(ex.on_time_pct, ex.on_time_then, 'up', t.pointsUnit), t.vsPrev.executive), ex.on_time_then_of, t) },
  ], 4)

  kit.section(1, t.section.topRisks)
  if (!ex.top_risks.length) kit.paragraph(t.noneOpen, 9, C.muted)
  ex.top_risks.forEach((r, i) => {
    kit.ensure(29)
    kit.itemGap()
    kit.paragraph(`${i + 1}. ${term(`p${r.tier}`)}: ${r.action}`, 9.5, C.ink)
    kit.bullets([
      `${t.risk.what}: ${t.risk.impact[r.tier] ?? t.risk.impact[3]}`,
      `${t.risk.where}: ${r.asset}`,
      { text: `${t.risk.deadline}: ${r.due}`, color: r.due_status === 'overdue' ? C.red : C.body },
      { text: `${t.risk.handledBy}: ${handler(r)}`, color: r.handler ? C.body : C.amber },
    ], 8.5)
  })

  kit.section(2, t.section.decisions)
  kit.numbered(ex.decisions.length ? ex.decisions.map((d) => t.decision[d.code](d)) : [t.noDecision])

  // the score line and the chart (lineChart needs its height + 10) stay with the title
  kit.section(3, t.section.better, 42)
  const hist = ex.posture_history ?? []
  kit.paragraph(t.better.scoreLine(score, ex.posture_then), 9)
  kit.lineChart(hist.map((h) => ({ value: h.score })), {
    h: 22, first: hist[0] ? reportDate(hist[0].at, kit.lang) : '', last: hist.length ? reportDate(hist[hist.length - 1].at, kit.lang) : '',
  })
  kit.hbar(term('exposure'), st.posture?.exposure ?? null, t.better.parts.exposure)
  kit.hbar(term('onTime'), st.posture?.on_time ?? null, t.better.parts.onTime)
  kit.hbar(term('coverage'), st.posture?.coverage ?? null, st.posture?.coverage == null ? t.better.noCoverage : t.better.parts.coverage)
  kit.paragraph(t.better.backlog(data.period.days, ex.opened_30d, ex.closed_30d ?? ex.fixed_30d, ex.fixed_30d), 9)

  kit.section(4, t.section.compliance)
  kit.bullets(ex.compliance.map((c) => ({ text: t.compliance.line(t.compliance.names[c.framework], c.attention), sub: c.titles.map((title, i) => t.frameworkRow[c.ids?.[i]] ?? title) })), 8.5)
  kit.paragraph(t.compliance.closing, 8.5, C.muted)
}

const withPeriod = (c, words) => (c.text ? { ...c, text: `${c.text} ${words}` } : c)
