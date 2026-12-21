// Security posture report (PDF, built in the browser with jsPDF from GET /reports/data).
//
// Storyline, in the order an IT security admin decides in:
//   Page 1  Situation: the verdict in one sentence and the numbers behind it,
//           1. Decisions for this period, 2. Do these first (ranked fixes with asset,
//           reason, deadline and owner).
//   Page 2  3. Where the risk is (hotspot assets) · 4. What changed this period ·
//           5. Remediation progress (advisories, fix-time: overdue, due in 7 days, estimated work,
//              on-time %, typical time to resolve per alert type; longest overdue, unowned alerts) ·
//           6. Coverage and blind spots.
//   Then    Appendix (weekly and monthly reports): highest-risk CVEs, open advisories,
//           inventory by type, threat-intel feeds, last scan.
// The words are in reportText.js, in English or Bahasa Melayu (lang; data.language from the server).
// jsPDF's standard fonts are Latin-1 only, so every string goes through safe().
import { jsPDF } from 'jspdf'
import { hoursText, workText } from './fixTime.js'
import { reportDate, reportDateTime, reportText } from './reportText.js'

const C = {
  navy: [11, 22, 45], navySub: [148, 170, 205], eagle: [11, 111, 240], ink: [15, 23, 42], body: [51, 65, 85],
  muted: [100, 116, 139], line: [226, 232, 240], zebra: [247, 249, 252], white: [255, 255, 255],
  red: [200, 30, 45], redBg: [254, 236, 238], amber: [180, 100, 0], amberBg: [255, 246, 225],
  green: [4, 128, 84], greenBg: [228, 247, 238], blueBg: [234, 243, 255],
}
const LEVEL = {
  critical: { fg: C.red, bg: C.redBg },
  elevated: { fg: C.amber, bg: C.amberBg },
  stable: { fg: C.green, bg: C.greenBg },
}
const SEV = { critical: C.red, high: [200, 90, 10], medium: C.amber, low: C.muted }
const OS_NAME = { windows: 'Windows', linux: 'Linux', macos: 'macOS' }

const safe = (s) => String(s ?? '')
  .replace(/[–—]/g, '-').replace(/[‘’]/g, "'").replace(/[“”]/g, '"').replace(/…/g, '...')
  .replace(/[^\x20-\x7E\xA0-\xFF]/g, ' ').replace(/\s+/g, ' ').trim()

export function buildPdf(data, reportType, lang = data?.language ?? 'en') {
  const t = reportText(lang)
  const fmtDate = (d) => reportDate(d, lang)
  const hours = (h) => hoursText(h, lang)
  const work = (h) => workText(h, lang)
  const doc = new jsPDF({ unit: 'mm', format: 'a4' })
  const W = 210, H = 297, M = 14, CW = W - M * 2, BOTTOM = H - 16
  const story = data.story ?? {}
  const risk = story.risk ?? {}
  const levelKey = LEVEL[story.verdict?.level] ? story.verdict.level : 'stable'
  const level = LEVEL[levelKey]
  const days = story.period_days ?? 30
  const now = new Date(data.generated_at ?? Date.now())
  const from = new Date(now.getTime() - days * 86400000)
  const typeName = t.typeNames[reportType] ?? t.securityReport
  let y = 0

  const font = (size, style = 'normal', color = C.body) => { doc.setFont('helvetica', style); doc.setFontSize(size); doc.setTextColor(...color) }
  const fill = (c) => doc.setFillColor(...c)
  const stroke = (c) => doc.setDrawColor(...c)

  // ── page frame ──
  const runningHeader = () => {
    fill(C.navy); doc.rect(0, 0, W, 10, 'F')
    font(7.5, 'bold', C.white); doc.text('UMEagleEye CAASM', M, 6.5)
    font(7.5, 'normal', C.navySub); doc.text(safe(`${typeName} - ${t.range(fmtDate(from), fmtDate(now))}`), W - M, 6.5, { align: 'right' })
    y = 18
  }
  const newPage = () => { doc.addPage(); runningHeader() }
  const ensure = (h) => { if (y + h > BOTTOM) newPage() }

  const sectionTitle = (num, title, note) => {
    ensure(16)
    font(12, 'bold', C.ink); doc.text(safe(num ? `${num}. ${title}` : title), M, y)
    if (note) { font(8, 'normal', C.muted); doc.text(safe(note), W - M, y, { align: 'right' }) }
    y += 2
    stroke(C.eagle); doc.setLineWidth(0.5); doc.line(M, y, M + 18, y)
    stroke(C.line); doc.setLineWidth(0.2); doc.line(M + 18, y, W - M, y)
    y += 5
  }

  const paragraph = (text, size = 9, color = C.body, width = CW) => {
    font(size, 'normal', color)
    const lines = doc.splitTextToSize(safe(text), width)
    ensure(lines.length * size * 0.42 + 1)
    doc.text(lines, M, y)
    y += lines.length * size * 0.42 + 1.5
  }

  // A table with wrapped cells; repeats its header on a new page.
  const table = (cols, rows, { empty = '-', size = 8 } = {}) => {
    const lh = size * 0.42
    const head = () => {
      fill(C.zebra); doc.rect(M, y - 3.6, CW, 6, 'F')
      font(7, 'bold', C.muted)
      let x = M
      for (const col of cols) {
        doc.text(safe(col.label).toUpperCase(), col.align === 'right' ? x + col.w - 2 : x + 2, y, { align: col.align === 'right' ? 'right' : 'left' })
        x += col.w
      }
      y += 4.5
    }
    ensure(14); head()
    if (rows.length === 0) { paragraph(empty, 8.5, C.muted); y += 2; return }
    for (const row of rows) {
      const cells = cols.map(col => {
        const v = typeof col.get === 'function' ? col.get(row) : row[col.key]
        const text = Array.isArray(v) ? v.map(safe).join('; ') : safe(v)
        return doc.splitTextToSize(text || '-', col.w - 4)
      })
      const rowH = Math.max(...cells.map(c => c.length)) * lh + 2.6
      if (y + rowH > BOTTOM) { newPage(); head() }
      let x = M
      cols.forEach((col, ci) => {
        const color = col.color ? col.color(row) : C.body
        font(size, col.bold ? 'bold' : 'normal', color)
        doc.text(cells[ci], col.align === 'right' ? x + col.w - 2 : x + 2, y + 0.6, { align: col.align === 'right' ? 'right' : 'left' })
        x += col.w
      })
      y += rowH
      stroke(C.line); doc.setLineWidth(0.15); doc.line(M, y - 3, W - M, y - 3)
    }
    y += 2
  }

  // A row of number tiles.
  const tiles = (items, h = 17) => {
    ensure(h + 4)
    const gap = 3, w = (CW - gap * (items.length - 1)) / items.length
    items.forEach((tile, i) => {
      const x = M + i * (w + gap)
      fill(tile.bg ?? C.zebra); stroke(C.line); doc.setLineWidth(0.2); doc.roundedRect(x, y, w, h, 1.5, 1.5, 'FD')
      font(15, 'bold', tile.color ?? C.ink); doc.text(safe(tile.value), x + 3, y + 7.5)
      font(6.8, 'normal', C.muted); doc.text(doc.splitTextToSize(safe(tile.label), w - 5), x + 3, y + 11.5)
    })
    y += h + 5
  }

  // ════ Page 1: situation ════
  fill(C.navy); doc.rect(0, 0, W, 30, 'F')
  font(9, 'bold', C.navySub); doc.text('UMEagleEye CAASM', M, 10)
  font(16, 'bold', C.white); doc.text(safe(`${typeName}: ${t.titleSuffix}`), M, 18.5)
  font(8.5, 'normal', C.navySub)
  doc.text(safe(t.period(fmtDate(from), fmtDate(now), days)), M, 25)
  doc.text(safe(t.generated(reportDateTime(now, lang))), W - M, 25, { align: 'right' })
  y = 38

  // the verdict
  const headline = safe(story.verdict?.headline ?? t.noData)
  font(10.5, 'bold', C.ink)
  const hl = doc.splitTextToSize(headline, CW - 10)
  font(8, 'normal', C.body)
  const blind = story.verdict?.blind_spot ? doc.splitTextToSize(safe(story.verdict.blind_spot), CW - 10) : []
  const vh = 10 + hl.length * 4.6 + (blind.length ? blind.length * 3.8 + 2 : 0)
  fill(level.bg); doc.roundedRect(M, y, CW, vh, 2, 2, 'F')
  font(8, 'bold', level.fg); doc.text(safe(`${t.situation}: ${t.level[levelKey]}`), M + 5, y + 6)
  font(10.5, 'bold', C.ink); doc.text(hl, M + 5, y + 11.5)
  if (blind.length) { font(8, 'normal', C.body); doc.text(blind, M + 5, y + 11.5 + hl.length * 4.6 + 1) }
  y += vh + 6

  const score = data.posture_score ?? 0
  const trend = data.score_trend
  tiles([
    { value: `${score}/100`, label: t.tiles.posture(trend), color: score >= 80 ? C.green : score >= 50 ? C.amber : C.red },
    { value: String(risk.critical ?? 0), label: t.tiles.openCritical, color: risk.critical ? C.red : C.ink },
    { value: String(risk.high ?? 0), label: t.tiles.openHigh, color: risk.high ? SEV.high : C.ink },
    // exploited_or_intel counts each alert once (a KEV alert can also be a threat-intel match); older stories lack it
    { value: String(risk.exploited_or_intel ?? ((risk.kev ?? 0) + (risk.threat_intel ?? 0))), label: t.tiles.exploitedOrIntel, color: (risk.kev || risk.threat_intel) ? C.red : C.ink },
    { value: String(risk.exposed_assets ?? 0), label: t.tiles.exposedAssets, color: risk.exposed_assets ? C.red : C.ink },
    { value: String(data.sla_breaches ?? 0), label: t.tiles.pastTarget, color: data.sla_breaches ? C.amber : C.ink },
  ])

  const ch = story.changes ?? {}
  const pr = story.progress ?? {}
  const cv = story.coverage ?? {}
  // decisions, from the facts above
  const decisions = []
  // tier 1 (possible compromise) and 2 (exploited) among the top actions: the ones to start with
  const urgent = (story.actions ?? []).filter(a => a.tier === 1 || a.tier === 2).length
  if (urgent) decisions.push(t.decisions.urgent(urgent))
  if (risk.exposed_assets) decisions.push(t.decisions.exposure(risk.exposed_assets))
  if (pr.unassigned_critical) decisions.push(t.decisions.assign(pr.unassigned_critical))
  if (data.sla_breaches) decisions.push(t.decisions.escalate(data.sla_breaches))
  if (ch.new_devices) decisions.push(t.decisions.review(ch.new_devices))
  if (cv.total && cv.cve_checked < cv.total) decisions.push(t.decisions.agent(cv.total - cv.cve_checked))
  if (cv.no_owner) decisions.push(t.decisions.owners(cv.no_owner))
  if (!decisions.length) decisions.push(t.decisions.none)
  sectionTitle(1, t.s1[0], t.s1[1])
  decisions.forEach((d, i) => {
    font(9, 'normal', C.body)
    const lines = doc.splitTextToSize(safe(d), CW - 9)
    ensure(lines.length * 3.9 + 2)
    fill(C.eagle); doc.circle(M + 2.2, y - 1.1, 2.2, 'F')
    font(7, 'bold', C.white); doc.text(String(i + 1), M + 2.2, y - 0.1, { align: 'center' })
    font(9, 'normal', C.body); doc.text(lines, M + 7, y)
    y += lines.length * 3.9 + 2.2
  })

  y += 2
  sectionTitle(2, t.s2[0], t.s2[1])
  table([
    { label: '#', w: 7, get: r => r.rank, bold: true },
    { label: t.col.action, w: 58, get: r => r.action, bold: true, color: () => C.ink },
    { label: t.col.asset, w: 33, get: r => (r.ip ? `${r.asset} (${r.ip})` : r.asset) },
    { label: t.col.why, w: 44, get: r => r.why },
    // the fix-time target: a date, "in N hours", or "N days overdue"
    { label: t.col.due, w: 20, get: r => r.due ?? '—',
      color: r => (r.due_status === 'overdue' ? C.red : r.due_status === 'due_soon' ? C.amber : C.body), bold: true },
    { label: t.col.owner, w: 20, get: r => r.owner ?? (r.assigned ? t.assignedYes : t.unassigned), color: r => (r.owner || r.assigned ? C.body : C.amber) },
  ], story.actions ?? [], { empty: t.emptyActions })

  // ════ Page 2: the picture behind it ════
  newPage()
  sectionTitle(3, t.s3[0], t.s3[1])
  table([
    { label: t.col.asset, w: 42, get: r => (r.ip ? `${r.asset} (${r.ip})` : r.asset), bold: true, color: () => C.ink },
    { label: t.col.type, w: 22, get: r => t.deviceType[r.device_type] ?? r.device_type },
    { label: t.col.exposure, w: 22, get: r => (r.internet_facing ? t.internetFacing : t.internal), color: r => (r.internet_facing ? C.red : C.body) },
    { label: t.col.critical, w: 15, align: 'right', get: r => r.critical, color: r => (r.critical ? C.red : C.muted) },
    { label: t.col.high, w: 13, align: 'right', get: r => r.high, color: r => (r.high ? SEV.high : C.muted) },
    // exploited in the wild: CISA KEV or a MyCERT advisory
    { label: t.col.exploited, w: 15, align: 'right', get: r => r.kev, color: r => (r.kev ? C.red : C.muted) },
    { label: t.col.cveChecked, w: 16, get: r => (r.cve_checked ? t.yes : t.noSbom), color: r => (r.cve_checked ? C.body : C.amber) },
    { label: t.col.owner, w: 37, get: r => r.owner ?? t.none },
  ], story.hotspots ?? [], { empty: t.emptyHotspots })

  sectionTitle(4, t.s4(days))
  tiles([
    { value: String(ch.opened ?? 0), label: t.changes.newAlerts },
    { value: String(ch.closed ?? 0), label: t.changes.closed },
    { value: String(ch.new_critical ?? 0), label: t.changes.newCritical, color: ch.new_critical ? C.red : C.ink },
    { value: String(ch.new_devices ?? 0), label: t.changes.newDevices, color: ch.new_devices ? C.amber : C.ink },
    { value: String(ch.new_ports ?? 0), label: t.changes.newPorts, color: ch.new_ports ? C.amber : C.ink },
  ], 15)
  // Weekly report: the last finished week against the week before (workers/src/services/weekly.ts)
  const wow = data.week_over_week
  if (wow && (wow.vs_last_week ?? []).length) {
    font(8.5, 'bold', C.ink); ensure(10)
    doc.text(safe(t.weekCompare(wow.iso_week, wow.backfilled)), M, y); y += 4
    const fmtN = (v) => (v == null ? '-' : String(v))
    const fmtD = (c) => (c?.delta == null ? '-' : `${c.delta > 0 ? '+' : ''}${c.delta}`)
    const tone = (c) => (c?.trend === 'better' ? C.green : c?.trend === 'worse' ? C.red : C.muted)
    table([
      { label: t.col.measure, w: 82, get: r => r.label, bold: true, color: () => C.ink },
      { label: t.col.week(wow.iso_week), w: 36, align: 'right', get: r => fmtN(r.now) },
      { label: t.col.weekBefore, w: 36, align: 'right', get: r => fmtN(r.then) },
      { label: t.col.change, w: 28, align: 'right', get: r => fmtD(r), color: r => tone(r), bold: true },
    ], wow.vs_last_week)
  }
  const net = (ch.opened ?? 0) - (ch.closed ?? 0)
  paragraph(net > 0 ? t.backlogGrew(net, ch.opened ?? 0, ch.closed ?? 0)
    : net < 0 ? t.backlogShrank(-net, ch.opened ?? 0, ch.closed ?? 0) : t.backlogEven)
  y += 2

  sectionTitle(5, t.s5)
  tiles([
    { value: String(pr.open ?? 0), label: t.progress.open },
    { value: String(pr.in_progress ?? 0), label: t.progress.inProgress },
    { value: String(pr.acknowledged ?? 0), label: t.progress.acknowledged },
    { value: String(pr.resolved_in_period ?? 0), label: t.progress.resolvedIn(days), color: pr.resolved_in_period ? C.green : C.ink },
    { value: String(pr.unassigned_critical ?? 0), label: t.progress.criticalNoAssignee, color: pr.unassigned_critical ? C.red : C.ink },
  ], 15)
  // Fix-time figures for management (workers/src/services/fixTime.ts): work in estimated hours, on-time %,
  // and how long each kind of alert takes to resolve here
  const ft = data.fix_time
  if (ft) {
    font(8.5, 'bold', C.ink); ensure(24); doc.text(safe(t.fixHeading), M, y); y += 4
    const onTime = ft.on_time_30d ?? {}
    tiles([
      { value: String(ft.overdue?.count ?? 0), label: t.fix.overdue(work(ft.overdue?.hours ?? 0)), color: ft.overdue?.count ? C.red : C.ink },
      { value: String(ft.due_7d?.count ?? 0), label: t.fix.due7(work(ft.due_7d?.hours ?? 0)), color: ft.due_7d?.count ? C.amber : C.ink },
      { value: `${Math.round(ft.open?.hours ?? 0)} ${lang === 'ms' ? 'jam' : 'h'}`, label: t.fix.estimated(ft.open?.count ?? 0, Math.round((ft.open?.hours ?? 0) / 0.8) / 10) },
      { value: onTime.pct == null ? '-' : `${onTime.pct}%`, label: t.fix.onTime(onTime.on_time ?? 0, onTime.resolved ?? 0),
        color: onTime.pct == null ? C.ink : onTime.pct >= 80 ? C.green : onTime.pct >= 50 ? C.amber : C.red },
    ], 15)
    const ttr = (ft.time_to_resolve ?? []).slice(0, 8)
    if (ttr.length) {
      table([
        { label: t.col.alertType, w: 80, get: r => t.alertType[r.type] ?? r.type, bold: true, color: () => C.ink },
        { label: t.col.resolved90, w: 42, align: 'right', get: r => r.resolved },
        { label: t.col.typical, w: 60, align: 'right',
          get: r => (r.reliable ? hours(r.median_hours) : t.fix.fewerThan(hours(r.median_hours), ft.min_resolved ?? 10)),
          color: r => (r.reliable ? C.body : C.muted) },
      ], ttr)
    }
    paragraph(t.fix.note(ft.min_resolved ?? 10), 7.5, C.muted)
    y += 2
  }
  if ((pr.sla_breaches ?? []).length) {
    font(8.5, 'bold', C.ink); ensure(8); doc.text(safe(t.longestOverdue), M, y); y += 4
    table([
      { label: t.col.overdue, w: 18, get: r => t.daysN(r.age_days), color: () => C.red, bold: true },
      { label: t.col.alert, w: 140, get: r => ((r.summary ?? '').length > 200 ? `${r.summary.slice(0, 200).replace(/\s+\S*$/, '')}...` : r.summary) },
      { label: t.col.assigned, w: 24, get: r => (r.assigned ? t.yes : t.no), color: r => (r.assigned ? C.body : C.amber) },
    ], pr.sla_breaches)
  }

  const pct = cv.total ? Math.round((cv.cve_checked / cv.total) * 100) : 0
  sectionTitle(6, t.s6[0], t.s6[1])
  tiles([
    { value: String(cv.total ?? 0), label: t.coverage.known },
    { value: `${cv.cve_checked ?? 0} (${pct}%)`, label: t.coverage.cveChecked, color: pct < 50 ? C.amber : C.ink },
    { value: String(cv.with_agent ?? 0), label: t.coverage.agent },
    { value: String(cv.not_seen_recently ?? 0), label: t.coverage.notSeen, color: cv.not_seen_recently ? C.amber : C.ink },
    { value: String(cv.no_owner ?? 0), label: t.coverage.noOwner, color: cv.no_owner ? C.amber : C.ink },
  ], 15)
  paragraph(t.coverageNote, 8, C.muted)
  y += 2
  // Coverage findings (workers services/coverageFindings.ts): the dashboard's and the Inventory's counts
  if (cv.findings) {
    font(8.5, 'bold', C.ink); ensure(20); doc.text(safe(t.findingsHeading), M, y); y += 4
    if (cv.confirmed?.total) paragraph(t.confirmedLine(cv.confirmed.percent ?? 0, cv.confirmed.count, cv.confirmed.total), 8.5, C.body)
    const rows = Object.entries(t.findings)
      .filter(([k]) => (cv.findings[k] ?? 0) > 0 && (k !== 'not_in_register' || cv.register_connected))
      .map(([k, [label, definition]]) => ({ k, label, definition, n: cv.findings[k] }))
    table([
      { label: '#', w: 14, align: 'right', get: r => String(r.n), bold: true, color: r => (r.k === 'retired_active' ? C.red : C.amber) },
      { label: t.findingsHeading, w: 44, get: r => r.label, bold: true, color: () => C.ink },
      { label: '', w: CW - 58, get: r => r.definition },
    ], rows, { empty: t.noFindings })
  }
  // Security baseline (workers/src/services/securityBaseline.ts): checks aligned with BNM RMiT, settings from CIS
  const sb = data.security_baseline
  if (sb && sb.computers > 0) {
    font(8.5, 'bold', C.ink); ensure(24); doc.text(safe(t.baselineHeading), M, y); y += 4
    const tone = (p, tg) => (p == null || tg == null ? C.ink : p >= tg ? C.green : p >= 80 ? C.amber : C.red)
    tiles([
      { value: sb.percent == null ? '-' : `${sb.percent}%`, label: t.baseline.passed(sb.target), color: tone(sb.percent, sb.target) },
      { value: t.baseline.ofN(sb.at_target, sb.assessed), label: t.baseline.atTarget, color: sb.at_target < sb.assessed ? C.amber : C.green },
      ...Object.entries(sb.by_os ?? {}).map(([os, v]) => ({ value: v.percent == null ? '-' : `${v.percent}%`, label: t.baseline.osAtTarget(OS_NAME[os] ?? os, v.at_target, v.assessed), color: tone(v.percent, sb.target) })),
    ], 15)
    if ((sb.lowest ?? []).length) {
      table([
        { label: t.col.computer, w: 90, get: r => r.hostname ?? r.asset_id.slice(0, 8), bold: true, color: () => C.ink },
        { label: t.col.system, w: 30, get: r => OS_NAME[r.os] ?? r.os },
        { label: t.col.checksPassed, w: 30, align: 'right', get: r => `${r.percent}%`, color: r => tone(r.percent, r.target), bold: true },
        { label: t.col.target, w: 30, align: 'right', get: r => `${r.target}%` },
      ], sb.lowest)
    }
    // Per RMiT requirement, weakest first: which requirement the organisation meets least
    if ((sb.by_group ?? []).length) {
      table([
        { label: t.col.rmitRequirement, w: 80, get: r => t.rmitGroup[r.group] ?? r.title, bold: true, color: () => C.ink },
        { label: t.col.rmitParas, w: 50, get: r => r.paras },
        { label: t.col.checksPassed, w: 30, align: 'right', get: r => (r.percent == null ? '-' : `${r.percent}%`), color: r => tone(r.percent, sb.target), bold: true },
        { label: t.col.of, w: 20, align: 'right', get: r => `${r.passed} / ${r.judged}` },
      ], [...sb.by_group].sort((a, b) => (a.percent ?? 101) - (b.percent ?? 101)))
    }
    paragraph(t.baselineNote, 7.5, C.muted)
    y += 2
  }

  // The Frameworks page's tabs (workers/src/lib/frameworks/rmitOrg.ts, pdpa.ts, iso27001.ts): every row in the Monthly
  // report, only those needing attention in the Executive briefing
  const frameworkSection = (fw, heading, outsideNote) => {
    if (!fw || (reportType !== 'monthly' && reportType !== 'executive')) return
    const STATUS_COLOR = { attention: C.amber, partial: C.muted, ok: C.green, info: C.muted }
    const shown = reportType === 'executive' ? fw.rows.filter(r => r.status === 'attention') : fw.rows
    font(8.5, 'bold', C.ink); ensure(24); doc.text(safe(heading), M, y); y += 4
    tiles([
      { value: String(fw.counts.attention ?? 0), label: t.fw.needAttention, color: fw.counts.attention ? C.amber : C.green },
      { value: String(fw.counts.partial ?? 0), label: t.fw.partial },
      { value: String(fw.counts.ok ?? 0), label: t.fw.ok, color: C.green },
    ], 15)
    table([
      { label: t.col.requirement, w: 55, get: r => `${t.frameworkRow[r.id] ?? r.title} (${r.ref})`, bold: true, color: () => C.ink },
      { label: t.col.shows, w: 95, get: r => (r.detail ? `${r.figure}. ${r.detail}` : r.figure) },
      { label: t.col.status, w: 30, get: r => t.fw.status[r.status] ?? r.status, color: r => STATUS_COLOR[r.status] ?? C.body, bold: true },
    ], shown, { empty: t.fw.empty })
    paragraph(`${t.fw.evidence(reportType === 'executive')}${t.fw.rowsInEnglish}${outsideNote} ${fw.issue}.`, 7.5, C.muted)
    y += 2
  }
  frameworkSection(data.rmit_org, t.fw.rmitHeading, t.fw.rmitOutside)
  frameworkSection(data.pdpa_org, t.fw.pdpaHeading, t.fw.pdpaOutside)
  frameworkSection(data.iso_org, t.fw.isoHeading, data.iso_org?.coverage ? t.fw.isoOutside(data.iso_org.coverage) : '')

  // ════ Appendix (weekly / monthly) ════
  if (reportType !== 'executive') {
    newPage()
    // One SBOM alert per vulnerable package (details.shape 'package'); older alerts one per CVE
    const pkgAlert = r => r.details?.shape === 'package'
    sectionTitle('A', t.sA[0], t.sA[1])
    table([
      { label: t.col.package, w: 50, get: r => `${r.details?.package_name ?? ''} ${r.details?.package_version ?? ''}`, bold: true, color: () => C.ink },
      { label: t.col.cves, w: 36, get: r => (pkgAlert(r)
        ? `${r.details.cve_count}${r.details.top_cves?.[0] ? ` (${r.details.top_cves[0].id})` : ''}`
        : r.details?.cve_id ?? t.unknown) },
      { label: t.col.cvss, w: 14, align: 'right', get: r => r.details?.max_cvss ?? r.details?.cvss_base_score ?? '-' },
      { label: t.col.exploited, w: 15, get: r => (pkgAlert(r) ? String(r.details.kev_count ?? 0) : r.details?.kev ? t.yes : t.no), color: r => (r.details?.kev ? C.red : C.muted) },
      { label: t.col.risk, w: 14, align: 'right', get: r => (r.compositeRiskScore == null ? '-' : Number(r.compositeRiskScore).toFixed(1)) },
      { label: t.col.fix, w: 27, get: r => (pkgAlert(r) ? (r.details.fix_to ?? t.noneYet)
        : Array.isArray(r.details?.fix_versions) ? r.details.fix_versions.slice(0, 2).join(', ') : '-') },
      { label: t.col.since, w: 20, get: r => fmtDate(r.timestamp) },
    ], data.top_cves ?? [], { empty: t.emptyPackages })

    sectionTitle('B', t.sB[0], t.sB[1])
    table([
      { label: t.col.status, w: 24, get: r => t.advisoryStatus[r.status] ?? (r.status ?? '').replace('_', ' '), color: r => (r.status === 'open' ? C.red : C.amber), bold: true },
      { label: t.col.summary, w: 136, get: r => ((r.summary ?? '').length > 240 ? `${r.summary.slice(0, 240).replace(/\s+\S*$/, '')}...` : r.summary) },
      { label: t.col.created, w: 22, get: r => fmtDate(r.createdAt) },
    ], data.open_advisories ?? [], { empty: t.emptyAdvisories })

    sectionTitle('C', t.sC)
    const byType = (data.asset_by_type ?? []).map(r => `${t.deviceType[r.deviceType] ?? r.deviceType} ${r.count}`).join(', ')
    paragraph(t.inventoryLine(byType || t.none, data.internet_facing ?? 0, data.sbom_count ?? 0))
    const feeds = (data.cti_summary ?? []).map(r => `${r.source} ${r.count}`).join(', ')
    paragraph(t.feedsLine(feeds || t.none))
    const ls = data.last_scan
    paragraph(ls ? t.lastScan(reportDateTime(ls.startedAt, lang), ls.scanType, ls.hostsDiscovered) : t.noScan)
  }

  // footer on every page
  const pages = doc.getNumberOfPages()
  for (let p = 1; p <= pages; p++) {
    doc.setPage(p)
    stroke(C.line); doc.setLineWidth(0.2); doc.line(M, H - 10, W - M, H - 10)
    font(7, 'normal', C.muted)
    doc.text(safe(t.confidential), M, H - 6)
    doc.text(safe(t.page(p, pages)), W - M, H - 6, { align: 'right' })
  }
  return doc
}
