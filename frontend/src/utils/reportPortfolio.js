// The portfolio summary (the platform superadmin's "All tenants" report, workers/src/services/reportPortfolio.ts):
// one row per organisation, worst first, for the chosen type's period. Tiles, 1. Needs your attention, 2. Every
// organisation, 3. Activity and data, 4. Warning sources, then how to read it. No device name or username: the
// details are in each organisation's own reports.
import { C } from './reportPdfKit.js'
import { reportDate } from './reportText.js'

const LEVEL_COLOR = { critical: C.red, elevated: C.amber, stable: C.green }
const STALE_DAYS = 7
const DAY = 86_400_000

/** Whole days since the organisation's newest device sighting (null: none yet). */
export const daysSince = (at, now) => (at ? Math.floor((Date.parse(now) - Date.parse(at)) / DAY) : null)

export function buildPortfolio(kit, data, t) {
  const pf = data.portfolio, tt = pf.totals, P = t.portfolio, term = kit.term
  const pctText = (v) => (v == null ? '-' : `${v}%`)
  const stale = (r) => r.devices > 0 && (r.last_data == null || daysSince(r.last_data, data.generated_at) > STALE_DAYS)

  kit.tiles([
    { value: String(tt.organisations), label: P.tile.organisations, why: P.tile.levels(tt), color: tt.critical ? C.red : tt.elevated ? C.amber : C.green },
    { value: String(tt.critical_threats), label: term('criticalThreats'), why: P.tile.together, color: tt.critical_threats ? C.red : C.ink },
    { value: String(tt.fixes_past_sla), label: term('fixesPastSla'), why: P.tile.together, color: tt.fixes_past_sla ? C.amber : C.ink },
    { value: tt.posture_median == null ? '-' : String(tt.posture_median), label: P.tile.median, why: P.tile.medianWhy,
      color: tt.posture_median == null ? C.ink : tt.posture_median >= 80 ? C.green : tt.posture_median >= 50 ? C.amber : C.red },
  ], 4)

  // 1. Needs your attention: every organisation not stable, whose data stopped arriving, or with no devices yet
  // (that one scores 100 and reads Stable with nothing to score)
  kit.section(1, P.section.attention)
  const empty = (r) => r.devices === 0
  const attention = pf.tenants.filter((r) => r.level !== 'stable' || stale(r) || empty(r))
  if (!attention.length) kit.paragraph(P.allStable, 9, C.muted)
  else kit.bullets(attention.map((r) => ({
    text: empty(r) && r.level === 'stable' ? `${r.organisation}: ${P.noDevices}`
      : `${r.organisation}: ${P.level[r.level]}. ${P.attentionLine(r)}${stale(r) ? ` ${P.staleLine(daysSince(r.last_data, data.generated_at))}` : ''}`,
    color: r.level === 'critical' ? C.red : C.body,
  })))

  // 2. Every organisation: where each one stands now, and its deadlines over the period
  kit.section(2, P.section.every)
  kit.table([
    { label: P.col.organisation, w: 0.2, get: (r) => r.organisation, bold: true, color: () => C.ink },
    { label: P.col.situation, w: 0.13, get: (r) => P.level[r.level], bold: true, color: (r) => LEVEL_COLOR[r.level] },
    { label: P.col.posture, w: 0.11, align: 'right', get: (r) => `${r.posture}${r.posture_then == null ? '' : ` (${r.posture - r.posture_then >= 0 ? '+' : ''}${r.posture - r.posture_then})`}` },
    { label: P.col.critical, w: 0.1, align: 'right', get: (r) => r.critical_threats, color: (r) => (r.critical_threats ? C.red : C.body) },
    { label: P.col.late, w: 0.12, align: 'right', get: (r) => r.fixes_past_sla, color: (r) => (r.fixes_past_sla ? C.amber : C.body) },
    { label: P.col.attainment, w: 0.13, align: 'right', get: (r) => `${pctText(r.sla_attainment_pct)}${r.sla_attainment_then == null || r.sla_attainment_pct == null ? '' : ` (${P.was} ${r.sla_attainment_then}%)`}` },
    { label: P.col.onTime, w: 0.11, align: 'right', get: (r) => pctText(r.on_time_pct) },
    { label: P.col.watched, w: 0.1, align: 'right', get: (r) => (r.estate_watched == null ? '-' : String(r.estate_watched)) },
  ], pf.tenants, { empty: P.none })

  // 3. Activity and data: the period's flow, and whether each organisation's data and reports keep coming
  kit.section(3, P.section.activity)
  kit.table([
    { label: P.col.organisation, w: 0.22, get: (r) => r.organisation, bold: true, color: () => C.ink },
    { label: P.col.devices, w: 0.1, align: 'right', get: (r) => r.devices },
    { label: P.col.opened, w: 0.09, align: 'right', get: (r) => r.opened },
    { label: P.col.closed, w: 0.09, align: 'right', get: (r) => r.closed },
    { label: P.col.backlog, w: 0.12, align: 'right', get: (r) => { const n = r.opened - r.closed; return n > 0 ? `+${n}` : String(n) }, color: (r) => (r.opened > r.closed ? C.amber : C.body) },
    { label: P.col.lastData, w: 0.19, get: (r) => (r.last_data ? reportDate(r.last_data, kit.lang) : P.never), color: (r) => (stale(r) ? C.red : C.body) },
    { label: P.col.lastReport(t.typeNames[data.report_type]), w: 0.19, get: (r) => (r.last_report ? reportDate(r.last_report, kit.lang) : P.never), color: (r) => (r.last_report ? C.body : C.muted) },
  ], pf.tenants, { empty: P.none })

  // 4. Warning sources: the same feeds serve every organisation
  kit.section(4, P.section.feeds)
  kit.bullets(pf.feeds.map((f) => ({ text: t.week.feed(f), color: f.ok === false ? C.red : C.body })), 8.5)

  kit.section('', P.section.read)
  kit.bullets([...P.notes, ...(pf.sla_differs ? [P.slaDiffers] : [])], 8)
}
