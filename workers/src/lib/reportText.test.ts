import { test } from 'node:test'
import assert from 'node:assert/strict'
import { REPORT_TEXT, firstMention, reportDate, reportDateTime } from '../../../frontend/src/utils/reportText.js'
import { storyText } from './storyText'
import { dueLabel, whyAndDue } from './reportActions'

type Tree = Record<string, unknown>

/** Every key path of a text table, with the kind of value ('string' / 'function' / 'object'). */
function shape(obj: Tree, prefix = ''): string[] {
  return Object.entries(obj).flatMap(([k, v]) => {
    const path = prefix ? `${prefix}.${k}` : k
    if (Array.isArray(v)) return [`${path}:array${v.length}`]
    if (v && typeof v === 'object') return Object.keys(v).length ? shape(v as Tree, path) : [`${path}:map`]
    return [`${path}:${typeof v}`]
  })
}
/** The maps filled only in Malay (English shows the server's own words) */
const MS_ONLY = ['deviceType', 'advisoryStatus', 'rmitGroup', 'frameworkRow']

test('the report PDF text: Malay has every English key, with the same kind of value', () => {
  const en = shape(REPORT_TEXT.en).filter((p) => !MS_ONLY.some((m) => p.startsWith(`${m}:`)))
  const ms = new Set(shape(REPORT_TEXT.ms).map((p) => p.replace(/^(deviceType|advisoryStatus|rmitGroup|frameworkRow)\..*/, '$1:map')))
  for (const p of en) assert.ok(ms.has(p), `missing in Malay: ${p}`)
})

// Sample arguments for the report's sentence functions: numbers, or the objects some of them take (a decision, the
// report period, the open-work state, a feed).
const SAMPLE_STATE = { by_tier: { 1: 1, 2: 2, 3: 3, 4: 1 }, by_tier_unassigned: { 1: 1, 2: 0, 3: 2, 4: 1 }, critical_threats: 3, most_urgent: 2,
  fixes_past_sla: 12, fixes_past_sla_unassigned: 5, reviews_past_sla: 1, open_total: 7 }
const SAMPLE_PERIOD = { type: 'weekly', start: '2026-12-20T16:00:00.000Z', end: '2026-12-27T16:00:00.000Z', isoWeek: '2026-W52', month: '2026-11', days: 7 }
const SAMPLE_SLA = { compromise: [24, 24], kev_exposed: [168, 168], kev: [336, 336], critical: [72, 360], high: [720, 720], medium: [2160, 2160], low: [4320, 4320], review: [168, 168] }
const ARG_SETS: unknown[][] = [[1, 2, 3], [2, 5, 9], [{ n: 2, weeks: 3 }], [SAMPLE_PERIOD, '2026-12-31T01:00:00.000Z'], [SAMPLE_STATE], [{ source: 'MyCERT', ok: true, last_ok_at: '2026-12-30T22:00:00.000Z' }], [{ evidenced: 14, total: 93, partial_only: 6 }],
  [{ handler: 'alice', handler_inactive: true }], [SAMPLE_SLA],
  [{ organisations: 5, critical: 1, elevated: 2, stable: 2 }], [{ critical_threats: 2, most_urgent: 1, fixes_past_sla: 82, fixes_past_sla_unassigned: 77 }]]
const BROKEN = /undefined|NaN|\[object/
function call(fn: (...a: unknown[]) => unknown): string[] {
  const out: string[] = []
  for (const args of ARG_SETS) { try { out.push(String(fn(...args))) } catch { /* not this function's arguments */ } }
  // at least one set of sample arguments gives a whole sentence (the others may not be this function's arguments)
  assert.ok(out.some((s) => !BROKEN.test(s)), `no sample arguments fit ${fn.toString().slice(0, 80)}: ${out[0]}`)
  return out.filter((s) => !BROKEN.test(s))
}

/** Every value of a text table as text (functions called with sample arguments), keys left out. */
function values(v: unknown): string[] {
  if (typeof v === 'string') return [v]
  if (typeof v === 'function') return call(v as (...a: unknown[]) => unknown)
  if (Array.isArray(v)) return v.flatMap(values)
  if (v && typeof v === 'object') return Object.values(v).flatMap(values)
  return []
}

test('the Malay report text is Malay: no English sentence left behind', () => {
  const words = values(REPORT_TEXT.ms).join(' ')
  assert.doesNotMatch(words, /\b(the|alerts are|has been|days ago|overdue|Generated|Page \d|Week \d)\b/)
  assert.match(values(REPORT_TEXT.en).join(' '), /\bthe\b/)      // the check itself can find English
})

test('story sentences: both languages have every sentence, and English reads as it always did', () => {
  const en = storyText('en'), ms = storyText('ms')
  assert.deepEqual(Object.keys(ms).sort(), Object.keys(en).sort())
  assert.deepEqual(Object.keys(ms.why).sort(), Object.keys(en.why).sort())
  assert.deepEqual(Object.keys(ms.headline).sort(), Object.keys(en.headline).sort())
  assert.equal(en.upgrade('aiohttp 3.10.5', '3.14.1', 137), 'Upgrade aiohttp 3.10.5 to 3.14.1 (fixes 137 CVEs)')
  assert.equal(ms.upgrade('aiohttp 3.10.5', '3.14.1', 137), 'Naik taraf aiohttp 3.10.5 kepada 3.14.1 (membetulkan 137 CVE)')
  assert.equal(en.headline.stable, 'Stable: no critical or high alerts are open.')
  assert.equal(ms.headline.stable, 'Stabil: tiada amaran kritikal atau tinggi yang terbuka.')
  assert.equal(ms.why.severity('high'), 'keterukan tinggi')
})

test('due dates and report dates in Malay use Malay month names and Malaysia time', () => {
  const now = new Date('2026-12-01T00:00:00Z')
  assert.equal(dueLabel('2026-11-28T00:00:00Z', 'overdue', now, 'ms'), 'SLA dilanggar 3 hari lalu')
  assert.equal(dueLabel('2026-12-01T10:00:00Z', 'due_soon', now, 'ms'), 'dalam 10 jam')
  assert.equal(dueLabel('2026-12-20T00:00:00Z', 'open', now, 'ms'), '20 Dis')
  assert.equal(dueLabel('2026-11-28T00:00:00Z', 'overdue', now), 'SLA breached 3 days ago')
  assert.equal(reportDate('2026-08-31T20:00:00Z', 'ms'), '1 Sep 2026')            // already 1 September in Malaysia
  assert.equal(reportDateTime('2026-12-01T01:05:00Z', 'ms'), '1 Dis 2026, 09:05')
})

test('no dot or bar joins words in any report text, in either language', () => {
  for (const lang of ['en', 'ms'] as const) {
    for (const s of values(REPORT_TEXT[lang])) {
      assert.ok(!s.includes('·'), `${lang}: a dot joins words in: ${s}`)
      assert.ok(!s.includes(' | '), `${lang}: a bar joins words in: ${s}`)
    }
  }
})

test('first mention explains a term once per report, in both languages', () => {
  for (const lang of ['en', 'ms'] as const) {
    const term = firstMention(REPORT_TEXT[lang])
    const first = term('kev'), again = term('kev')
    assert.equal(again, 'KEV')
    assert.match(first, /^KEV \(.+\)$/)
    // another report starts again
    assert.equal(firstMention(REPORT_TEXT[lang])('kev'), first)
    // mid-sentence, a plain word is lower case; a name or an acronym is not
    const t2 = firstMention(REPORT_TEXT[lang])
    assert.equal(t2('sla', true).startsWith('SLA'), true)
  }
  const en = firstMention(REPORT_TEXT.en)
  assert.equal(en('criticalThreats'), 'Critical threats (possible break-ins and flaws attackers are using)')
  assert.equal(en('criticalThreats', true), 'critical threats')
  assert.equal(en('fixesPastSla', true), 'fixes past SLA (security fixes past their deadline)')
  // every term the design names, in both languages
  const KEYS = ['p1', 'p2', 'p3', 'p4', 'criticalThreats', 'mostUrgent', 'sla', 'fixesPastSla', 'reviewsPastSla', 'slaAttainment', 'mttr', 'posture',
    'exposure', 'onTime', 'coverage', 'kev', 'mycert', 'threatIntel', 'internetFacing', 'sbom', 'vulnerablePackage', 'agent', 'baseline',
    'advisory', 'rmit', 'pdpa', 'iso', 'epss', 'cvss']
  for (const lang of ['en', 'ms'] as const) for (const k of KEYS) assert.ok(Array.isArray((REPORT_TEXT[lang] as any).term[k]), `${lang}: term ${k}`)
})

test('the report sentences read as the design shows them', () => {
  const en = REPORT_TEXT.en as any, ms = REPORT_TEXT.ms as any
  assert.equal(en.sentence(SAMPLE_STATE), 'We have 3 critical threats: 1 possible break-in and 2 flaws attackers are using, 2 of them most urgent. 12 security fixes are past their deadline, 5 with no one assigned.')
  // a kind with none open is left out, not written as "0 possible break-ins"
  assert.equal(en.sentence({ ...SAMPLE_STATE, by_tier: { 1: 0, 2: 2, 3: 0, 4: 0 }, critical_threats: 2, most_urgent: 0 }),
    'We have 2 critical threats: 2 flaws attackers are using. 12 security fixes are past their deadline, 5 with no one assigned.')
  assert.ok(!ms.sentence({ ...SAMPLE_STATE, by_tier: { 1: 1, 2: 0, 3: 0, 4: 0 }, critical_threats: 1, most_urgent: 1 }).includes(' 0 '))
  assert.equal(en.sentence({ ...SAMPLE_STATE, by_tier: { 1: 0, 2: 0, 3: 0, 4: 0 }, critical_threats: 0, most_urgent: 0, fixes_past_sla: 0, fixes_past_sla_unassigned: 0 }),
    'No critical threats are open. No security fix is past its deadline.')
  assert.equal(en.periodText.weekly(SAMPLE_PERIOD, '2026-12-31T01:00:00.000Z'), 'Week of 21 to 27 December 2026 (week 52), with open work as of 31 Dec 2026')
  assert.equal(en.periodText.monthly({ ...SAMPLE_PERIOD, type: 'monthly', start: '2026-10-31T16:00:00.000Z', end: '2026-11-30T16:00:00.000Z' }, '2026-12-31T01:00:00.000Z'),
    'November 2026, with open work as of 31 Dec 2026')
  assert.equal(ms.periodText.monthly({ ...SAMPLE_PERIOD, type: 'monthly', start: '2026-10-31T16:00:00.000Z', end: '2026-11-30T16:00:00.000Z' }, '2026-12-31T01:00:00.000Z'),
    'November 2026, dengan kerja terbuka setakat 31 Dis 2026')
  assert.equal(en.header.weekly('Lab network'), 'Weekly security summary for Lab network')
  assert.equal(en.header.monthly(null), 'Monthly security report for all organisations')
  assert.equal(en.decision.late_fixes({ n: 82, weeks: 6, growing: false }), 'Support the team on 82 late fixes: at the current pace the late ones clear in about 6 weeks.')
  assert.equal(en.decision.late_fixes({ n: 82, weeks: 6, growing: true }),
    'Support the team on 82 late fixes: at the current pace the late ones take about 6 weeks, but new fixes arrive faster than they are closed.')
  assert.ok(!ms.decision.late_fixes({ n: 82, weeks: 6, growing: true }).includes('undefined'))
  assert.ok(en.typeHelp.executive && ms.typeHelp.monthly)
})

// Review: "Fixes done on time 54%" sat beside the posture part "Fixed on time 16" on one page, two measures with one
// name. The posture part is "Within deadline" (open risk not yet late); closed fixes on time have one name everywhere.
test('each on-time measure has one name, and the posture part is not one of them', () => {
  const { en, ms } = REPORT_TEXT as any
  assert.equal(en.term.onTime[0], 'Within deadline')
  assert.equal(ms.term.onTime[0], 'Belum melepasi tarikh akhir')
  for (const [lang, t] of [['en', en], ['ms', ms]] as const) {
    assert.equal(t.label.fixedByDeadline, undefined, `${lang}: the Weekly tile uses label.fixesOnTime`)
    assert.equal(t.portfolio.col.onTime, t.label.fixesOnTime, lang)
    assert.ok(t.month.score.on_time.startsWith(t.label.fixesOnTime), lang)
    assert.notEqual(t.term.onTime[0], t.label.fixesOnTime, lang)
  }
  assert.ok(!JSON.stringify(en).includes('Fixed on time'))
  assert.equal(en.month.score.on_time, 'Fixes done on time (of those closed this month)')
  // the earlier figure's counts, said when it rests on few fixes
  assert.equal(en.thenOf(0, 1), '(then 0 of 1 on time)')
  assert.equal(ms.thenOf(0, 1), '(ketika itu 0 daripada 1 tepat masa)')
})

// The posture score's three parts carry the Dashboard's names (components/dashboard/SecurityOverview.jsx) and read as
// scores where higher is better: "Exposure 77" read as badly exposed when 77 is a good part score.
test('the posture parts are named as on the Dashboard, as scores out of 100', () => {
  const { en, ms } = REPORT_TEXT as any
  assert.deepEqual([en.term.exposure[0], en.term.onTime[0], en.term.coverage[0]], ['Open risk', 'Within deadline', 'Estate watched'])
  for (const k of ['exposure', 'onTime', 'coverage']) {
    assert.match(en.term[k][1], /out of 100/)
    assert.match(ms.term[k][1], /daripada 100/)
    assert.match(en.better.parts[k], /^100 means/)
    assert.match(ms.better.parts[k], /^100 bermakna/)
  }
})

// "Due in the next 7 days" lists what the Dashboard counts as due in 7 days: fixes and change reviews together (on
// staging 26 of 27 were new-device reviews), so it does not call them all fixes.
test('the due-soon section says it holds fixes and change reviews', () => {
  const { en, ms } = REPORT_TEXT as any
  assert.equal(en.week.dueCount(27), '27 alerts fall due in the next 7 days, fixes and change reviews together, as on the Dashboard.')
  assert.equal(en.week.dueCount(1), '1 alert falls due in the next 7 days, fixes and change reviews together, as on the Dashboard.')
  assert.match(en.section.dueSoon[1], /^Fixes and change reviews /)
  assert.match(ms.week.dueCount(27), /^27 amaran /)
  assert.match(ms.section.dueSoon[1], /^Pembetulan dan semakan perubahan /)
})

// Final review: EPSS and CVSS stay out of the main text (design §8.2); the Weekly has no appendix to explain them
test('why a fix matters is in plain words, never EPSS or CVSS', () => {
  for (const lang of ['en', 'ms'] as const) {
    const { why } = whyAndDue(storyText(lang), lang, 'cve_detected', 'critical', { max_epss: 0.34, max_cvss: 9.8 }, { isInternetFacing: false, criticalityScore: 0 })
    assert.equal(why.length, 2, why.join(' / '))
    for (const w of why) assert.ok(!/EPSS|CVSS/.test(w), w)
  }
  assert.deepEqual(whyAndDue(storyText('en'), 'en', 'cve_detected', 'critical', { max_epss: 0.34, max_cvss: 9.8 }, { isInternetFacing: false, criticalityScore: 0 }).why,
    ['high chance of attack (34%)', 'severity 9.8 of 10'])
})

// Final review: the Weekly's state figures are "now", its week table is the closed week; the week row of fixed by
// deadline counts every priority (services/weekly.ts), unlike the fixes-only tile
test('the Weekly tells now from the closed week, and all priorities from fixes', () => {
  const { en, ms } = REPORT_TEXT as any
  assert.equal(en.tile.openNow, 'Open now.')
  assert.equal(ms.tile.openNow, 'Terbuka sekarang.')
  assert.equal(en.week.measures.on_time_pct, 'Fixed by their deadline, all priorities (%)')
  assert.equal(ms.week.measures.on_time_pct, 'Dibetulkan menjelang tarikh akhir, semua keutamaan (%)')
  assert.equal(en.week.actNowMore(15, 52), 'This list shows the first 15 of 52 open P1 and P2 alerts; the Alerts page lists them all.')
  assert.match(ms.week.actNowMore(15, 52), /15 daripada 52/)
})

// Deferred minors: the backlog is opened against closed in every report, with the fixes apart; a deactivated handler
// is marked; the devices line has the removed ones; the Monthly prints the fix deadlines in force; the Compliance rows
// say their on-time figure counts every alert, unlike the scorecard's fixes
test('the backlog, the handler, the devices line, the deadlines and the Compliance on-time note', () => {
  const { en, ms } = REPORT_TEXT as any
  assert.equal(en.better.backlog(30, 120, 98, 90), 'In 30 days, 120 new problems were found and 98 were closed (90 fixed, 8 set aside as false alarms or accepted risks), so the backlog grew by 22.')
  assert.equal(en.better.backlog(30, 10, 12, 12), 'In 30 days, 10 new problems were found and 12 were closed, all fixed, so the backlog shrank by 2.')
  assert.equal(en.week.backlog(40, 31, 29), 'The backlog: 40 new, 31 closed (29 fixed, 2 set aside as false alarms or accepted risks), so it grew by 9.')
  assert.match(ms.better.backlog(30, 120, 98, 90), /98 ditutup \(90 dibetulkan, 8 /)
  assert.equal(en.handlerName({ handler: 'alice', handler_inactive: true }), 'alice (inactive)')
  assert.equal(en.handlerName({ handler: 'alice', handler_inactive: false }), 'alice')
  assert.equal(en.handlerName({ handler: null }), 'no one yet')
  assert.equal(ms.handlerName({ handler: 'alice', handler_inactive: true }), 'alice (tidak aktif)')
  assert.equal(en.month.devicesLine(20, 3, 1), 'Devices in use: 20 (3 added and 1 removed this month).')
  assert.equal(en.month.slaLine(SAMPLE_SLA), 'Fix deadlines in force: P1 24 hours. P2 7 days on a device reachable from the internet, 14 days elsewhere. P3 by severity: critical 3 to 15 days, high 30 days, medium 90 days, low 180 days. P4 7 days.')
  assert.match(ms.month.slaLine(SAMPLE_SLA), /^Tarikh akhir pembetulan yang berkuat kuasa: P1 24 jam\./)
  assert.match(en.fw.onTimeNote, /every alert closed in the last 30 days/)
  assert.ok(ms.fw.onTimeNote.length > 20)
})

// Final review: the MyCERT warnings that concern us are not a subset of those published this month
test('the Monthly MyCERT line keeps published and concerning apart', () => {
  const { en, ms } = REPORT_TEXT as any
  assert.equal(en.month.mycertLine(3, 12), 'MyCERT warnings published this month: 3. MyCERT warnings linked to our open alerts: 12.')
  assert.ok(!/of which|daripadanya/.test(en.month.mycertLine(3, 12) + ms.month.mycertLine(3, 12)))
})
