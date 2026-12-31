// The three report PDFs (frontend/src/utils/reportPdf.js and its layouts), built from real payloads of the seeded world
// (services/reportData.ts on db/testing/reportWorld.ts), as the queue builds them (queues/consumer.ts).
import test from 'node:test'
import assert from 'node:assert/strict'
import { buildPdf } from '../../../frontend/src/utils/reportPdf.js'
import { REPORT_TEXT } from '../../../frontend/src/utils/reportText.js'
import { DEVICE_OWNER, HANDLER_EMAIL, seedReportWorld } from '../db/testing/reportWorld'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant } from '../db/testing/seed'
import { buildReportData } from './reportData'

const TYPES = ['executive', 'weekly', 'monthly'] as const
const pdf = (data: unknown, type: string, lang: string) => buildPdf(data, type, lang) as unknown as { getNumberOfPages(): number; output(): string }

/** Every device and action name 80 characters long, as a long hostname or package name would be. */
function stretch(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stretch)
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k,
      (k === 'asset' || k === 'action' || k === 'package') && typeof x === 'string' ? `${x}-${'x'.repeat(80)}`.slice(0, 80) : stretch(x)]))
  }
  return v
}

test('each type builds in English and Malay, and the Executive is at most 2 pages', async () => {
  const w = await seedReportWorld()
  try {
    for (const type of TYPES) {
      for (const lang of ['en', 'ms'] as const) {
        const data = await buildReportData(w.t.db, w.tenantId, type, null, lang)
        const doc = pdf(data, type, lang)
        assert.ok(doc.getNumberOfPages() >= 1, `${type} ${lang}`)
        if (type === 'executive') assert.ok(doc.getNumberOfPages() <= 2, `executive ${lang} is ${doc.getNumberOfPages()} pages`)
      }
    }
  } finally { w.t.close() }
})

test('an organisation with nothing yet: every type builds, the Executive on one page', async () => {
  const t = testDb()
  try {
    const empty = await seedTenant(t.db)
    for (const type of TYPES) {
      const doc = pdf(await buildReportData(t.db, empty, type, null, 'en'), type, 'en')
      assert.ok(doc.getNumberOfPages() >= 1)
      if (type === 'executive') assert.equal(doc.getNumberOfPages(), 1)
    }
    // every organisation together, which has no week table
    for (const type of TYPES) assert.ok(pdf(await buildReportData(t.db, undefined, type, null, 'ms'), type, 'ms').getNumberOfPages() >= 1)
  } finally { t.close() }
})

test('long names in Malay: every type builds, the Executive still at most 2 pages', async () => {
  const w = await seedReportWorld()
  try {
    for (const type of TYPES) {
      const doc = pdf(stretch(await buildReportData(w.t.db, w.tenantId, type, null, 'ms')), type, 'ms')
      if (type === 'executive') assert.ok(doc.getNumberOfPages() <= 2, `executive is ${doc.getNumberOfPages()} pages`)
    }
  } finally { w.t.close() }
})

test('no device owner and no email in any PDF; the handler is named by username', async () => {
  const w = await seedReportWorld()
  try {
    for (const type of TYPES) {
      const text = pdf(await buildReportData(w.t.db, w.tenantId, type, null, 'en'), type, 'en').output()
      assert.ok(!text.includes(DEVICE_OWNER), `${type}: device owner`)
      assert.ok(!text.includes(HANDLER_EMAIL) && !text.includes('example.com'), `${type}: an email`)
      if (type !== 'executive') assert.ok(text.includes('alice'), `${type}: the handler's username`)
    }
  } finally { w.t.close() }
})

test('no dot or bar joins words in any PDF text', async () => {
  const w = await seedReportWorld()
  try {
    for (const type of TYPES) for (const lang of ['en', 'ms'] as const) {
      const text = pdf(await buildReportData(w.t.db, w.tenantId, type, null, lang), type, lang).output()
      // the PDF's text runs are "(...) Tj"; a "·" is written as the raw Latin-1 byte, or as \267 when escaped
      const runs = [...text.matchAll(/\((.*?)\) Tj/g)].map((m) => m[1]!)
      assert.ok(runs.length > 20)
      for (const r of runs) assert.ok(!r.includes(' | ') && !r.includes('\\267') && !r.includes('\u00b7'), `${type} ${lang}: ${r}`)
    }
  } finally { w.t.close() }
})

test('a term is explained once, never inside its own explanation', async () => {
  const w = await seedReportWorld()
  try {
    for (const type of TYPES) for (const lang of ['en', 'ms'] as const) {
      const text = pdf(await buildReportData(w.t.db, w.tenantId, type, null, lang), type, lang).output()
      const all = [...text.matchAll(/\((.*?)\) Tj/g)].map((m) => m[1]!).join(' ').replace(/\\([()])/g, '$1')
      for (const [base] of Object.values((REPORT_TEXT as Record<string, { term: Record<string, [string, string]> }>)[lang]!.term)) {
        assert.ok(!all.includes(`(${base} (`), `${type} ${lang}: "${base}" explained inside itself`)
      }
    }
  } finally { w.t.close() }
})

// Deferred minors in the PDFs: an inactive handler is marked, the Monthly prints the deadlines in force, the removed
// devices, and says what the Compliance rows' on-time figure counts
test('the PDFs mark an inactive handler, and the Monthly prints deadlines, removed devices and the Compliance note', async () => {
  const w = await seedReportWorld()
  try {
    w.t.raw.exec(`UPDATE users SET is_active = 0 WHERE user_id = '${w.alice}'`)
    const runs = (doc: { output(): string }) => [...doc.output().matchAll(/\((.*?)\) Tj/g)].map((m) => m[1]!).join(' ').replace(/\\([()])/g, '$1')
    for (const type of ['weekly', 'monthly'] as const) {
      assert.match(runs(pdf(await buildReportData(w.t.db, w.tenantId, type, null, 'en'), type, 'en')), /alice \(inactive\)/, type)
    }
    const month = runs(pdf(await buildReportData(w.t.db, w.tenantId, 'monthly', null, 'en'), 'monthly', 'en'))
    assert.match(month, /Fix deadlines in force: P1 24 hours/)
    assert.match(month, /added and 0 removed this month/)
    assert.match(month, /every alert closed in the last 30 days/)
    const exec = runs(pdf(await buildReportData(w.t.db, w.tenantId, 'executive', null, 'en'), 'executive', 'en'))
    assert.match(exec, /were closed/)
  } finally { w.t.close() }
})

// A blank line before each section (after the cards, between numbered sections), none at the top of a page
test('each section starts after a blank line, except at the top of a page', async () => {
  const { createKit } = await import('../../../frontend/src/utils/reportPdfKit.js')
  // a page that draws nothing: only where the kit puts things is measured
  const page = new Proxy({}, { get: (_, k) => (k === 'splitTextToSize' ? (s: string) => [s] : () => undefined) })
  const used = (start: number) => {
    const kit = createKit(page, REPORT_TEXT.en, 'en', 'x') as any
    kit.y = start
    kit.section(1, ['Top 3 risks', ''])
    return kit.y - start
  }
  assert.equal(used(100) - used(18), 5)
})

// Inside a section, smaller gaps: 3 mm between items (the top risks, sub-headings), and 2.4 mm between bullet points
// (3.2 between numbered ones), all less than the 5 mm between sections; none at the top of a page
test('items and points inside a section are spaced, less than sections are', async () => {
  const { createKit } = await import('../../../frontend/src/utils/reportPdfKit.js')
  const page = new Proxy({}, { get: (_, k) => (k === 'splitTextToSize' ? (s: string) => [s] : () => undefined) })
  const run = (start: number, f: (kit: any) => void) => {
    const kit = createKit(page, REPORT_TEXT.en, 'en', 'x') as any
    kit.y = start
    f(kit)
    return kit.y - start
  }
  const near = (a: number, b: number) => assert.ok(Math.abs(a - b) < 0.01, `${a} vs ${b}`)
  near(run(100, (k) => k.itemGap()), 3)
  near(run(18, (k) => k.itemGap()), 0)
  near(run(100, (k) => k.subheading('A')) - run(18, (k) => k.subheading('A')), 3)
  const line = 9 * 0.42
  near(run(100, (k) => k.bullets(['a', 'b'])) - run(100, (k) => k.bullets(['a'])) - line, 2.4)
  near(run(100, (k) => k.numbered(['a', 'b'])) - run(100, (k) => k.numbered(['a'])) - 3.9, 3.2)
})

// A heading moves to the next page with its first block (the Executive's "Is it getting better?" and its chart) when
// both do not fit at the bottom of a page; with room, it stays
test('a section heading keeps its first block on the same page', async () => {
  const { createKit } = await import('../../../frontend/src/utils/reportPdfKit.js')
  const page = new Proxy({}, { get: (_, k) => (k === 'splitTextToSize' ? (s: string) => [s] : () => undefined) })
  const after = (start: number, keep?: number) => {
    const kit = createKit(page, REPORT_TEXT.en, 'en', 'x') as any
    kit.y = start
    kit.section(3, ['Is it getting better?', ''], keep)
    return kit.y
  }
  assert.ok(after(240) > 240)                // no block to keep: stays at the bottom
  assert.ok(after(240, 45) < 60)              // heading and a 45 mm block: both on the next page
  assert.ok(after(100, 45) > 100)             // room for both: stays
})

// The superadmin's All tenants report is the portfolio summary: each organisation by name, never a device or a person
test('the portfolio summary PDF names organisations only, in both languages, on at most 2 pages', async () => {
  const w = await seedReportWorld()
  try {
    for (const type of TYPES) for (const lang of ['en', 'ms'] as const) {
      const doc = pdf(await buildReportData(w.t.db, undefined, type, null, lang), type, lang)
      const text = [...doc.output().matchAll(/\((.*?)\) Tj/g)].map((m) => m[1]!).join(' ')
      assert.ok(doc.getNumberOfPages() <= 2, `${type} ${lang}: ${doc.getNumberOfPages()} pages`)
      assert.ok(text.includes('Lab network') && text.includes('Other org'), `${type} ${lang}`)
      for (const gone of ['srv-01', 'pc-01', 'other-01', 'alice', DEVICE_OWNER, 'example.com']) assert.ok(!text.includes(gone), `${type} ${lang}: ${gone}`)
      assert.match(text, lang === 'en' ? /Portfolio summary of all organisations/ : /Ringkasan portfolio semua organisasi/)
    }
  } finally { w.t.close() }
})

// Staging: an organisation with no devices scores 100 and reads Stable, so Needs your attention says it has none yet
test('the portfolio names an organisation with no devices under Needs your attention', async () => {
  const w = await seedReportWorld()
  try {
    for (const lang of ['en', 'ms'] as const) {
      const data = await buildReportData(w.t.db, undefined, 'weekly', null, lang) as any
      const first = data.portfolio.tenants[0]
      data.portfolio.tenants.push({ ...first, organisation: 'Empty org', level: 'stable', devices: 0, last_data: null, critical_threats: 0, most_urgent: 0, fixes_past_sla: 0, fixes_past_sla_unassigned: 0 })
      const text = [...pdf(data, 'weekly', lang).output().matchAll(/\((.*?)\) Tj/g)].map((m) => m[1]!).join(' ')
      assert.ok(text.includes(`Empty org: ${REPORT_TEXT[lang].portfolio.noDevices}`), `${lang}: ${text.slice(0, 400)}`)
    }
  } finally { w.t.close() }
})

/** Every device name in the payload set to name. */
function rename(v: unknown, name: string): unknown {
  if (Array.isArray(v)) return v.map((x) => rename(x, name))
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, k === 'asset' && typeof x === 'string' ? name : rename(x, name)]))
  return v
}
const pdfText = (doc: { output(): string }) => [...doc.output().matchAll(/\((.*?)\) Tj/g)].map((m) => m[1]!).join(' ')

// Review: the Weekly's Device column printed "DESKTOP-8RMHVM" and "R" on two lines. A name too wide for its column
// breaks after a - . _ or /, or is set smaller; it is cut mid-word only when even that cannot fit.
test('a device name too wide for its column breaks at a hyphen or shrinks, never mid-word', async () => {
  const w = await seedReportWorld()
  try {
    for (const name of ['DESKTOP-8RMHVMR', 'WORKSTATION1234']) for (const type of TYPES) {
      const data = rename(await buildReportData(w.t.db, w.tenantId, type, null, 'en'), name)
      const text = pdfText(pdf(data, type, 'en'))
      if (!text.includes(name.slice(0, 6))) continue                                 // this type lists no device
      assert.ok(!text.includes(`${name.slice(0, -1)} ${name.slice(-1)}`), `${type} ${name}: cut before its last letter`)
      for (const m of text.matchAll(new RegExp(`${name.slice(0, 4)}\\S*`, 'g'))) {
        assert.ok(name === m[0] || (name.startsWith(m[0]) && /[-._/]$/.test(m[0])), `${type}: "${m[0]}" is a piece of ${name}`)
      }
    }
  } finally { w.t.close() }
})

// Review: "up 80 points on the week before" rested on one late fix; with fewer than 5 fixes then, the tile says so
test('an on-time change resting on few fixes says how many', async () => {
  const w = await seedReportWorld()
  try {
    const wk = await buildReportData(w.t.db, w.tenantId, 'weekly', null, 'en') as any
    wk.weekly.tiles.on_time_pct = { now: 80, then: 0 }
    wk.weekly.tiles.on_time_then_of = { on_time: 0, of: 1 }
    assert.ok(pdfText(pdf(wk, 'weekly', 'en')).includes('then 0 of 1 on time'))   // the PDF escapes the brackets
    wk.weekly.tiles.on_time_then_of = { on_time: 0, of: 5 }
    assert.ok(!pdfText(pdf(wk, 'weekly', 'en')).includes('then 0 of'))
    const ex = await buildReportData(w.t.db, w.tenantId, 'executive', null, 'ms') as any
    ex.executive.on_time_pct = 50; ex.executive.on_time_then = 100
    ex.executive.on_time_then_of = { on_time: 2, of: 2 }
    const doc = pdf(ex, 'executive', 'ms')
    assert.ok(pdfText(doc).includes('ketika itu 2 daripada 2 tepat masa'))
    assert.ok(doc.getNumberOfPages() <= 2)
  } finally { w.t.close() }
})

// Final review: the Weekly's state tiles say "now"; an Act now list shorter than the critical threats says so
test('the Weekly marks now figures and a shortened Act now list', async () => {
  const w = await seedReportWorld()
  try {
    const data = await buildReportData(w.t.db, w.tenantId, 'weekly', null, 'en') as any
    data.state.critical_threats = 52
    const text = pdf(data, 'weekly', 'en').output()
    const all = [...text.matchAll(/\((.*?)\) Tj/g)].map((m) => m[1]!).join(' ')
    assert.equal((all.match(/Open now\./g) ?? []).length, 3)
    assert.match(all, new RegExp(`first ${data.weekly.act_now.length} of 52`))
    assert.ok(!/EPSS|CVSS/.test(all))
  } finally { w.t.close() }
})
