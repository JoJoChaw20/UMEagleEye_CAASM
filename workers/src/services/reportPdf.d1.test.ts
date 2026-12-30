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
