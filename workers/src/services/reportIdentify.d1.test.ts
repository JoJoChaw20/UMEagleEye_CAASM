// services/reportIdentify.ts: a report kept before its language was recorded gets the language its PDF is written in
// (read from the page footer the report text defines), and a superadmin report kept with no title gets one from what it
// covers (one organisation, named as in the database, or the portfolio of all of them). Each PDF is read once.
import test from 'node:test'
import assert from 'node:assert/strict'
import { buildPdf } from '../../../frontend/src/utils/reportPdf.js'
import { seedReportWorld } from '../db/testing/reportWorld'
import { buildReportData } from './reportData'
import { identifyReports, pdfLanguage, pdfOrganisation, pdfText } from './reportIdentify'

const bytes = async (w: Awaited<ReturnType<typeof seedReportWorld>>, tenantId: string | undefined, lang: 'en' | 'ms', type = 'weekly') =>
  (buildPdf(await buildReportData(w.t.db, tenantId, type as never, null, lang), type, lang) as unknown as { output(t: 'arraybuffer'): ArrayBuffer }).output('arraybuffer')

test('the language of a report PDF is read from its footer; a file that is not one of ours has none', async () => {
  const w = await seedReportWorld()
  try {
    assert.equal(pdfLanguage(pdfText(await bytes(w, w.tenantId, 'en'))), 'en')
    assert.equal(pdfLanguage(pdfText(await bytes(w, w.tenantId, 'ms'))), 'ms')
    assert.equal(pdfLanguage(pdfText(new TextEncoder().encode('%PDF-1.3 nothing here').buffer)), null)
  } finally { w.t.close() }
})

test('the organisation of a report PDF is the one organisation it names; the portfolio names them all', async () => {
  const w = await seedReportWorld()
  try {
    const names = ['Lab network', 'Other org']
    assert.equal(pdfOrganisation(pdfText(await bytes(w, w.tenantId, 'en', 'executive')), names), 'Lab network')
    assert.equal(pdfOrganisation(pdfText(await bytes(w, undefined, 'en')), names), null)
    assert.equal(pdfOrganisation('(Weekly report for Lab networks) Tj', names), null, 'a longer name is not this one')
  } finally { w.t.close() }
})

/** A bucket and a KV holding the given PDFs and records; counts the PDFs read and the records written. */
function store(files: Record<string, ArrayBuffer>) {
  const kv = new Map<string, string>()
  const reads: string[] = []
  return {
    kv, reads,
    bucket: { get: async (k: string) => { reads.push(k); return files[k] ? { arrayBuffer: async () => files[k]! } : null } } as unknown as R2Bucket,
    kvNs: { put: async (k: string, v: string) => { kv.set(k, v) } } as unknown as KVNamespace,
  }
}
const meta = (filename: string, extra: Record<string, unknown> = {}) =>
  ({ filename, report_type: 'weekly', created_at: new Date().toISOString(), r2_key: `r/${filename}`, tenant_id: 't', status: 'completed', ...extra })

test('identifyReports reads each old PDF once, keeps what it found, and leaves known records alone', async () => {
  const w = await seedReportWorld()
  try {
    const s = store({ 'r/old-ms.pdf': await bytes(w, w.tenantId, 'ms'), 'r/old-pf.pdf': await bytes(w, undefined, 'en'), 'r/old-lab.pdf': await bytes(w, w.tenantId, 'en', 'executive') })
    const metas = [
      meta('old-ms.pdf'),
      meta('known.pdf', { language: 'en' }),
      meta('old-pf.pdf', { tenant_id: null }),
      meta('old-lab.pdf', { tenant_id: null, report_type: 'executive' }),
      meta('gone.pdf'),
      meta('done.pdf', { identified: true }),
    ]
    const out = await identifyReports(metas, { bucket: s.bucket, kv: s.kvNs, names: ['Lab network', 'Other org'] })
    const by = Object.fromEntries(out.map((m) => [m.filename, m]))
    assert.deepEqual(s.reads.sort(), ['r/gone.pdf', 'r/old-lab.pdf', 'r/old-ms.pdf', 'r/old-pf.pdf'], 'only records not yet read')
    assert.equal(by['old-ms.pdf']!.language, 'ms')
    assert.equal(by['old-ms.pdf']!.title, undefined, 'an organisation report is named by its organisation id')
    assert.deepEqual([by['old-pf.pdf']!.language, by['old-pf.pdf']!.title], ['en', 'Portfolio summary (Weekly Summary)'])
    assert.equal(by['old-lab.pdf']!.title, 'Executive Briefing - Lab network')
    assert.deepEqual([by['gone.pdf']!.language, by['gone.pdf']!.identified], [undefined, true], 'a missing PDF is not tried again')
    assert.equal(by['known.pdf']!.identified, undefined)
    assert.deepEqual([...s.kv.keys()].sort(), ['report:gone.pdf', 'report:old-lab.pdf', 'report:old-ms.pdf', 'report:old-pf.pdf'])
    assert.equal(JSON.parse(s.kv.get('report:old-ms.pdf')!).language, 'ms')
    // at most `limit` PDFs a call; the rest wait for the next list
    const s2 = store({})
    await identifyReports([meta('a.pdf'), meta('b.pdf'), meta('c.pdf')], { bucket: s2.bucket, kv: s2.kvNs, names: [], limit: 2 })
    assert.equal(s2.reads.length, 2)
  } finally { w.t.close() }
})
