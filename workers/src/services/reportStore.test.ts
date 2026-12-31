// services/reportStore.ts: a stored report stays listed for 13 months (a year of Monthly reports plus the current
// one, as audit evidence), not the 90 days records were first written with
import test from 'node:test'
import assert from 'node:assert/strict'
import { REPORT_RETENTION_DAYS, listReportMetas, putReportMeta, reportExpiration, reportFileName } from './reportStore'

const DAY = 86_400

/** A KV that keeps each key's absolute expiration (seconds), as Cloudflare's list() returns it. */
function kv() {
  const m = new Map<string, { v: string; expiration?: number }>()
  const puts: string[] = []
  return {
    m, puts,
    put: async (k: string, v: string, o: { expiration?: number; expirationTtl?: number } = {}) => {
      puts.push(k)
      m.set(k, { v, expiration: o.expiration ?? (o.expirationTtl ? Math.floor(Date.now() / 1000) + o.expirationTtl : undefined) })
    },
    get: async (k: string) => m.get(k)?.v ?? null,
    list: async ({ prefix }: { prefix: string }) => ({
      keys: [...m.entries()].filter(([k]) => k.startsWith(prefix)).map(([name, e]) => ({ name, expiration: e.expiration })), list_complete: true,
    }),
  }
}
const meta = (filename: string, created_at: string, status = 'completed') =>
  ({ filename, report_type: 'monthly', created_at, r2_key: `reports/t/${filename}`, tenant_id: 't', status })

test('a report is kept 13 months from when it was made', () => {
  assert.equal(REPORT_RETENTION_DAYS, 395)
  assert.equal(reportExpiration('2026-12-01T00:00:00.000Z'), Date.parse('2026-12-01T00:00:00.000Z') / 1000 + 395 * DAY)
})

test('putReportMeta stores a completed report until 13 months after it was made', async () => {
  const k = kv()
  const m = meta('a.pdf', new Date().toISOString())
  await putReportMeta(k as unknown as KVNamespace, m)
  assert.equal(k.m.get('report:a.pdf')!.expiration, reportExpiration(m.created_at))
  assert.deepEqual(JSON.parse(k.m.get('report:a.pdf')!.v), m)
})

test('the list extends a record written with the old 90 days, once; a failed one is left to expire', async () => {
  const k = kv()
  const made = new Date(Date.now() - 40 * DAY * 1000).toISOString()
  await k.put('report:old.pdf', JSON.stringify(meta('old.pdf', made)), { expirationTtl: 50 * DAY })        // 90 days from made
  await k.put('report:failed.pdf', JSON.stringify(meta('failed.pdf', made, 'failed')), { expirationTtl: DAY })
  await putReportMeta(k as unknown as KVNamespace, meta('new.pdf', new Date().toISOString()))
  k.puts.length = 0
  const list = await listReportMetas(k as unknown as KVNamespace)
  assert.equal(list.length, 3)
  assert.deepEqual(k.puts, ['report:old.pdf'], 'only the old record is written again')
  assert.equal(k.m.get('report:old.pdf')!.expiration, reportExpiration(made))
  k.puts.length = 0
  await listReportMetas(k as unknown as KVNamespace)
  assert.deepEqual(k.puts, [], 'and only once')
})

// An organisation's report is named with its organisation first, so anyone who sees the name or the downloaded file
// knows whose it is; the stored name (the key) stays as it was, old reports included
test('an organisation report is named "<organisation>_<file>"; the superadmin\'s own and a deleted organisation\'s keep the file name', () => {
  const r = { filename: 'report_weekly_1798702531936.pdf', tenant_id: 't1' }
  assert.equal(reportFileName(r, 'lab network'), 'lab network_report_weekly_1798702531936.pdf')
  assert.equal(reportFileName(r, null), 'report_weekly_1798702531936.pdf', 'organisation deleted: no name to give')
  assert.equal(reportFileName({ filename: 'platform_weekly_1.pdf', tenant_id: null }, 'lab network'), 'platform_weekly_1.pdf')
  assert.equal(reportFileName(r, 'A/B: "Sdn" Bhd'), 'A-B- -Sdn- Bhd_report_weekly_1798702531936.pdf', 'no character a file name cannot hold')
})
