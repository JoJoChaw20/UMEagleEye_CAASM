import { test } from 'node:test'
import assert from 'node:assert/strict'
import { REPORT_TEXT, reportDate, reportDateTime } from '../../../frontend/src/utils/reportText.js'
import { storyText } from './storyText'
import { dueLabel } from '../services/reportStory'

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

/** Every value of a text table as text (functions called with sample numbers), keys left out. */
function values(v: unknown): string[] {
  if (typeof v === 'string') return [v]
  if (typeof v === 'function') return [String((v as (...a: unknown[]) => unknown)(1, 2, 3))]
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
