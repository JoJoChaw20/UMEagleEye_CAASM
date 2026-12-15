import test from 'node:test'
import assert from 'node:assert/strict'
import { SOURCES_FOR_TEST as S, drainOutbox } from './sync'
import { EMBEDDED_TYPES, type Q } from './store'
import { extractIdentification } from './extractEvidence'
import type { Env } from '../types'

const T = '11111111-1111-1111-1111-111111111111'
const NARRATIVES = /root_cause|chronology|consequences|containment|commissioner_ref|created_by/

/** The select list of a query, split at its top-level commas. */
function selected(sql: string): string[] {
  const list = sql.slice(sql.indexOf('SELECT') + 'SELECT'.length, sql.search(/\bFROM\b/))
  const out: string[] = []
  let depth = 0
  let cur = ''
  for (const ch of list) {
    if (ch === '(') depth++
    if (ch === ')') depth--
    if (ch === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue }
    cur += ch
  }
  if (cur.trim()) out.push(cur.trim())
  return out
}

test('sync sources: breach_register is registered and leaves out the narratives', () => {
  const b = S.breach_register!
  assert.equal(b.prefix, 'breach')
  assert.equal(b.pk, 'breach_id')
  assert.match(b.sql, /AS notice_reason_recorded/)
  assert.doesNotMatch(b.sql, NARRATIVES)
  assert.match(b.sql, /a\.tenant_id = b\.tenant_id/)
  assert.match(b.sql, /ea\.tenant_id = b\.tenant_id/)
})

test('sync sources: breach_register selects no narrative column, and the notice reason only as a boolean', () => {
  const cols = selected(S.breach_register!.sql)
  assert.ok(cols.length > 10)
  for (const c of cols) assert.doesNotMatch(c, NARRATIVES, c)
  const reason = cols.filter(c => /no_notice_reason/.test(c))
  assert.equal(reason.length, 1)
  assert.match(reason[0]!, /^\(b\.no_notice_reason IS NOT NULL AND trim\(b\.no_notice_reason\) <> ''\) AS notice_reason_recorded$/)
  assert.ok(cols.includes('e.event_type'))
  // events has no tenant_id: the event is joined only when its device belongs to the breach's company.
  assert.match(S.breach_register!.sql, /LEFT JOIN events e ON e\.event_id = b\.event_id AND EXISTS \(SELECT 1 FROM assets ea WHERE ea\.asset_id = e\.asset_id AND ea\.tenant_id = b\.tenant_id\)/)
})

test('sync sources: asset_identification reads the hint and no secrets', () => {
  const i = S.asset_identification!
  assert.equal(i.prefix, 'identification')
  assert.equal(i.pk, 'asset_id')
  assert.match(i.sql, /device_type_hint/)
  assert.match(i.sql, /device_type_source/)
  assert.doesNotMatch(i.sql, /secret|settings|snmp_communit/i)
  assert.ok(selected(i.sql).includes('tenant_id'), 'each row carries its own company')
  assert.doesNotMatch(i.sql, /integrations/)
  // The assets source is unchanged: the sync.more.test.ts checks still hold and it reads no hint.
  const a = S.assets!
  assert.match(a.sql, /AS seen_by/)
  assert.match(a.sql, /AS id_inventory/)
  assert.match(a.sql, /device_type_source/)
  assert.match(a.sql, /asset_sources/)
  assert.notEqual(a.extract.name, 'extractAsset')
  assert.doesNotMatch(a.sql, /device_type_hint/)
})

test('breach and identification are not embedded', () => {
  assert.ok(!EMBEDDED_TYPES.includes('breach'))
  assert.ok(!EMBEDDED_TYPES.includes('identification'))
})

// ---- the drain ----

const env = { DATABASE_URL: 'x', ADVISORY_QUEUE: { send: async () => {} } } as unknown as Env
const claim = (table: string, id: string) => ({ table_name: table, row_pk: id, tenant_id: T, changed_at: '2026-01-01T00:00:00.000Z', claimed_until: '2026-01-01T00:01:30.000Z' })
const breachRow = (id: string, title: string) => ({
  breach_id: id, tenant_id: T, asset_id: 'a1', event_id: null, title, aware_at: '2026-12-01T00:00:00Z', harm_criteria: [],
  sensitive: false, notice_reason_recorded: false, hostname: 'ws-01',
})
const idRow = (id: string, extra: Record<string, unknown> = {}) => ({
  asset_id: id, tenant_id: T, hostname: `host-${id}`, device_type: 'workstation', device_type_source: 'manual', ...extra,
})

function fake(claimed: Array<Record<string, unknown>>, breaches: Array<Record<string, unknown>>, ids: Array<Record<string, unknown>>) {
  const calls: Array<{ text: string; params: unknown[] }> = []
  const q: Q = async (text, params = []) => {
    calls.push({ text, params })
    if (text.includes('UPDATE kg_outbox')) return claimed
    if (text.includes('FROM breach_register b')) return breaches.filter(r => (params[0] as string[]).includes(r.breach_id as string))
    if (text.includes('device_type_hint') && text.includes('FROM assets WHERE asset_id')) return ids.filter(r => (params[0] as string[]).includes(r.asset_id as string))
    if (text.includes('count(*) FILTER')) return [{ n: 0, quarantined: 0 }]
    return []
  }
  return { q, calls }
}

function captureWarnings(): { lines: string[]; restore: () => void } {
  const lines: string[] = []
  const warn = console.warn
  const error = console.error
  console.warn = (...a: unknown[]) => { lines.push(a.map(String).join(' ')) }
  console.error = (...a: unknown[]) => { lines.push(a.map(String).join(' ')) }
  return { lines, restore: () => { console.warn = warn; console.error = error } }
}

test('a drain writes breach and identification nodes', async () => {
  const { q, calls } = fake([claim('breach_register', 'b1'), claim('asset_identification', 'a1')], [breachRow('b1', 'Laptop stolen')], [idRow('a1')])
  const r = await drainOutbox(q, env)
  assert.equal(r.processed, 2)
  const written = calls.filter(c => c.text.includes('INSERT INTO kg_nodes')).map(c => JSON.stringify(c.params))
  assert.ok(written.some(p => p.includes('breach:b1') && p.includes('identification:a1')))
  assert.ok(!calls.some(c => c.text.includes('DELETE FROM kg_nodes')))
})

test('an identification row whose extractor throws fails alone: the breach and the other device are applied', async () => {
  const bad = idRow('a2', { device_type: 42 })
  assert.throws(() => extractIdentification(bad), 'identify throws on a non-string device_type')
  const { q, calls } = fake(
    [claim('breach_register', 'b1'), claim('asset_identification', 'a1'), claim('asset_identification', 'a2')],
    [breachRow('b1', 'Laptop stolen')], [idRow('a1'), bad],
  )
  const log = captureWarnings()
  let r
  try { r = await drainOutbox(q, env) } finally { log.restore() }
  assert.equal(r.processed, 2)
  const done = calls.find(c => c.text.includes('DELETE FROM kg_outbox'))!
  assert.deepEqual((JSON.parse(String(done.params[0])) as string[][]).map(t => t[1]), ['b1', 'a1'])
  assert.ok(!calls.some(c => c.text.includes('DELETE FROM kg_nodes')), 'a row that exists must not be removed from the graph')
})

test('blocked nodes are logged per node type and identification drops are counted, without their values', async () => {
  const leaked = 'AKIAABCDEFGHIJKLMNOP'
  const { q } = fake(
    [claim('breach_register', 'b1'), claim('asset_identification', 'a1'), claim('asset_identification', 'a2'), claim('asset_identification', 'a3')],
    // the title holds a key: safeDelta blocks the breach node
    [breachRow('b1', `Key ${leaked} exposed`)],
    // a2: a key in the hostname, cut by the extractor's pre-check (no node at all); a3: no company
    [idRow('a1'), idRow('a2', { hostname: `pc ${leaked}` }), idRow('a3', { tenant_id: null })],
  )
  const log = captureWarnings()
  let r
  try { r = await drainOutbox(q, env) } finally { log.restore() }
  assert.equal(r.blocked, 1)
  const text = log.lines.join('\n')
  assert.match(text, /blocked by the secret check: breach 1/)
  assert.match(text, /2 device\(s\) got no identification node/)
  assert.ok(!text.includes(leaked), 'no dropped value reaches the log')
  assert.ok(!text.includes('Laptop') && !text.includes('host-a'), 'no titles or hostnames in the log')
})
