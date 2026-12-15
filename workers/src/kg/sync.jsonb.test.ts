// Neon returned jsonb keys sorted (length, then bytes); D1 returns the written order. The events source decodes details
// in Neon's order so the first 8 evidence scalars (extract.ts eventFacts) are the ones the Neon build took.
import test from 'node:test'
import assert from 'node:assert/strict'
import { decodeRow } from '../db/d1Sql'
import { jsonbKeyOrder } from '../db/jsonbOrder'
import { SOURCES_FOR_TEST as S } from './sync'
import { extractEvent, type Row } from './extract'

const evidence = { zeta: '1', alpha_long_key: '2', bb: '3', a: '4', ccc: '5', dddd: '6', eeeee: '7', ffffff: '8', ggggggg: '9', hhhhhhhh: '10' }
const row = (details: unknown): Row => ({
  event_id: 'e1', asset_id: 'a1', event_type: 'exposure', severity: 'high', details: JSON.stringify(details), composite_risk_score: '1.00',
  timestamp: '2026-01-01T00:00:00.000Z', status: 'open', occurrences: 1, tenant_id: 't1', hostname: 'h', ip_address: '10.0.0.1', indicators: null,
})
const bodyOf = (r: Row): string => String(extractEvent(r).nodes[0]?.body ?? '')

test('jsonbKeyOrder sorts by length then bytes, deep, keeping array order', () => {
  assert.deepEqual(Object.keys(jsonbKeyOrder({ bb: 1, a: 1, ab: { z: 1, y: 1, xx: 1 } }) as object), ['a', 'ab', 'bb'])
  assert.deepEqual(Object.keys((jsonbKeyOrder({ ab: { z: 1, y: 1, xx: 1 } }) as { ab: object }).ab), ['y', 'z', 'xx'])
  assert.deepEqual(jsonbKeyOrder([{ b: 1, a: 2 }, 3]), [{ a: 2, b: 1 }, 3])
})

test('events details decode gives the same first-8 evidence scalars as the Neon-sorted order', () => {
  const decoded = decodeRow<Row>(row({ evidence }), S.events!.decode)
  const neonSorted = decodeRow<Row>(row(jsonbKeyOrder({ evidence })), S.events!.decode)
  assert.equal(bodyOf(decoded), bodyOf(neonSorted))
  const ev = (bodyOf(decoded).match(/evidence: ([^\n]*)/)?.[1] ?? '').split(', ')
  assert.equal(ev.length, 8)
  assert.deepEqual(ev.slice(0, 3), ['a=4', 'bb=3', 'ccc=5'])
  assert.ok(!ev.some(x => x.startsWith('hhhhhhhh=') || x.startsWith('alpha_long_key=')), 'the longest keys fall past the first 8, as on Neon')
  assert.ok(ev.some(x => x.startsWith('zeta=')), 'zeta (4 bytes) is inside the first 8 although it was written first')
})
