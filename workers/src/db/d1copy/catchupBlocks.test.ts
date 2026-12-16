import test from 'node:test'
import assert from 'node:assert/strict'
import { blockDigest, planTable, sortRows, type KeyedRow } from './catchupBlocks'

const pad = (i: number) => String(i).padStart(6, '0')
const mk = (n: number, tag = 'a'): KeyedRow[] =>
  Array.from({ length: n }, (_, i) => ({ pk: `'${pad(i)}'`, hash: `${tag}${i}`, parts: [`'${pad(i)}'`] }))

test('identical tables have no differing block', () => {
  const p = planTable('t', mk(2500), mk(2500))
  assert.equal(p.blocks, 3)
  assert.deepEqual(p.differing, [])
  assert.equal(p.upserts, 0)
  assert.equal(p.deleteCount, 0)
})

test('one changed row differs in exactly its own block', () => {
  const d1 = mk(2500)
  const neon = mk(2500)
  neon[1500] = { pk: neon[1500]!.pk, hash: 'changed' }
  const p = planTable('t', neon, d1)
  assert.deepEqual(p.differing, [2])
  assert.deepEqual([...p.upsertPks], [neon[1500]!.pk])
  assert.equal(p.upserts, 1)
  assert.equal(p.deleteCount, 0)
})

test("a new Neon row changes only its own block's checksum", () => {
  const d1 = mk(2500)
  const neon = sortRows([...mk(2500), { pk: `'000010x'`, hash: 'n' }])
  const p = planTable('t', neon, d1)
  assert.deepEqual(p.differing, [1])
  assert.deepEqual([...p.upsertPks], [`'000010x'`])
  assert.equal(p.deleteCount, 0)
})

test('a deleted Neon row plans a delete of its D1 parts in one block', () => {
  const d1 = mk(2500)
  const neon = d1.filter((_, i) => i !== 10)
  const p = planTable('t', neon, d1)
  assert.deepEqual(p.differing, [1])
  assert.deepEqual(p.deletes, [[`'${pad(10)}'`]])
  assert.equal(p.upsertPks.size, 0)
})

test('a D1 row missing from Neon is planned for delete with its parts', () => {
  const neon: KeyedRow[] = [{ pk: `'k1'`, hash: 'h1' }, { pk: `'k2'`, hash: 'h2' }]
  const d1: KeyedRow[] = [...neon, { pk: `'k1',2`, hash: 'x', parts: [`'k9'`, '2'] }]
  d1[2]!.pk = `'k9',2`
  const p = planTable('t', neon, d1)
  assert.deepEqual(p.deletes, [[`'k9'`, '2']])
  assert.equal(p.upsertPks.size, 0)
})

test('a D1 row past the last Neon key joins the last block', () => {
  const neon = mk(2500)
  const d1 = [...mk(2500), { pk: `'zzz'`, hash: 'q', parts: [`'zzz'`] }]
  const p = planTable('t', neon, d1)
  assert.deepEqual(p.differing, [3])
  assert.deepEqual(p.deletes, [[`'zzz'`]])
})

test('an empty Neon table deletes every D1 row', () => {
  const p = planTable('t', [], mk(5))
  assert.equal(p.blocks, 1)
  assert.deepEqual(p.differing, [1])
  assert.equal(p.deleteCount, 5)
  assert.equal(p.upserts, 0)
})

test('sorting is by pk code units, not locale', () => {
  const r = (pk: string): KeyedRow => ({ pk, hash: 'h', parts: [pk] })
  const neon = sortRows([r('a'), r('Z'), r('_')])
  assert.deepEqual(neon.map((x) => x.pk), ['Z', '_', 'a'])
  const p = planTable('t', neon, [r('a'), r('Z'), r('_')])
  assert.deepEqual(p.differing, [])
})

test('duplicate rows of a no-pk table compare as a multiset', () => {
  const row: KeyedRow = { pk: `'x'`, hash: 'h', parts: [`'x'`] }
  assert.deepEqual(planTable('t', [row, row], [row, row]).differing, [])
  assert.deepEqual(planTable('t', [row, row], [row]).differing, [1])
})

test('blockDigest is stable and order-dependent only on sorted input', () => {
  const rows = mk(5)
  assert.equal(blockDigest(rows), blockDigest(mk(5)))
  const changed = mk(5)
  changed[2] = { pk: changed[2]!.pk, hash: 'other' }
  assert.notEqual(blockDigest(rows), blockDigest(changed))
})

test('existingPks marks changed rows that D1 already has, apart from new rows', () => {
  const neon = [{ pk: "'a'", hash: 'h1' }, { pk: "'b'", hash: 'h2' }, { pk: "'c'", hash: 'h3' }]
  const d1 = [{ pk: "'b'", hash: 'old' }, { pk: "'c'", hash: 'h3' }]
  const p = planTable('t', neon, d1)
  assert.deepEqual([...p.upsertPks].sort(), ["'a'", "'b'"])
  assert.deepEqual([...p.existingPks], ["'b'"])
})
