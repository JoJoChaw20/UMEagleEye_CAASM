import test from 'node:test'
import assert from 'node:assert/strict'
import { fakeVectorize } from './fakeVectorize'

const vec = (n: number, x = 1) => Array.from({ length: n }, (_, i) => (i === 0 ? x : 0))
const meta = { key: 'k', scope: 'all_staff', type: 'asset', role_group: 'all' }

test('fakeVectorize enforces the documented limits', async () => {
  const f = fakeVectorize({ dims: 4 })
  await assert.rejects(f.upsert([{ id: 'x'.repeat(65), values: vec(4) }]), /id/)
  await assert.doesNotReject(f.upsert([{ id: 'x'.repeat(64), values: vec(4) }]))
  await assert.rejects(f.upsert(Array.from({ length: 1001 }, (_, i) => ({ id: `i${i}`, values: vec(4) }))), /1000/)
  await assert.rejects(f.upsert([{ id: 'm', values: vec(4), metadata: { key: 'k'.repeat(11 * 1024) } }]), /metadata/)
  await assert.rejects(f.upsert([{ id: 'd', values: vec(3) }]), /dimension/)
  await assert.rejects(f.query(vec(3), { topK: 5 }), /dimension/)
  await assert.rejects(f.query(vec(4), { topK: 101 }), /topK/)
  await assert.doesNotReject(f.query(vec(4), { topK: 100 }))
  await assert.rejects(f.query(vec(4), { topK: 51, returnMetadata: 'all' }), /topK/)
  await assert.rejects(f.query(vec(4), { topK: 51, returnValues: true }), /topK/)
  await assert.doesNotReject(f.query(vec(4), { topK: 51, returnMetadata: 'indexed' }))
  await assert.rejects(f.query(vec(4), { topK: 5, filter: { key: 'a' } }), /property/)
  await assert.rejects(f.query(vec(4), { topK: 5, filter: { scope: { $lt: 'a' } } }), /operator/)
  await assert.rejects(f.query(vec(4), { topK: 5, filter: { scope: { $in: ['x'.repeat(2100)] } } }), /2048/)
  await assert.doesNotReject(f.query(vec(4), { topK: 5, filter: { scope: { $in: ['a'] }, type: { $ne: 'b' }, role_group: 'all' } }))
})

test('fakeVectorize ranks by cosine, filters by metadata, and holds mutations until flush when lagged', async () => {
  const f = fakeVectorize({ dims: 2, lagged: true })
  await f.upsert([
    { id: 'a', values: [1, 0], metadata: { ...meta, key: 'a' } },
    { id: 'b', values: [1, 1], metadata: { ...meta, key: 'b', type: 'breach' } },
    { id: 'c', values: [0, 1], metadata: { ...meta, key: 'c', scope: 'platform' } },
  ])
  assert.equal(f.size(), 0)
  assert.equal((await f.query([1, 0], { topK: 10 })).count, 0)
  f.flush()
  assert.equal(f.size(), 3)
  assert.deepEqual((await f.query([1, 0], { topK: 10 })).matches.map((m) => m.id), ['a', 'b', 'c'])
  assert.deepEqual((await f.query([1, 0], { topK: 10, filter: { type: { $ne: 'breach' }, scope: { $in: ['all_staff'] } } })).matches.map((m) => m.id), ['a'])
  assert.deepEqual((await f.query([1, 0], { topK: 10, filter: { scope: { $nin: ['all_staff'] } } })).matches.map((m) => m.id), ['c'])
  await f.deleteByIds(['a'])
  assert.equal(f.size(), 3)
  f.flush()
  assert.equal(f.size(), 2)
  assert.deepEqual(f.calls, ['upsert', 'query', 'query', 'query', 'query', 'deleteByIds'])
})
