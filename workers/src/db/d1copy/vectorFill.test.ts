import test from 'node:test'
import assert from 'node:assert/strict'
import { VECTOR_DIMS, vectorId } from '../../kg/vectors'
import { diffIds, ndjsonLines, parseIndexInfo, parseMetadataIndexes, parseVectorList } from './vectorFill'

const emb = (n = VECTOR_DIMS) => JSON.stringify(Array.from({ length: n }, (_, i) => i / 1000))
const row = (key: string, embedding: string) => ({ key, embedding, tenant_id: null as string | null, visibility: 'platform', role_group: 'analyst', type: 'doc' })

test('ndjsonLines writes 768 values with hashed ids and scope metadata; a malformed embedding is counted, not written', async () => {
  const { lines, bad } = await ndjsonLines([
    { ...row('system:file:a', emb()) }, { ...row('co:1', emb()), tenant_id: 'T1', visibility: 'company' },
    row('short', emb(10)), row('junk', 'not json'), row('nan', '[1,null]'),
  ])
  assert.equal(bad, 3)
  assert.equal(lines.length, 2)
  const a = JSON.parse(lines[0]!)
  assert.equal(a.id, await vectorId('system:file:a'))
  assert.equal(a.values.length, 768)
  assert.deepEqual(a.metadata, { key: 'system:file:a', scope: 'platform', type: 'doc', role_group: 'analyst' })
  assert.equal(JSON.parse(lines[1]!).metadata.scope, 'T1')
  assert.ok(lines.every(l => !l.includes('\n')))
})

test('diffIds finds missing and extra ids', () => {
  assert.deepEqual(diffIds(new Set(['a', 'b', 'c']), new Set(['b', 'c', 'd', 'e'])), { missing: ['a'], extra: ['d', 'e'] })
  assert.deepEqual(diffIds(new Set(), new Set()), { missing: [], extra: [] })
})

test("parseIndexInfo reads wrangler's JSON", () => {
  assert.deepEqual(parseIndexInfo('{"dimensions":768,"vectorCount":12,"processedUpToMutation":"x"}'), { dimensions: 768, metric: '', vectorCount: 12 })
  assert.deepEqual(parseIndexInfo('noise\n{"name":"i","config":{"dimensions":768,"metric":"cosine"},"vectorCount":3}'), { dimensions: 768, metric: 'cosine', vectorCount: 3 })
  assert.throws(() => parseIndexInfo('nope'))
})

test('parseMetadataIndexes and parseVectorList read wrangler JSON', () => {
  assert.deepEqual(parseMetadataIndexes('{"metadataIndexes":[{"propertyName":"type","indexType":"String"},{"propertyName":"scope","indexType":"String"}]}'), ['scope', 'type'])
  assert.deepEqual(parseMetadataIndexes('[{"propertyName":"x"}]'), ['x'])
  assert.deepEqual(parseVectorList('{"vectors":[{"id":"a"},{"id":"b"}],"isTruncated":true,"nextCursor":"c1"}'), { ids: ['a', 'b'], cursor: 'c1' })
  assert.deepEqual(parseVectorList('{"vectors":[{"id":"a"}],"isTruncated":false,"nextCursor":null}'), { ids: ['a'], cursor: null })
})
