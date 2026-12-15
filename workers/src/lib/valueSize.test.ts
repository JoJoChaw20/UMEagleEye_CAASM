import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  D1_VALUE_LIMIT, D1_VALUE_TARGET, ValueTooLarge, assertFits, isTooBigError, jsonBytes, jsonChunksByBytes, shrinkObject, utf8Bytes,
} from './valueSize'

test('sizes count UTF-8 bytes, not UTF-16 characters', () => {
  assert.equal(utf8Bytes('abc'), 3)
  assert.equal(utf8Bytes('é'), 2)
  assert.equal(utf8Bytes('日本'), 6)
  assert.equal(utf8Bytes('😀'), 4)                 // two UTF-16 units
  assert.equal(jsonBytes({ a: '日' }), utf8Bytes('{"a":"日"}'))
  assert.equal(jsonBytes(undefined), 0)
  assert.ok(D1_VALUE_TARGET < D1_VALUE_LIMIT)
})

test('assertFits returns what fits and throws a 413 error for what does not', () => {
  const small = { a: 'x' }
  assert.equal(assertFits(small, 'thing'), small)
  const big = { a: 'x'.repeat(D1_VALUE_TARGET) }
  assert.throws(() => assertFits(big, 'thing'), (e: unknown) => e instanceof ValueTooLarge && e.status === 413 && /thing/.test(e.message))
})

test('isTooBigError knows the D1 and shim wording', () => {
  assert.ok(isTooBigError(new Error('D1_ERROR: string or blob too big: SQLITE_TOOBIG')))
  assert.ok(isTooBigError({ message: 'Failed query', cause: new Error('SQLITE_TOOBIG') }))
  assert.ok(!isTooBigError(new Error('UNIQUE constraint failed')))
})

test('jsonChunksByBytes keeps each chunk under the byte budget with non-ASCII text, where a character count would not', () => {
  const items = Array.from({ length: 50 }, (_, i) => ({ i, t: '日'.repeat(1000) }))   // 3,000 bytes of text, 1,000 characters
  const chunks = jsonChunksByBytes(items, 20_000)
  assert.ok(chunks.length > 1)
  for (const c of chunks) assert.ok(utf8Bytes(c) <= 20_000, `${utf8Bytes(c)} bytes`)
  assert.deepEqual(chunks.flatMap((c) => JSON.parse(c)), items)
  // the same shape as jsonChunks for ASCII: one array text per chunk, an item bigger than the budget on its own
  assert.equal(jsonChunksByBytes([]).length, 0)
  assert.equal(jsonChunksByBytes([{ t: 'x'.repeat(100) }], 10).length, 1)
  assert.equal(jsonChunksByBytes([1, 2, 3], 400_000, 2).length, 2)
})

test('shrinkObject returns an object that fits as the same reference, byte for byte', () => {
  const o = { a: 'x'.repeat(1000), list: [1, 2, 3] }
  const r = shrinkObject(o, 'o')
  assert.equal(r.value, o)
  assert.equal(r.trimmed, null)
  assert.equal(JSON.stringify(r.value), JSON.stringify(o))
})

test('shrinkObject cuts the largest field first, keeps the named ones, and says what it cut', () => {
  const o = { id: 'asset-1', small: [1, 2], big: Array.from({ length: 10_000 }, (_, i) => ({ port: i, banner: 'b'.repeat(40) })), name: 'n' }
  const r = shrinkObject(o, 'o', { target: 100_000, keep: ['id'] })
  assert.ok(jsonBytes(r.value) <= 100_000)
  const v = r.value as Record<string, unknown>
  assert.equal(v.id, 'asset-1'); assert.deepEqual(v.small, [1, 2]); assert.equal(v.name, 'n')
  assert.equal(v.truncated, true)
  assert.equal((v.truncated_fields as any).big.original, 10_000)
  assert.ok((v.truncated_fields as any).big.kept > 0 && (v.truncated_fields as any).big.kept < 10_000)
  assert.equal((v.big as unknown[]).length, (v.truncated_fields as any).big.kept)
  assert.deepEqual((v.big as unknown[])[0], o.big[0])            // the first items stay: deterministic
  assert.deepEqual(shrinkObject(o, 'o', { target: 100_000, keep: ['id'] }).value, r.value)
  assert.equal(r.trimmed!.original_bytes, jsonBytes(o))
})

test('shrinkObject cuts a long string, and by bytes: non-ASCII text', () => {
  const o = { text: '日'.repeat(100_000) }                       // 300 KB, 100,000 characters
  const r = shrinkObject(o, 'o', { target: 50_000 })
  assert.ok(jsonBytes(r.value) <= 50_000)
  assert.ok((r.value as any).text.length < 20_000)
})

test('shrinkObject throws ValueTooLarge when the kept fields alone do not fit, and returns what it has when asked', () => {
  const o = { id: 'x'.repeat(10_000), junk: 'y'.repeat(10_000) }
  assert.throws(() => shrinkObject(o, 'o', { target: 5_000, keep: ['id'] }), ValueTooLarge)
  const r = shrinkObject(o, 'o', { target: 5_000, keep: ['id'], bestEffort: true })
  assert.equal((r.value as any).id.length, 10_000)
  assert.equal((r.value as any).truncated, true)
})

test('shrinkObject cuts inside a big nested object, so one big list does not null the whole object', () => {
  const o = { id: 'k', network: { primary_ip: '10.0.0.5', listening: Array.from({ length: 5000 }, (_, i) => ({ port: i, p: 'x'.repeat(100) })) } }
  const r = shrinkObject(o, 'o', { target: 100_000, keep: ['id'] })
  const v = r.value as any
  assert.ok(jsonBytes(v) <= 100_000)
  assert.equal(v.network.primary_ip, '10.0.0.5')
  assert.ok(v.network.listening.length > 0 && v.network.listening.length < 5000)
  assert.equal(v.network.truncated, true)
  assert.equal(v.network.truncated_fields.listening.original, 5000)
})
