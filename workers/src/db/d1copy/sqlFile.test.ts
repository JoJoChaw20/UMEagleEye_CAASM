import test from 'node:test'
import assert from 'node:assert/strict'
import { MAX_STMT_BYTES, OversizeRowError, ROWS_PER_FILE, insertStatements } from './sqlFile'
import { fx, fxNamed } from './fixtures/fx'

test('limits are 90,000 bytes per statement and 5,000 rows per file', () => {
  assert.equal(MAX_STMT_BYTES, 90_000)
  assert.equal(ROWS_PER_FILE, 5_000)
})

test('statements stay under 90,000 bytes and keep every row once', () => {
  const lits = Array.from({ length: 3000 }, (_, i) => ({ lit: `'${'x'.repeat(100)}',${i}`, pk: String(i) }))
  const st = insertStatements(fx('pair'), lits)
  assert.ok(st.length > 1)
  assert.ok(st.every((s) => Buffer.byteLength(s) <= 90_000))
  assert.equal(st.join('').match(/\),\(|VALUES \(/g)!.length, 3000)
  assert.ok(st.every((s) => s.startsWith('INSERT INTO "pair" ("a","b") VALUES (')))
  assert.ok(st.every((s) => s.endsWith(' ON CONFLICT DO NOTHING;')))
})

test('byte limit counts UTF-8 bytes, not characters', () => {
  const lits = Array.from({ length: 400 }, (_, i) => ({ lit: `'${'😀'.repeat(100)}',${i}`, pk: String(i) }))
  assert.ok(insertStatements(fx('pair'), lits).every((s) => Buffer.byteLength(s) <= 90_000))
})

test('no rows gives no statements', () => assert.deepEqual(insertStatements(fx('pair'), []), []))

test('an oversize row stops with table and pk, never the value', () => {
  const big = { lit: `'${'s'.repeat(95_000)}',1`, pk: "'k1',1" }
  assert.throws(() => insertStatements(fx('pair'), [big]), (e: any) =>
    e instanceof OversizeRowError && /row in pair is \d+ bytes \(limit 90000\), pk 'k1',1/.test(e.message) && !e.message.includes('sss'))
})

test('an oversize row in a sensitive table hides the pk', () => {
  assert.throws(() => insertStatements(fxNamed('integrations'), [{ lit: `'${'s'.repeat(95_000)}'`, pk: "'id'" }]),
    (e: any) => e instanceof OversizeRowError && e.pk === null && /pk hidden/.test(e.message) && !e.message.includes("'id'"))
})
