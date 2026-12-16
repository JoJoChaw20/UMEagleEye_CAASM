import test from 'node:test'
import assert from 'node:assert/strict'
import { DO_NOTHING_TAIL, MAX_STMT_BYTES, OversizeRowError, ROWS_PER_FILE, fileHeader, fitsOneStatement, insertStatements, splitRowStatements } from './sqlFile'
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

// Rebuilds a column's final value from split statements the way SQLite applies them, in order.
function applySplit(st: string[], col: string): string {
  let v = ''
  const unq = (s: string) => s.slice(1, -1).replaceAll("''", "'")
  for (const s of st) {
    const set = s.match(new RegExp(`^UPDATE "parent" SET "${col}" = ("${col}" \\|\\| )?('(?:[^']|'')*') WHERE `))
    if (set) v = (set[1] ? v : '') + unq(set[2]!)
  }
  return v
}

test('splitRowStatements carries an oversize row in statements under 90,000 bytes', () => {
  const p = fx('parent')
  const big = ("it's 😀 \n" + 'x'.repeat(50)).repeat(4000)
  const row = { id: 'k1', name: big, status: 'open', tags: null, active: '1', seen: null, amount: '1', meta: '{}', n: '1', big: '2' }
  const st = splitRowStatements(p, row)
  assert.ok(st.length > 3)
  assert.ok(st.every((s) => new TextEncoder().encode(s).length <= 90_000))
  assert.match(st[0]!, /^INSERT INTO "parent" \(.*\) VALUES \('k1','','open',NULL,1,NULL,'1','\{\}',1,2\) ON CONFLICT DO NOTHING;$/)
  assert.match(st[1]!, /^UPDATE "parent" SET "name" = '/)
  assert.ok(st.slice(2).every((s) => s.startsWith(`UPDATE "parent" SET "name" = "name" || '`) && s.endsWith(` WHERE "id" = 'k1';`)))
  assert.equal(applySplit(st, 'name'), big)
})

test('splitRowStatements gives the same final value when the file is applied twice', () => {
  const p = fx('parent')
  const row = { id: 'k1', name: 'y'.repeat(200_000), status: null, tags: null, active: null, seen: null, amount: null, meta: null, n: null, big: null }
  const st = splitRowStatements(p, row)
  assert.equal(applySplit([...st, ...st], 'name'), 'y'.repeat(200_000))
})

test('splitRowStatements refuses a table without a primary key', () =>
  assert.throws(() => splitRowStatements(fx('nopk'), { x: 'z'.repeat(200_000) }), OversizeRowError))

test('fitsOneStatement tells whether a row literal fits a single INSERT', () => {
  assert.equal(fitsOneStatement(fx('pair'), "'a',1"), true)
  assert.equal(fitsOneStatement(fx('pair'), `'${'s'.repeat(95_000)}',1`), false)
})

test('fileHeader defers FKs, and empties a table without a PK so a re-run cannot duplicate', () => {
  assert.equal(fileHeader(fx('pair'), 0), 'PRAGMA defer_foreign_keys = true;\n')
  assert.equal(fileHeader(fx('pair'), 3), 'PRAGMA defer_foreign_keys = true;\n')
  assert.equal(fileHeader(fx('nopk'), 0), 'PRAGMA defer_foreign_keys = true;\nDELETE FROM "nopk";\n')
  assert.throws(() => fileHeader(fx('nopk'), 1), /nopk has no primary key and needs more than one file/)
})

test('existing callers keep ON CONFLICT DO NOTHING', () => {
  assert.equal(DO_NOTHING_TAIL, ' ON CONFLICT DO NOTHING;')
  const rows = [{ lit: "'a',1", pk: "'a',1" }]
  assert.deepEqual(insertStatements(fx('pair'), rows), insertStatements(fx('pair'), rows, DO_NOTHING_TAIL))
  assert.ok(insertStatements(fx('pair'), rows)[0]!.endsWith(' ON CONFLICT DO NOTHING;'))
})

test('a custom tail is counted in the 90,000-byte limit', () => {
  const bigTail = ` ON CONFLICT("a","b") DO UPDATE SET "x"=excluded."x"${' '.repeat(5000)};`
  const lit = `'${'s'.repeat(85_500)}',1`
  assert.equal(fitsOneStatement(fx('pair'), lit), true)
  assert.equal(fitsOneStatement(fx('pair'), lit, bigTail), false)
  assert.throws(() => insertStatements(fx('pair'), [{ lit, pk: 'k' }], bigTail), OversizeRowError)
  const st = insertStatements(fx('pair'), [{ lit: "'a',1", pk: 'k' }], bigTail)
  assert.ok(st[0]!.endsWith(bigTail))
})
