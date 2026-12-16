import test from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { fx } from './fixtures/fx'
import { copiedColumns } from './catalog'
import { pkLiteral, rowHash, rowLiteral } from './rows'
import { MAX_STMT_BYTES, OversizeRowError } from './sqlFile'
import { d1KeyedSelect, d1RowOf, deleteFile, overLimit, replaceFile, upsertFile, upsertTail, type NeonRow } from './catchupSql'

const PRAGMA = 'PRAGMA defer_foreign_keys = true;\n'
const bytes = (s: string) => Buffer.byteLength(s)
const parentRow = (over: Record<string, string | null> = {}): Record<string, string | null> => ({
  id: 'k1', name: 'n', status: 'open', tags: '["a","b"]', active: '1', seen: '2026-01-02T03:04:05.678Z',
  amount: '7.50', meta: '{"a":"it\'s"}', n: '3', big: '9', ...over,
})
const neon = (t: ReturnType<typeof fx>, row: Record<string, string | null>): NeonRow =>
  ({ row, lit: rowLiteral(t, row), pk: pkLiteral(t, row) })

test('upsertTail lists every non-pk column and names the pk in ON CONFLICT', () => {
  const pair = upsertTail(fx('pair'))
  assert.ok(!/"[ab]"=/.test(pair.split('DO UPDATE SET')[1] ?? ''))
  assert.ok(pair.includes('ON CONFLICT("a","b")'))
  const parent = upsertTail(fx('parent'))
  assert.ok(parent.startsWith(' ON CONFLICT("id") DO UPDATE SET '))
  assert.ok(parent.endsWith(';'))
  for (const c of ['name', 'status', 'tags', 'active', 'seen', 'amount', 'meta', 'n', 'big']) assert.ok(parent.includes(`"${c}"=excluded."${c}"`), c)
  assert.ok(!parent.includes('"id"=excluded'))
})

test('upsertTail on a table of only pk columns does nothing on conflict', () => {
  assert.equal(upsertTail(fx('pair')), ' ON CONFLICT("a","b") DO NOTHING;')
})

test('upsertTail refuses a table without a pk', () => assert.throws(() => upsertTail(fx('nopk')), /no primary key/))

test('upsertFile statements stay under 90,000 bytes and start with the FK pragma', () => {
  const t = fx('parent')
  const rows = Array.from({ length: 800 }, (_, i) => neon(t, parentRow({ id: `k${i}`, name: 'x'.repeat(300) })))
  const f = upsertFile(t, rows)
  assert.ok(f.startsWith(PRAGMA))
  assert.ok(f.endsWith('\n'))
  const st = f.slice(PRAGMA.length, -1).split(';\n')
  assert.ok(st.length > 1)
  assert.ok(f.split('\n').every((l) => bytes(l) <= MAX_STMT_BYTES))
  assert.ok(f.includes('ON CONFLICT("id") DO UPDATE SET'))
})

test('an oversize row is split and upserts, never deletes', () => {
  const t = fx('parent')
  const big = 'y'.repeat(95_000)
  const f = upsertFile(t, [neon(t, parentRow({ name: big }))])
  const lines = f.split('\n').filter(Boolean).slice(1)
  assert.ok(lines.length >= 3)
  assert.ok(lines.every((l) => !l.includes('DELETE') && bytes(l) <= MAX_STMT_BYTES))
  assert.match(lines[0]!, /^INSERT INTO "parent" .* DO UPDATE SET .*;$/)
  let v = ''
  for (const l of lines.slice(1)) {
    const m = l.match(/^UPDATE "parent" SET "name" = ("name" \|\| )?'([^']*)' WHERE /)!
    v = (m[1] ? v : '') + m[2]
  }
  assert.equal(v, big)
})

test('replaceFile starts with DELETE FROM for the no-pk table', () => {
  const t = fx('nopk')
  const f = replaceFile(t, [neon(t, { x: 'a' }), neon(t, { x: 'b' })])
  assert.ok(f.startsWith(`${PRAGMA}DELETE FROM "nopk";\n`))
  assert.match(f, /INSERT INTO "nopk" \("x"\) VALUES \('a'\),\('b'\) ON CONFLICT DO NOTHING;\n$/)
  assert.throws(() => replaceFile(t, [neon(t, { x: 'z'.repeat(95_000) })]), OversizeRowError)
})

test('deleteFile renders one-column and composite deletes and chunks over 90,000 bytes', () => {
  const one = deleteFile(fx('parent'), [["'a'"], ["'b'"]])
  assert.equal(one, `${PRAGMA}DELETE FROM "parent" WHERE "id" IN ('a','b');\n`)
  const two = deleteFile(fx('pair'), [["'a'", '1'], ["'b'", '2']])
  assert.equal(two, `${PRAGMA}DELETE FROM "pair" WHERE ("a","b") IN (VALUES ('a',1),('b',2));\n`)
  const keys = Array.from({ length: 5000 }, (_, i) => [`'${String(i).padStart(8, '0')}-0000-4000-8000-000000000000'`])
  const f = deleteFile(fx('parent'), keys)
  const lines = f.split('\n').filter(Boolean)
  assert.equal(lines[0] + '\n', PRAGMA)
  assert.ok(lines.length > 2)
  assert.ok(lines.slice(1).every((l) => bytes(l) <= MAX_STMT_BYTES && l.startsWith('DELETE FROM "parent" WHERE "id" IN (') && l.endsWith(');')))
  assert.equal(lines.slice(1).join('').match(/'[0-9]{8}-/g)!.length, 5000)
})

test('d1RowOf hashes the same literal the export would write', () => {
  const t = fx('parent')
  const row = parentRow()
  const db = new DatabaseSync(':memory:')
  db.exec('CREATE TABLE "parent" ("id" TEXT PRIMARY KEY, "name" TEXT, "status" TEXT, "tags" TEXT, "active" INTEGER, "seen" TEXT, "amount" REAL, "meta" TEXT, "n" INTEGER, "big" INTEGER)')
  db.exec(`INSERT INTO "parent" (${copiedColumns(t).map((c) => `"${c.name}"`).join(',')}) VALUES (${rowLiteral(t, row)})`)
  const sel = d1KeyedSelect(t)
  assert.ok(sel.startsWith('SELECT rowid AS _r, quote("id") AS k0, '))
  assert.ok(sel.endsWith(' AS lit FROM "parent" WHERE rowid > ?1 ORDER BY rowid LIMIT ?2'))
  const got = db.prepare(sel.replace('?1', '?').replace('?2', '?')).all(0, 10) as Record<string, unknown>[]
  assert.equal(got.length, 1)
  const k = d1RowOf(t, got[0]!)
  assert.equal(k.hash, rowHash(rowLiteral(t, row)))
  assert.equal(k.pk, pkLiteral(t, row))
  assert.deepEqual(k.parts, ["'k1'"])

  const p = fx('pair')
  db.exec('CREATE TABLE "pair" ("a" TEXT, "b" INTEGER, PRIMARY KEY ("a","b"))')
  db.exec(`INSERT INTO "pair" VALUES ('x''y', 4)`)
  const pr = d1RowOf(p, (db.prepare(d1KeyedSelect(p).replace('?1', '?').replace('?2', '?')).all(0, 10) as Record<string, unknown>[])[0]!)
  assert.equal(pr.pk, pkLiteral(p, { a: "x'y", b: '4' }))
  assert.deepEqual(pr.parts, ["'x''y'", '4'])

  const n = fx('nopk')
  assert.ok(!d1KeyedSelect(n).includes(' AS k0'))
  db.exec('CREATE TABLE "nopk" ("x" TEXT)')
  db.exec(`INSERT INTO "nopk" VALUES ('q')`)
  const nr = d1RowOf(n, (db.prepare(d1KeyedSelect(n).replace('?1', '?').replace('?2', '?')).all(0, 10) as Record<string, unknown>[])[0]!)
  assert.equal(nr.pk, "'q'")
  assert.equal(nr.hash, rowHash("'q'"))
})

test('overLimit counts UTF-8 bytes', () => {
  const t = fx('nopk')
  assert.equal(overLimit(t, { x: '€'.repeat(700_000) }), true)
  assert.equal(overLimit(t, { x: 'e'.repeat(700_000) }), false)
})

test('deleteFile caps terms per statement so SQLite runs it, and deletes exactly those rows', () => {
  const p = fx('pair')
  const db = new DatabaseSync(':memory:')
  db.exec('CREATE TABLE "pair" ("a" TEXT, "b" INTEGER, PRIMARY KEY ("a","b"))')
  for (let i = 0; i < 2100; i++) db.exec(`INSERT INTO "pair" VALUES ('t${i}', ${i})`)
  const keys = Array.from({ length: 2000 }, (_, i) => [`'t${i}'`, String(i)])
  const f = deleteFile(p, keys)
  const stmts = f.split('\n').filter((l) => l.startsWith('DELETE'))
  assert.ok(stmts.length >= 4)
  assert.ok(stmts.every((l) => bytes(l) <= MAX_STMT_BYTES && !l.includes(' OR ') && l.split('),(').length <= 400))
  for (const l of f.split('\n').filter(Boolean)) db.exec(l)
  assert.equal((db.prepare('SELECT count(*) AS c FROM "pair"').get() as { c: number }).c, 100)
  const one = deleteFile(fx('parent'), Array.from({ length: 1200 }, (_, i) => [`'k${i}'`]))
  assert.ok(one.split('\n').filter((l) => l.startsWith('DELETE')).every((l) => l.split(',').length <= 400))
})

test('deleteFile checks its input without echoing a key, and empty input gives an empty string', () => {
  assert.equal(deleteFile(fx('pair'), []), '')
  assert.throws(() => deleteFile(fx('pair'), [["'SECRETKEY'"]]), (e: Error) => /pair/.test(e.message) && !e.message.includes('SECRETKEY'))
  assert.throws(() => deleteFile(fx('parent'), [[`'${'S'.repeat(95_000)}'`]]), (e: Error) => /parent/.test(e.message) && !e.message.includes('SSSS'))
})

test('replaceFile refuses a table that has a primary key', () => {
  assert.throws(() => replaceFile(fx('parent'), []), /parent has a primary key/)
})
