import test from 'node:test'
import assert from 'node:assert/strict'
import { TableDigest, bucketOf, d1QuoteSelect, exportSelect, pkLiteral, rowHash, rowLiteral, toLiteral } from './rows'
import { fx } from './fixtures/fx'

type Row = Record<string, string | null>
const base: Row = { id: '', name: 'n', status: 'open', tags: '["a"]', active: '1', seen: '2026-12-12T01:02:03.123456Z', amount: '10.50', meta: '{"k": 1}', n: '7', big: '9007199254740993' }
const rows: Row[] = [
  { ...base, id: '00000000-0000-0000-0000-000000000001', name: "it's" },
  { ...base, id: '00000000-0000-0000-0000-000000000002', name: 'a\nb', active: '0', meta: null },
  { ...base, id: '00000000-0000-0000-0000-000000000003', name: '😀', tags: null, n: null },
]
const rowsWithOneCharChanged: Row[] = rows.map((r, i) => i === 1 ? { ...r, name: 'a\nc' } : r)

test('text literal matches SQLite quote() for awkward text', () => {
  assert.equal(toLiteral('text', "it's"), "'it''s'")
  assert.equal(toLiteral('text', 'a\nb\\c%😀'), "'a\nb\\c%😀'")
  assert.equal(toLiteral('text', ''), "''")
  assert.equal(toLiteral('text', null), 'NULL')
  assert.equal(toLiteral('text', '00123'), "'00123'")
  assert.equal(toLiteral('json', '{"a": "x\'y"}'), `'{"a": "x''y"}'`)
})

test('int and bool are bare and validated', () => {
  assert.equal(toLiteral('int', '-42'), '-42')
  assert.equal(toLiteral('bool', '1'), '1')
  assert.throws(() => toLiteral('int', '4.2'), /not an integer/)
  assert.throws(() => toLiteral('bool', 't'), /not an integer/)
})

test('exportSelect casts by kind and skips the generated column', () => {
  const s = exportSelect(fx('parent'))
  assert.match(s, /to_char\("seen" AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS\.MS"Z"'\) AS "seen"/)
  assert.match(s, /to_jsonb\("tags"\)::text AS "tags"/)
  assert.match(s, /CASE WHEN "active" IS NULL THEN NULL WHEN "active" THEN '1' ELSE '0' END AS "active"/)
  assert.match(s, /"amount"::text AS "amount"/)
  assert.match(s, /"big"::text AS "big"/)
  assert.match(s, /FROM "parent"$/)
  assert.doesNotMatch(exportSelect(fx('nodes')), /tsv/)
})

test('exportSelect leaves bpchar uncast so its padding is kept', () => {
  const t = { ...fx('nopk'), columns: [{ name: 'cc', udt: 'bpchar', dataType: 'character', notNull: false, generated: false, kind: 'text' as const }] }
  assert.equal(exportSelect(t), 'SELECT "cc" AS "cc" FROM "nopk"')
})

test('rowLiteral and pkLiteral follow catalog column order', () => {
  const p = fx('pair')
  assert.equal(rowLiteral(p, { a: "x'", b: '2' }), "'x''',2")
  assert.equal(pkLiteral(p, { a: "x'", b: '2' }), "'x''',2")
  assert.equal(pkLiteral(fx('nopk'), { x: 'v' }), "'v'")
})

test('rowHash is SHA-256 hex and bucketOf is its first byte of the pk', () => {
  assert.equal(rowHash(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
  assert.equal(bucketOf(''), 0xe3)
})

test('TableDigest ignores row order but sees one changed character', () => {
  const a = new TableDigest(), b = new TableDigest(), c = new TableDigest()
  const p = fx('parent'), add = (d: TableDigest, r: Row) => d.add(pkLiteral(p, r), rowLiteral(p, r))
  for (const r of rows) add(a, r)
  for (const r of [...rows].reverse()) add(b, r)
  for (const r of rowsWithOneCharChanged) add(c, r)
  assert.equal(a.digest(), b.digest())
  assert.notEqual(a.digest(), c.digest())
  assert.equal(a.count, rows.length)
  assert.equal(a.buckets().length, 256)
  const changed = a.buckets().map((h, i) => h === c.buckets()[i] ? -1 : i).filter((i) => i >= 0)
  assert.deepEqual(changed, [bucketOf(pkLiteral(p, rows[1]!))])
})

test('d1QuoteSelect reads by rowid with quote()', () =>
  assert.equal(d1QuoteSelect(fx('pair')), `SELECT rowid AS _r, quote("a")||','||quote("b") AS pk, quote("a")||','||quote("b") AS lit FROM "pair" WHERE rowid > ?1 ORDER BY rowid LIMIT ?2`))

test('d1QuoteSelect leaves out the generated column', () =>
  assert.doesNotMatch(d1QuoteSelect(fx('nodes')), /tsv/))

test('d1QuoteSelect reads a decimal column back at its scale, as Postgres prints it (final review I3)', () => {
  assert.match(d1QuoteSelect(fx('parent')),
    /quote\(CASE WHEN "amount" IS NULL THEN NULL ELSE printf\('%\.2f', "amount"\) END\)/)
})
