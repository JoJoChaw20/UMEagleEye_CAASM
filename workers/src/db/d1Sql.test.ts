import test from 'node:test'
import assert from 'node:assert/strict'
import { lt, sql, type SQLWrapper } from 'drizzle-orm'
import { SQLiteSyncDialect } from 'drizzle-orm/sqlite-core'
import { assets } from './schema.d1'
import { testDb } from './testing/sqliteDb'
import { seedAsset, seedTenant } from './testing/seed'
import { ascPg, chunkFor, ciLike, csLike, descPg, escapeLike, inJson, isoShift, jsonMerge, likeToGlob, rawStatement, row, rows } from './d1Sql'

test('inJson matches 150 ids in one parameter', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const ids: string[] = []
    for (let i = 0; i < 150; i++) ids.push(await seedAsset(t.db, { tenantId }))
    const before = t.stats.statements
    const got = await t.db.select().from(assets).where(inJson(assets.assetId, ids))
    assert.equal(got.length, 150)
    assert.equal(t.stats.statements - before, 1)
    assert.equal(t.db.select().from(assets).where(inJson(assets.assetId, ids)).toSQL().params.length, 1)
    assert.equal((await t.db.select().from(assets).where(inJson(assets.assetId, []))).length, 0)
  } finally { t.close() }
})

test('ascPg puts NULL last and descPg puts NULL first', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    for (const hostname of ['b', null, 'a']) await seedAsset(t.db, { tenantId, hostname })
    const asc = await t.db.select({ h: assets.hostname }).from(assets).orderBy(ascPg(assets.hostname))
    assert.deepEqual(asc.map((r) => r.h), ['a', 'b', null])
    const desc = await t.db.select({ h: assets.hostname }).from(assets).orderBy(descPg(assets.hostname))
    assert.deepEqual(desc.map((r) => r.h), [null, 'b', 'a'])
  } finally { t.close() }
})

test('csLike is case-sensitive and ciLike is not', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    for (const hostname of ['HostA', 'hosta']) await seedAsset(t.db, { tenantId, hostname })
    const cs = await t.db.select({ h: assets.hostname }).from(assets).where(csLike(assets.hostname, 'Host%'))
    assert.deepEqual(cs.map((r) => r.h), ['HostA'])
    const ci = await t.db.select({ h: assets.hostname }).from(assets).where(ciLike(assets.hostname, 'host%'))
    assert.deepEqual(ci.map((r) => r.h).sort(), ['HostA', 'hosta'])
    assert.equal(likeToGlob('a_b%[x]*'), 'a?b*[[]x][*]')
  } finally { t.close() }
})

test('isoShift compares as text with stored timestamps', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const day = 86_400_000
    const old = await seedAsset(t.db, { tenantId, createdAt: new Date(Date.now() - 8 * day) })
    await seedAsset(t.db, { tenantId, createdAt: new Date(Date.now() - 6 * day) })
    const got = await t.db.select({ id: assets.assetId }).from(assets).where(lt(assets.createdAt, isoShift('-7 days')))
    assert.deepEqual(got.map((r) => r.id), [old])
    assert.throws(() => isoShift('7 days'))
  } finally { t.close() }
})

test('rows decodes bool, json, int and decimal like Neon', async () => {
  const t = testDb()
  try {
    const q = sql`SELECT 1 AS b, '{"a":1}' AS j, 9.8 AS d, 5 AS n`
    const got = await rows<{ b: boolean; j: { a: number }; d: string; n: string }>(t.db, q,
      { b: 'bool', j: 'json', d: ['decimal', 1], n: 'string' })
    assert.deepEqual(got, [{ b: true, j: { a: 1 }, d: '9.8', n: '5' }])
    assert.deepEqual(await row(t.db, sql`SELECT NULL AS b`, { b: 'bool' }), { b: null })
  } finally { t.close() }
})

test('chunkFor keeps every chunk under 100 parameters', () => {
  const list = Array.from({ length: 250 }, (_, i) => i)
  const chunks = chunkFor(list, 7)
  assert.equal(chunks[0]!.length, 14)
  assert.equal(chunks.length, 18)
  assert.ok(chunks.every((c) => c.length * 7 <= 100))
  assert.deepEqual(chunks.flat(), list)
})

test('jsonMerge replaces top-level keys and keeps nulls and nested objects whole, like jsonb ||', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, osInfo: { keep: 1, nested: { a: 1, b: 2 }, old: 'x' } })
    const b = await seedAsset(t.db, { tenantId })
    const patch = { old: 'y', nested: { a: 9 }, gone: null, list: [1, null] }
    await t.db.update(assets).set({ osInfo: jsonMerge(assets.osInfo, patch) as never })
    const got = await t.db.select({ id: assets.assetId, os: assets.osInfo }).from(assets)
    assert.deepEqual(got.find((r) => r.id === a)!.os, { keep: 1, nested: { a: 9 }, old: 'y', gone: null, list: [1, null] })
    assert.deepEqual(got.find((r) => r.id === b)!.os, { old: 'y', nested: { a: 9 }, gone: null, list: [1, null] })
    assert.throws(() => jsonMerge(assets.osInfo, { "a'b": 1 }), /unsupported key/)
  } finally { t.close() }
})

test('rawStatement runs inside db.batch with parameters', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, hostname: 'a' })
    const b = await seedAsset(t.db, { tenantId, hostname: 'b' })
    await t.db.batch([
      rawStatement(t.db, sql`UPDATE assets SET hostname = ${'renamed'} WHERE asset_id = ${a}`),
      rawStatement(t.db, sql`DELETE FROM assets WHERE asset_id = ${b}`),
    ])
    assert.deepEqual((await t.db.select({ h: assets.hostname }).from(assets)).map((r) => r.h), ['renamed'])
  } finally { t.close() }
})

// D1 refuses a LIKE/GLOB pattern over 50 bytes; ciLike/csLike must give LIKE's answer for any pattern. The reference is
// SQLite's own LIKE (ESCAPE '\') / GLOB on likeToGlob, in a plain node:sqlite database that has no pattern limit.
const SUBJECTS: (string | number | null)[] = [
  null, 42, 4242, '', 'a', 'A_b%c\\d', 'é', 'É', 'host-01.example.com', 'HOST-01.EXAMPLE.COM',
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855',
  'Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130', 'microsoft visual c++ 2015-2022 redistributable (x64)',
  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'abababababababababababababababababababababababababababab',
  'café_crème%latte\\mocha-éclair-ÉCLAIR-straße-strasse-ﬁ-12345678901234567890',
]

function rng(seed: number) {
  return () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff }
}

/** Patterns of 51 bytes and more: taken from a subject (some characters turned to _ or %, some case flipped, specials escaped) or random. */
function longPatterns(n: number): string[] {
  const r = rng(7)
  const alphabet = ['a', 'A', 'b', 'B', '_', '%', '\\', 'é', 'É', '-', '.', 'c', '+', '(', ')', ' ']
  const textual = SUBJECTS.filter((s): s is string => typeof s === 'string' && s.length > 10)
  const out: string[] = []
  while (out.length < n) {
    let p = ''
    if (r() < 0.7) {
      const s = textual[Math.floor(r() * textual.length)]!
      for (const ch of s) {
        const x = r()
        if (x < 0.08) p += '_'
        else if (x < 0.12) p += '%'
        else if (x < 0.14) continue
        else if (ch === '%' || ch === '_' || ch === '\\') p += r() < 0.7 ? '\\' + ch : ch
        else p += r() < 0.2 ? (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase()) : ch
      }
      const w = r()
      if (w < 0.25) p = '%' + p + '%'
      else if (w < 0.4) p = '%' + p
      else if (w < 0.55) p = p + '%'
      if (r() < 0.05) p += '\\'                                         // ends with the escape character
    } else {
      const len = 30 + Math.floor(r() * 50)
      for (let i = 0; i < len; i++) p += alphabet[Math.floor(r() * alphabet.length)]
    }
    if (Buffer.byteLength(p) > 50) out.push(p)
  }
  return out
}

test('ciLike and csLike give LIKE\'s answer for patterns over D1\'s 50-byte limit', async () => {
  const { DatabaseSync } = await import('node:sqlite')
  const ref = new DatabaseSync(':memory:')
  const t = testDb()
  try {
    t.raw.exec('CREATE TABLE likes (id INTEGER PRIMARY KEY, s)')
    const ins = t.raw.prepare('INSERT INTO likes (id, s) VALUES (?, ?)')
    SUBJECTS.forEach((s, i) => ins.run(i, s))
    const sha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    const fixed = [
      `%${sha}%`, `%${sha.toUpperCase()}%`, `${sha}%`, `%${sha}`, sha, `%${sha.slice(1)}`, `${sha.slice(0, 60)}%`,
      `%${sha.slice(0, 30)}%${sha.slice(40)}%`, `%${sha.slice(0, 30)}_${sha.slice(31)}`, `${'_'.repeat(64)}`, `${'_'.repeat(63)}%`,
      `%microsoft visual c++ 2015-2022 redistributable (x64)%`, `MICROSOFT VISUAL C++ 2015-2022 REDISTRIBUTABLE (X64)%`,
      `%${'%'.repeat(60)}%`, `${'%_'.repeat(30)}`, `%ab${'ab'.repeat(25)}%`, `%${'a'.repeat(60)}%`, `%${'a'.repeat(69)}%`,
      `%café\\_crème\\%latte\\\\mocha-éclair-ÉCLAIR-straße-strasse%`, `%café_crème_latte_mocha-éclair-ÉCLAIR-straße-strasse%`, `%CAFÉ_CRÈME%LATTE%STRASSE%${'_'.repeat(30)}`, `${'x'.repeat(60)}\\`,
      `%host-01.example.com${'_'.repeat(40)}`, `${'4'.repeat(51)}%`, `%${'é'.repeat(26)}%`,
    ]
    const matched = { ciLike: 0, csLike: 0 }
    for (const pattern of [...fixed, ...longPatterns(400)]) {
      assert.ok(Buffer.byteLength(pattern) > 50)
      for (const [name, build, refSql, refPattern] of [
        ['ciLike', ciLike, `SELECT ? LIKE ? ESCAPE '\\' AS m`, pattern],
        ['csLike', csLike, `SELECT ? GLOB ? AS m`, likeToGlob(pattern)],
      ] as const) {
        const got = await t.db.all<{ id: number; m: unknown }>(sql`SELECT id, ${build(sql`s`, pattern)} AS m FROM likes ORDER BY id`)
        const refStmt = ref.prepare(refSql)
        SUBJECTS.forEach((s, i) => {
          const want = (refStmt.get(s, refPattern) as { m: number | null }).m
          const m = got[i]!.m
          assert.equal(m === null ? null : Number(m) !== 0, want === null ? null : want !== 0, `${name} ${JSON.stringify(s)} vs ${JSON.stringify(pattern)}`)
          if (want) matched[name]++
        })
      }
    }
    // not a vacuous comparison: many patterns do match
    assert.ok(matched.ciLike > 150 && matched.csLike > 30, JSON.stringify(matched))
  } finally { t.close(); ref.close() }
})

// N1: a user-typed term is a literal. Escaped wildcards never need the recursive matcher; it stays for data-built wildcards.
const sqlText = (q: SQLWrapper) => new SQLiteSyncDialect().sqlToQuery(q.getSQL()).sql

test('a long typed term with _ and % is an instr test at any length, fast over many wide rows', async () => {
  const t = testDb()
  try {
    t.raw.exec('CREATE TABLE wide (id INTEGER PRIMARY KEY, data)')
    const ins = t.raw.prepare('INSERT INTO wide (id, data) VALUES (?, ?)')
    const body = JSON.stringify({ k: 'x'.repeat(4000) })
    for (let i = 0; i < 300; i++) ins.run(i, body)
    const term = 'ab_cd%ef_gh%ij_kl%mn_op%qr_st%uv_wx%yz_01%23_45%67_89'   // 54 bytes
    assert.ok(Buffer.byteLength(term) >= 50)
    for (const build of [ciLike, csLike]) {
      const cond = build(sql`CAST(data AS TEXT)`, `%${escapeLike(term)}%`)
      assert.ok(!/RECURSIVE/i.test(sqlText(cond)), sqlText(cond))
      const t0 = Date.now()
      const got = await t.db.all<{ n: number }>(sql`SELECT count(*) AS n FROM wide WHERE ${cond}`)
      assert.equal(got[0]!.n, 0)
      assert.ok(Date.now() - t0 < 1000, `took ${Date.now() - t0} ms`)
    }
    // and it does match a row that holds the term, ASCII-case-insensitively for ciLike
    t.raw.prepare('INSERT INTO wide (id, data) VALUES (?, ?)').run(999, `{"n":"${term.toUpperCase()}"}`)
    const hit = await t.db.all<{ id: number }>(sql`SELECT id FROM wide WHERE ${ciLike(sql`CAST(data AS TEXT)`, `%${escapeLike(term)}%`)}`)
    assert.deepEqual(hit.map((r) => r.id), [999])
  } finally { t.close() }
})

test('a pattern whose wildcards are all escaped answers as LIKE ESCAPE does, at any length', async () => {
  const { DatabaseSync } = await import('node:sqlite')
  const ref = new DatabaseSync(':memory:')
  const t = testDb()
  try {
    t.raw.exec('CREATE TABLE likes (id INTEGER PRIMARY KEY, s)')
    const ins = t.raw.prepare('INSERT INTO likes (id, s) VALUES (?, ?)')
    const subj = [...SUBJECTS, 'x'.repeat(60) + '_%\\' + 'Y'.repeat(10), 'é'.repeat(30), 'É'.repeat(30), 'ab' + '_'.repeat(60)]
    ref.exec('CREATE TABLE likes (id INTEGER PRIMARY KEY, s)')
    subj.forEach((s, i) => { ins.run(i, s); ref.prepare('INSERT INTO likes (id, s) VALUES (?, ?)').run(i, s) })
    const long = 'x'.repeat(60) + '_%\\'
    const pats = [
      `%${escapeLike(long)}%`, `${escapeLike(long)}%`, `%${escapeLike(long)}`, escapeLike(long), `%${escapeLike('X'.repeat(60))}%`,
      `%${escapeLike('é'.repeat(30))}%`, `%${escapeLike('É'.repeat(30))}%`, `%${escapeLike('ab' + '_'.repeat(60))}%`,
      '%' + '\\%'.repeat(30) + '%', '%' + '\\_'.repeat(30), '%%%', '%'.repeat(60), `${'x'.repeat(60)}\\`, `%${'x'.repeat(60)}\\`, '', '%', '_',
      `%${escapeLike('a'.repeat(60))}`, `%\\\\${'y'.repeat(55)}%`,
    ]
    for (const p of pats) {
      const want = ref.prepare(`SELECT s, s LIKE ? ESCAPE '\\' AS m FROM likes ORDER BY id`).all(p) as { m: number | null }[]
      const got = await t.db.all<{ m: unknown }>(sql`SELECT ${ciLike(sql`s`, p)} AS m FROM likes ORDER BY id`)
      got.forEach((g, i) => assert.equal(g.m === null ? null : Number(g.m) !== 0, want[i]!.m === null ? null : want[i]!.m !== 0, `${JSON.stringify(subj[i])} vs ${JSON.stringify(p)}`))
      if (Buffer.byteLength(p) > 50 && !/(^|[^\\])(\\\\)*[%_]./.test(p.slice(1, -1))) assert.ok(!/RECURSIVE/i.test(sqlText(ciLike(sql`s`, p))) || /^%+$/.test(p), p)
    }
  } finally { t.close(); ref.close() }
})

test('a data-built wildcard in the middle still matches by the walk, behind an instr prefilter on the longest literal run', async () => {
  const t = testDb()
  try {
    t.raw.exec('CREATE TABLE names (id INTEGER PRIMARY KEY, s)')
    const ins = t.raw.prepare('INSERT INTO names (id, s) VALUES (?, ?)')
    const head = 'prefix-of-a-long-enough-literal-run-to-pass-fifty-bytes-'
    ;[`${head}ZZ-tail-run`, `${head}-tail-run`, `${head}tail`, 'unrelated', null].forEach((s, i) => ins.run(i, s))
    const pattern = `${head}%tail-run`
    const cond = ciLike(sql`s`, pattern)
    const q = sqlText(cond)
    assert.match(q, /RECURSIVE/i)
    assert.equal((q.match(/instr\(/gi) ?? []).length, 1, q)       // one prefilter: the longest literal run
    assert.ok(q.indexOf('instr(') < q.indexOf('RECURSIVE'))
    const got = await t.db.all<{ id: number }>(sql`SELECT id FROM names WHERE ${cond} ORDER BY id`)
    assert.deepEqual(got.map((r) => r.id), [0, 1])
  } finally { t.close() }
})

test('the long-pattern walk cannot capture a caller column named like a CTE internal', async () => {
  const t = testDb()
  try {
    t.raw.exec('CREATE TABLE cap (id INTEGER PRIMARY KEY, v, i, j, k, m, p, x, key, value, type, path)')
    const names = ['v', 'i', 'j', 'k', 'm', 'p', 'x', 'key', 'value', 'type', 'path']
    const text = 'Hello-World_' + 'z'.repeat(50) + '-end'
    const rowsIn = [text, text.toUpperCase(), 'nope', null]
    for (const [n, name] of names.entries()) {
      t.raw.exec('DELETE FROM cap')
      rowsIn.forEach((s, r) => t.raw.prepare(`INSERT INTO cap (id, ${name}) VALUES (?, ?)`).run(r, s))
      const pattern = `hello-world_%${'z'.repeat(50)}-end`
      const cond = ciLike(sql.raw(name), pattern)
      assert.match(sqlText(cond), /RECURSIVE/i)
      const got = await t.db.all<{ id: number }>(sql`SELECT id FROM cap WHERE ${cond} ORDER BY id`)
      assert.deepEqual(got.map((r) => r.id), [0, 1], `column ${name} (${n})`)
    }
  } finally { t.close() }
})

const paramCount = (q: SQLWrapper) => new SQLiteSyncDialect().sqlToQuery(q.getSQL()).params.length

test('ciLike and csLike bind a fixed small number of parameters whatever the pattern shape', () => {
  const shapes = [
    '%' + 'ab_cd%ef_gh'.repeat(6) + '%', `${'a_'.repeat(40)}`, `%${'x%y_z'.repeat(15)}%`, '%' + '%a'.repeat(40), 'Microsoft_Visual_C++_2015-2022_Redistributable_x64',
    'srv_prod_db_01_eu_west_1_backup_cluster_node_a_primary', 'short_%', `${'q'.repeat(60)}`, `%${'q'.repeat(60)}%`, '%%%%' + 'k'.repeat(60),
  ]
  for (const p of shapes) for (const build of [ciLike, csLike]) assert.ok(paramCount(build(sql`s`, p)) <= 3, `${paramCount(build(sql`s`, p))} params for ${p.slice(0, 20)}`)
})

test('the walk never starts on rows the instr gate rejects: 200 rows x 4 KB with an absent literal run is fast', async () => {
  const t = testDb()
  try {
    t.raw.exec('CREATE TABLE wide2 (id INTEGER PRIMARY KEY, data)')
    const ins = t.raw.prepare('INSERT INTO wide2 (id, data) VALUES (?, ?)')
    const body = JSON.stringify({ k: 'x'.repeat(4000) })
    for (let i = 0; i < 200; i++) ins.run(i, body)
    for (const [build, p] of [[ciLike, `%x%${'q'.repeat(55)}%x%`], [csLike, `%x%${'q'.repeat(55)}%x%`], [ciLike, `x${'q'.repeat(55)}%x_x`]] as const) {
      const cond = build(sql`CAST(data AS TEXT)`, p)
      const t0 = Date.now()
      const got = await t.db.all<{ n: number }>(sql`SELECT count(*) AS n FROM wide2 WHERE ${cond}`)
      assert.equal(got[0]!.n, 0)
      assert.ok(Date.now() - t0 < 1000, `took ${Date.now() - t0} ms`)
    }
  } finally { t.close() }
})
