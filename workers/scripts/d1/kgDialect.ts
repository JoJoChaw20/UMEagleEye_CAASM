// Dialect check on D1's own SQLite (local Miniflare, in memory: no network, no Cloudflare account, no remote D1).
// Applies drizzle-d1/*.sql and scripts/d1/postload.sql, then runs each statement shape the graph port relies on and
// prints PASS/FAIL per check. A FAIL names a shape the port may not use. Run: npm run d1:dialect
import { readFileSync, readdirSync } from 'node:fs'
import { createRequire } from 'node:module'
import path from 'node:path'

process.env.WRANGLER_WRITE_LOGS = 'false'
const root = process.cwd()
const require = createRequire(path.join(root, 'package.json'))
const { Miniflare } = require('miniflare')

type Check = { name: string; run: (db: D1Database) => Promise<string | void> }

function setupSql(): string[] {
  const migrations = readdirSync(path.join(root, 'drizzle-d1')).filter((f) => f.endsWith('.sql')).sort()
    .flatMap((f) => readFileSync(path.join(root, 'drizzle-d1', f), 'utf8').split('--> statement-breakpoint'))
    .map((s) => s.trim()).filter(Boolean)
  const post: string[] = []
  let cur: string[] = []
  for (const line of readFileSync(path.join(root, 'scripts', 'd1', 'postload.sql'), 'utf8').split('\n')) {
    if (!cur.length && (!line.trim() || line.trim().startsWith('--'))) continue
    cur.push(line)
    const trigger = /^\s*CREATE\s+TRIGGER/i.test(cur[0]!)
    if ((trigger && /^\s*END;\s*$/.test(line)) || (!trigger && /;\s*$/.test(line))) { post.push(cur.join('\n')); cur = [] }
  }
  return [...migrations, ...post]
}

const all = async (db: D1Database, sql: string, ...p: unknown[]) => (await db.prepare(sql).bind(...p).all<Record<string, unknown>>()).results
const same = (got: unknown, want: unknown) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) throw new Error(`got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`)
}
const node = (db: D1Database, key: string, title: string, body = '', props = '{}') =>
  db.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, body, props) VALUES (?1, 'platform', 'asset', ?2, ?3, ?4)`).bind(key, title, body, props).run()

const checks: Check[] = [
  { name: '?1 reuse', run: async (db) => {
    same((await all(db, `SELECT ?1 AS a, ?1 AS b, ?2 AS c`, 'x', 'y'))[0], { a: 'x', b: 'x', c: 'y' })
  } },
  { name: 'UPDATE ... WHERE rowid IN (SELECT ... LIMIT ?1) RETURNING', run: async (db) => {
    await node(db, 'u1', 't'); await node(db, 'u2', 't'); await node(db, 'u3', 't')
    const r = await all(db, `UPDATE kg_nodes SET body = 'done' WHERE rowid IN (SELECT rowid FROM kg_nodes WHERE key LIKE 'u%' ORDER BY key LIMIT ?1) RETURNING key`, 2)
    same(r.map((x) => x.key).sort(), ['u1', 'u2'])
  } },
  { name: 'WITH v AS MATERIALIZED ... DELETE', run: async (db) => {
    await node(db, 'd1k', 't'); await node(db, 'd2k', 't')
    await db.prepare(`WITH v AS MATERIALIZED (SELECT value AS key FROM json_each(?1)) DELETE FROM kg_nodes WHERE rowid IN (SELECT n.rowid FROM kg_nodes n JOIN v ON v.key = n.key)`).bind('["d1k"]').run()
    same((await all(db, `SELECT key FROM kg_nodes WHERE key IN ('d1k','d2k')`)).map((x) => x.key), ['d2k'])
  } },
  { name: 'INSERT ... SELECT ... FROM json_each(?1) j WHERE true ON CONFLICT DO UPDATE', run: async (db) => {
    const sql = `INSERT INTO kg_nodes (key, visibility, type, title) SELECT json_extract(j.value,'$.k'), 'platform', 'asset', json_extract(j.value,'$.t') FROM json_each(?1) j WHERE true ON CONFLICT (key) DO UPDATE SET title = excluded.title`
    await db.prepare(sql).bind('[{"k":"i1","t":"a"}]').run()
    await db.prepare(sql).bind('[{"k":"i1","t":"b"}]').run()
    same((await all(db, `SELECT title FROM kg_nodes WHERE key = 'i1'`)).map((x) => x.title), ['b'])
  } },
  { name: `kg_nodes_fts MATCH '"a" OR "b"' with bm25 order`, run: async (db) => {
    await node(db, 'f1', 'alpha bravo bravo'); await node(db, 'f2', 'alpha'); await node(db, 'f3', 'zulu')
    const r = await all(db, `SELECT n.key FROM kg_nodes_fts f JOIN kg_nodes n ON n.rowid = f.rowid WHERE kg_nodes_fts MATCH ?1 ORDER BY bm25(kg_nodes_fts), n.key`, '"alpha" OR "bravo"')
    const keys = r.map((x) => x.key as string)
    if (keys.length !== 2 || keys.includes('f3')) throw new Error(`got ${JSON.stringify(keys)}`)
    return `order ${keys.join(',')}`
  } },
  { name: '->> returns 1 for JSON true', run: async (db) => {
    same((await all(db, `SELECT '{"a":true}' ->> 'a' AS v, json_type('{"a":true}','$.a') AS t`))[0], { v: 1, t: 'true' })
  } },
  { name: 'NULLS LAST', run: async (db) => {
    same((await all(db, `SELECT v FROM (SELECT 1 AS v UNION ALL SELECT NULL UNION ALL SELECT 0) ORDER BY v DESC NULLS LAST`)).map((x) => x.v), [1, 0, null])
  } },
  { name: 'json_group_array(x ORDER BY y)', run: async (db) => {
    const r = await all(db, `SELECT json_group_array(x ORDER BY y DESC) AS a FROM (SELECT 'p' AS x, 1 AS y UNION ALL SELECT 'q', 2 UNION ALL SELECT 'r', 3)`)
    return `result ${String(r[0]!.a)}`
  } },
  // D1 denies sqlite_version() ("not authorized to use function"); that is the answer, and an aggregate ORDER BY that
  // passes above means SQLite is 3.44 or newer.
  { name: 'sqlite_version()', run: async (db) => {
    try { return `sqlite ${String((await all(db, `SELECT sqlite_version() AS v`))[0]!.v)}` } catch (e) {
      if (/not authorized/i.test(String((e as Error).message))) return 'not exposed on D1 (not authorized to use function)'
      throw e
    }
  } },
]

async function main() {
  const setup = setupSql()
  const mf = new Miniflare({ modules: true, script: 'export default { fetch() { return new Response("") } }', d1Databases: { DB: 'kg-dialect' }, d1Persist: false })
  let failed = 0
  try {
    const db = await mf.getD1Database('DB') as unknown as D1Database
    for (const s of setup) await db.prepare(s).run()
    for (const c of checks) {
      try {
        const note = await c.run(db)
        console.log(`PASS ${c.name}${note ? `: ${note}` : ''}`)
      } catch (e) {
        failed++
        console.log(`FAIL ${c.name}: ${String((e as Error).message ?? e).slice(0, 200)}`)
      }
    }
  } finally {
    await mf.dispose()
  }
  console.log(failed ? `${failed} check(s) FAILED` : 'all checks passed')
}

main().catch((e) => { console.error(String(e?.message ?? e).slice(0, 300)); process.exit(1) })
