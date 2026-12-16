import test from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { readFileSync } from 'node:fs'
import { fx, fixture } from './fixtures/fx'
import { copiedColumns, type Catalog, type CatalogTable } from './catalog'
import { rowLiteral } from './rows'
import { d1KeyedSelect, d1RowOf } from './catchupSql'
import type { KeyedRow } from './catchupBlocks'
import { D1_VALUE_LIMIT } from '../../lib/valueSize'
import {
  DEFAULT_MAX_ROUNDS, DEFAULT_THRESHOLD, VOLATILE_TABLES, checkReport, parseCatchupArgs, runCatchup, runRound,
  type CatchupDeps, type CatchupOptions,
} from './catchupRun'

type Row = Record<string, string | null>
const CANARY = 'CANARY-SECRET-123'

const agents: CatalogTable = {
  name: 'agents', primaryKey: ['id'], foreignKeys: [], indexes: [],
  columns: ['id', 'seen'].map((name) => ({ name, udt: 'text', dataType: 'text', notNull: false, generated: false, kind: 'text' as const })),
}
const secrets: CatalogTable = {
  ...fx('integrations'),
  columns: [...fx('integrations').columns, { name: 'secret', udt: 'text', dataType: 'text', notNull: false, generated: false, kind: 'text' as const }],
}
const ref: CatalogTable = {
  name: 'ref', primaryKey: ['id'], indexes: [],
  columns: ['id', 'parent_id'].map((name) => ({ name, udt: 'text', dataType: 'text', notNull: false, generated: false, kind: 'text' as const })),
  foreignKeys: [{ columns: ['parent_id'], refTable: 'parent', refColumns: ['id'], onDelete: 'restrict' }],
}
const catalog: Catalog = { ...fixture, tables: [...fixture.tables.filter((t) => t.name !== 'nodes'), agents, secrets, ref] }

const DDL = `
CREATE TABLE "parent" ("id" TEXT PRIMARY KEY, "name" TEXT, "status" TEXT, "tags" TEXT, "active" INTEGER, "seen" TEXT, "amount" REAL, "meta" TEXT, "n" INTEGER, "big" INTEGER);
CREATE TABLE "child" ("id" TEXT PRIMARY KEY, "parent_id" TEXT NOT NULL REFERENCES "parent"("id") ON DELETE CASCADE, "n" INTEGER, UNIQUE ("parent_id","n"));
CREATE TABLE "pair" ("a" TEXT, "b" INTEGER, PRIMARY KEY ("a","b"));
CREATE TABLE "nopk" ("x" TEXT);
CREATE TABLE "ref" ("id" TEXT PRIMARY KEY, "parent_id" TEXT REFERENCES "parent"("id") ON DELETE RESTRICT);
CREATE TABLE "agents" ("id" TEXT PRIMARY KEY, "seen" TEXT);
CREATE TABLE "integrations" ("id" TEXT PRIMARY KEY, "secret" TEXT);
CREATE TABLE "addr" ("id" TEXT PRIMARY KEY, "ip" TEXT, "ended" TEXT);
CREATE UNIQUE INDEX "addr_cur" ON "addr"("ip") WHERE "ended" IS NULL;
CREATE TABLE "swp" ("id" TEXT PRIMARY KEY, "ip" TEXT UNIQUE);
`

const parentRow = (id: string, over: Row = {}): Row => ({
  id, name: 'n', status: 'open', tags: '["a"]', active: '1', seen: '2026-01-02T03:04:05.678Z',
  amount: '7.50', meta: '{"a":1}', n: '3', big: '9', ...over,
})
const childRow = (id: string, parent_id: string, n: string): Row => ({ id, parent_id, n })
const opts = (over: Partial<CatchupOptions> = {}): CatchupOptions =>
  ({ mode: 'copy', threshold: DEFAULT_THRESHOLD, maxRounds: DEFAULT_MAX_ROUNDS, allowVolatile: false, ...over })

const t = (name: string) => catalog.tables.find((x) => x.name === name)!
function seed(db: DatabaseSync, name: string, rows: Row[]) {
  const tb = t(name)
  const cols = copiedColumns(tb).map((c) => `"${c.name}"`).join(',')
  for (const r of rows) db.exec(`INSERT INTO "${name}" (${cols}) VALUES (${rowLiteral(tb, r)})`)
}
function readAll(db: DatabaseSync, tb: CatalogTable): KeyedRow[] {
  const sel = d1KeyedSelect(tb).replace('?1', '?').replace('?2', '?')
  const out: KeyedRow[] = []
  let last = 0
  for (;;) {
    const rows = db.prepare(sel).all(last, 1000) as Record<string, unknown>[]
    out.push(...rows.map((r) => d1RowOf(tb, r)))
    if (rows.length < 1000) return out
    last = Number(rows[rows.length - 1]!._r)
  }
}

interface World {
  db: DatabaseSync
  neon: Record<string, Row[]>
  logs: string[]
  applied: string[]
  deps: CatchupDeps
  onSnapshot: (n: number) => void
  failFile: (name: string) => boolean
  failOut: string
  guard: () => void
  trig: number
}

function world(neon: Record<string, Row[]>, d1: Record<string, Row[]> = {}): World {
  const db = new DatabaseSync(':memory:')
  db.exec('PRAGMA foreign_keys = ON')
  db.exec(DDL)
  for (const [n, rows] of Object.entries(d1)) seed(db, n, rows)
  let snaps = 0
  const w: World = {
    db, neon, logs: [], applied: [], onSnapshot: () => {}, failFile: () => false, failOut: 'failed', guard: () => {}, trig: 0,
    deps: {
      async snapshot() {
        w.onSnapshot(++snaps)
        return {
          async scan(tb, onRow) { for (const r of [...(w.neon[tb.name] ?? [])].reverse()) onRow({ ...r }) },
          async close() {},
        }
      },
      async readD1(tb) { return readAll(db, tb) },
      applyFile(name, sql) {
        w.applied.push(name)
        if (w.failFile(name)) return { ok: false, out: w.failOut }
        try { db.exec(`BEGIN;\n${sql}\nCOMMIT;`); return { ok: true, out: '' } } catch (e) {
          try { db.exec('ROLLBACK') } catch { /* no open transaction */ }
          return { ok: false, out: (e as Error).message }
        }
      },
      log(line) { w.logs.push(line) },
      guard() { w.guard() },
      triggers() { return w.trig },
    },
  }
  return w
}

const dump = (db: DatabaseSync, name: string) => readAll(db, t(name)).map((r) => r.pk + ' ' + r.hash).sort()
const neonKeyed = (name: string, rows: Row[]) => {
  const db = new DatabaseSync(':memory:')
  db.exec('PRAGMA foreign_keys = OFF')
  db.exec(DDL)
  seed(db, name, rows)
  return dump(db, name)
}
const sameAsNeon = (w: World, name: string) => assert.deepEqual(dump(w.db, name), neonKeyed(name, w.neon[name] ?? []), name)
const all = (w: World) => ['parent', 'child', 'ref', 'pair', 'nopk', 'agents', 'integrations'].forEach((n) => sameAsNeon(w, n))

test('a level copy plans nothing and check passes every table', async () => {
  const neon = { parent: [parentRow('p1'), parentRow('p2')], child: [childRow('c1', 'p1', '1')], pair: [{ a: 'x', b: '1' }], nopk: [{ x: 'a' }, { x: 'a' }] }
  const w = world(neon, neon)
  const code = await runCatchup(catalog, w.deps, opts({ mode: 'check' }))
  assert.equal(code, 0)
  assert.deepEqual(w.applied, [])
  assert.ok(w.logs.includes('ALL 7 TABLES PASS'))
  const r = await runRound(catalog, w.deps, opts())
  assert.equal(r.upserted + r.deleted, 0)
  assert.deepEqual(w.applied, [])
})

test('catch-up applies a changed row, a new row and a delete across a parent and its child', async () => {
  const w = world(
    { parent: [parentRow('p2'), parentRow('p3', { name: 'changed' })], child: [childRow('c1', 'p2', '1'), childRow('c2', 'p3', '1')] },
    { parent: [parentRow('p1'), parentRow('p3')], child: [childRow('c1', 'p1', '1')] },
  )
  const code = await runCatchup(catalog, w.deps, opts({ threshold: 100 }))
  assert.equal(code, 0)
  all(w)
  const rp = world(
    { parent: [parentRow('p2')], ref: [{ id: 'r1', parent_id: 'p2' }] },
    { parent: [parentRow('p1')], ref: [{ id: 'r1', parent_id: 'p1' }] },
  )
  const r = await runRound(catalog, rp.deps, opts())
  assert.deepEqual(r.failed, [])
  all(rp)
  assert.equal(readAll(w.db, t('child')).length, 2)
  assert.deepEqual(dump(w.db, 'parent').length, 2)
})

test('a parent deleted in D1 only after its children', async () => {
  const w = world({ parent: [], ref: [] }, { parent: [parentRow('p1')], ref: [{ id: 'r1', parent_id: 'p1' }] })
  const r = await runRound(catalog, w.deps, opts())
  assert.deepEqual(r.failed, [])
  const dels = w.applied.filter((n) => n.startsWith('del'))
  assert.equal(dels.length, 2)
  assert.ok(dels[0]!.includes('-ref'))
  assert.ok(dels[1]!.includes('-parent'))
  all(w)
})

test('deleting a parent whose child Neon also lacks leaves no orphan', async () => {
  const w = world({ parent: [parentRow('p2')], child: [] }, { parent: [parentRow('p1'), parentRow('p2')], child: [childRow('c1', 'p1', '1')] })
  assert.equal(await runCatchup(catalog, w.deps, opts()), 0)
  all(w)
  assert.equal(readAll(w.db, t('child')).length, 0)
})

test('composite pk table upserts and deletes by both columns', async () => {
  const w = world(
    { pair: [{ a: 'x', b: '1' }, { a: 'x', b: '2' }, { a: "q'", b: '3' }] },
    { pair: [{ a: 'x', b: '1' }, { a: 'x', b: '9' }, { a: 'y', b: '2' }] },
  )
  assert.equal(await runCatchup(catalog, w.deps, opts()), 0)
  all(w)
})

test('no-pk table is replaced as one file when it differs', async () => {
  const w = world({ nopk: [{ x: 'a' }, { x: 'a' }, { x: 'b' }] }, { nopk: [{ x: 'a' }, { x: 'z' }] })
  await runRound(catalog, w.deps, opts())
  assert.equal(w.applied.filter((n) => n.includes('nopk')).length, 1)
  all(w)
  const empty = world({ nopk: [] }, { nopk: [{ x: 'a' }] })
  await runRound(catalog, empty.deps, opts())
  all(empty)
})

test('no-pk table with equal duplicate rows across 1,000 rows converges', async () => {
  const rows = Array.from({ length: 1500 }, () => ({ x: 'same' }))
  const w = world({ nopk: rows }, { nopk: rows.slice(0, 10) })
  assert.equal(await runCatchup(catalog, w.deps, opts()), 0)
  all(w)
})

test('rows over 2 MB are left out and counted, not copied or deleted', async () => {
  const big = 'a'.repeat(D1_VALUE_LIMIT + 1)
  const w = world({ parent: [parentRow('p1'), parentRow('p2', { name: big })] })
  const r1 = await runRound(catalog, w.deps, opts())
  assert.equal(r1.leftOut.parent, 1)
  assert.deepEqual(dump(w.db, 'parent').length, 1)
  w.applied.length = 0
  const r2 = await runRound(catalog, w.deps, opts())
  assert.equal(r2.upserted + r2.deleted, 0)
  assert.deepEqual(w.applied, [])
  assert.equal(r2.leftOut.parent, 1)
  const chk = world({ parent: [parentRow('p1'), parentRow('p2', { name: big })] }, { parent: [parentRow('p1')] })
  assert.equal(await runCatchup(catalog, chk.deps, opts({ mode: 'check' })), 0)
  assert.ok(chk.logs.includes('parent left out: 1 rows over 2 MB'))
})

test('an over-2MB Neon row keeps its older D1 twin and its cascading child', async () => {
  const big = 'a'.repeat(D1_VALUE_LIMIT + 1)
  const neon = { parent: [parentRow('p1'), parentRow('p2', { name: big })], child: [childRow('c1', 'p2', '1')] }
  const w = world(neon, { parent: [parentRow('p1'), parentRow('p2')], child: [childRow('c1', 'p2', '1')] })
  const r = await runRound(catalog, w.deps, opts())
  assert.equal(r.deleted, 0)
  assert.equal(r.upserted, 0)
  assert.deepEqual(r.failed, [])
  assert.deepEqual(w.applied, [])
  assert.equal(readAll(w.db, t('parent')).length, 2)
  assert.equal(readAll(w.db, t('child')).length, 1)
  w.logs.length = 0
  assert.equal(await runCatchup(catalog, w.deps, opts({ mode: 'check' })), 0)
  assert.ok(w.logs.includes('parent left out: 1 rows over 2 MB'))
  assert.ok(w.logs.includes('parent 1 PASS'))
})

test('a changed secret is copied and never printed', async () => {
  const w = world(
    { integrations: [{ id: 'i1', secret: CANARY }, { id: 'i2', secret: `${CANARY}-2` }] },
    { integrations: [{ id: 'i1', secret: 'old' }] },
  )
  const seen: string[] = []
  const logged = w.deps.log
  w.deps.log = (l) => { seen.push(l); logged(l) }
  assert.equal(await runCatchup(catalog, w.deps, opts({ mode: 'check' })), 1)
  assert.equal(await runCatchup(catalog, w.deps, opts()), 0)
  all(w)
  // a failing file whose raw output quotes the secret
  const f = world({ integrations: [{ id: 'i1', secret: CANARY }] })
  f.failFile = (n) => n.includes('integrations')
  f.failOut = `error near '${CANARY}'`
  const code = await runCatchup(catalog, f.deps, opts())
  assert.equal(code, 1)
  // the canary also sits in an over-limit row and in rows whose render throws
  const g = world({
    integrations: [{ id: `${CANARY}-big`, secret: CANARY + 'z'.repeat(D1_VALUE_LIMIT) }, { id: 'i9', secret: CANARY + 'q'.repeat(95_000) }],
    nopk: [{ x: CANARY + 'y'.repeat(95_000) }],
  })
  const gerr: string[] = []
  const gcode = await runCatchup(catalog, g.deps, opts({ maxRounds: 4 })).catch((e: Error) => { gerr.push(e.message); return 1 })
  assert.equal(gcode, 1)
  const h = world({}, { integrations: [{ id: CANARY, secret: 'x' }] })
  h.failFile = (n) => n.includes('integrations')
  h.failOut = CANARY
  await runCatchup(catalog, h.deps, opts({ maxRounds: 4 }))
  const rr = await runRound(catalog, g.deps, opts())
  gerr.push(JSON.stringify(rr.failed), JSON.stringify(rr.leftOut))
  for (const line of [...seen, ...f.logs, ...w.logs, ...g.logs, ...h.logs, ...gerr]) assert.ok(!line.includes(CANARY), line)
  assert.ok(f.logs.some((l) => /^failed block \d+ of integrations: \w+$/.test(l)))
})

test('a failing block is reported by number and the other blocks still copy', async () => {
  const rows = Array.from({ length: 1500 }, (_, i) => parentRow(`p${String(i).padStart(5, '0')}`))
  const w = world({ parent: rows })
  w.failFile = (n) => n.includes('parent') && n.endsWith('b2.sql')
  const r = await runRound(catalog, w.deps, opts())
  assert.deepEqual(r.failed, [{ table: 'parent', block: 2, reason: 'OTHER' }])
  assert.equal(readAll(w.db, t('parent')).length, 1000)
  assert.ok(w.applied.some((n) => n.endsWith('b1.sql')))
})

test('a unique-index clash on a non-pk column fails its block, then is retried after deletes', async () => {
  const w = world(
    { parent: [parentRow('p1')], child: [childRow('c2', 'p1', '1')] },
    { parent: [parentRow('p1')], child: [childRow('c1', 'p1', '1')] },
  )
  const r1 = await runRound(catalog, w.deps, opts())
  assert.deepEqual(r1.failed, [{ table: 'child', block: 1, reason: 'UNIQUE' }])
  assert.ok(w.logs.every((l) => !l.includes('c1') && !l.includes('c2')))
  const r2 = await runRound(catalog, w.deps, opts())
  assert.deepEqual(r2.failed, [])
  all(w)
})

test('the run stops when the same block fails three rounds in a row', async () => {
  const rows = Array.from({ length: 1500 }, (_, i) => parentRow(`p${String(i).padStart(5, '0')}`))
  const w = world({ parent: rows })
  w.failFile = (n) => n.endsWith('b2.sql')
  assert.equal(await runCatchup(catalog, w.deps, opts()), 1)
  assert.equal(w.applied.filter((n) => n.endsWith('b2.sql')).length, 3)
})

test('copy rounds repeat until a round changes fewer than the threshold', async () => {
  const mk = (from: number, n: number) => Array.from({ length: n }, (_, i) => ({ a: `k${from + i}`, b: '1' }))
  const w = world({ pair: mk(0, 250) })
  w.onSnapshot = (n) => { if (n === 2) w.neon.pair = [...w.neon.pair!, ...mk(250, 40)] }
  assert.equal(await runCatchup(catalog, w.deps, opts()), 0)
  assert.ok(w.logs.some((l) => l.startsWith('round 1: 250 upserted, 0 deleted, 0 volatile, 0 failed blocks, sent ')))
  assert.ok(w.logs.some((l) => l.startsWith('round 2: 40 upserted, 0 deleted, 0 volatile, 0 failed blocks, sent ')))
  assert.ok(!w.logs.some((l) => l.startsWith('round 3')))
  assert.ok(w.logs.some((l) => l.startsWith('converged after 2 rounds. Next: npm run d1:postload -- <target>')))
  all(w)
})

test('a run stopped by a repeating failed block prints the left-out hint', async () => {
  const rows = Array.from({ length: 1500 }, (_, i) => parentRow(`p${String(i).padStart(5, '0')}`))
  const w = world({ parent: rows })
  w.failFile = (n) => n.endsWith('b2.sql')
  await runCatchup(catalog, w.deps, opts())
  assert.ok(w.logs.includes('hint: a block that fails every round may reference a row over 2 MB that is left out; see the left out lines'))
})

test('the run gives up after the maximum number of rounds', async () => {
  const w = world({ pair: [] })
  w.onSnapshot = (n) => { w.neon.pair = Array.from({ length: 200 }, (_, i) => ({ a: `r${n}-${i}`, b: '1' })) }
  assert.equal(await runCatchup(catalog, w.deps, opts({ maxRounds: 3 })), 1)
  assert.equal(w.logs.filter((l) => l.startsWith('round ')).length, 3)
})

test('volatile table changes are counted apart and do not block convergence', async () => {
  assert.deepEqual(VOLATILE_TABLES, ['agents', 'kg_outbox'])
  const beat = (s: string) => Array.from({ length: 500 }, (_, i) => ({ id: `a${i}`, seen: s }))
  const w = world({ agents: beat('t0') }, { agents: beat('t0') })
  w.onSnapshot = (n) => { w.neon.agents = beat(`t${n}`) }
  assert.equal(await runCatchup(catalog, w.deps, opts()), 0)
  assert.ok(w.logs.some((l) => l.startsWith('round 1: 500 upserted, 0 deleted, 500 volatile, 0 failed blocks, sent ')))
  all(w)
})

test('check with allow-volatile reports VOLATILE and passes; without it fails', async () => {
  const w = world({ agents: [{ id: 'a1', seen: 'new' }] }, { agents: [{ id: 'a1', seen: 'old' }] })
  assert.equal(await runCatchup(catalog, w.deps, opts({ mode: 'check', allowVolatile: true })), 0)
  assert.ok(w.logs.includes('agents 1(neon) 1(d1) VOLATILE blocks [1]'))
  assert.ok(w.logs.includes('ALL 7 TABLES PASS'))
  w.logs.length = 0
  assert.equal(await runCatchup(catalog, w.deps, opts({ mode: 'check' })), 1)
  assert.ok(w.logs.includes('agents 1(neon) 1(d1) FAIL blocks [1]'))
  assert.ok(w.logs.includes('1 OF 7 TABLES FAIL'))
  assert.deepEqual(w.applied, [])
})

test('check prints only names, counts, block numbers and PASS/FAIL', async () => {
  const w = world(
    { parent: [parentRow('p1', { name: CANARY })], pair: [{ a: CANARY, b: '1' }], nopk: [{ x: CANARY }], integrations: [{ id: 'i', secret: CANARY }] },
    { parent: [parentRow('p1')], pair: [{ a: 'zz', b: '2' }] },
  )
  assert.equal(await runCatchup(catalog, w.deps, opts({ mode: 'check' })), 1)
  const line = /^[a-z0-9_]+ \d+(\(neon\) \d+\(d1\))? (PASS|FAIL|VOLATILE)( blocks \[[\d,]+\])?$/
  const fixed = /^(triggers: \d+|ALL \d+ TABLES PASS|\d+ OF \d+ TABLES FAIL|[a-z0-9_]+ left out: \d+ rows over 2 MB)$/
  assert.ok(w.logs.length >= 7)
  for (const l of w.logs) assert.ok(line.test(l) || fixed.test(l), l)
  assert.ok(w.logs.includes('parent 1(neon) 1(d1) FAIL blocks [1]'))
  assert.ok(w.logs.includes('child 0 PASS'))
})

test('checkReport returns whether it passed', () => {
  const plan = (table: string, differing: number[]) => ({
    table, neonRows: 2, d1Rows: 2, blocks: 1, differing, upsertPks: new Set<string>(), deletes: [], upserts: 0, deleteCount: 0,
  })
  const lines: string[] = []
  assert.equal(checkReport([plan('a', []), plan('b', [3, 7])], opts({ mode: 'check' }), (l) => lines.push(l)), false)
  assert.deepEqual(lines, ['a 2 PASS', 'b 2(neon) 2(d1) FAIL blocks [3,7]', '1 OF 2 TABLES FAIL'])
})

test('a catalog with a self-referencing foreign key is refused', async () => {
  const bad: Catalog = { ...catalog, tables: [...catalog.tables, { ...agents, name: 'tree', foreignKeys: [{ columns: ['seen'], refTable: 'tree', refColumns: ['id'], onDelete: 'cascade' }] }] }
  const w = world({})
  await assert.rejects(runRound(bad, w.deps, opts()), /^Error: REFUSED: tree has a self-referencing foreign key$/)
  assert.deepEqual(w.applied, [])
})

test('parseCatchupArgs accepts the flags, rejects bad numbers, and leaves the target in rest', () => {
  const d = parseCatchupArgs(['staging'])
  assert.deepEqual(d.rest, ['staging'])
  assert.deepEqual(d.opts, { mode: 'copy', threshold: 100, maxRounds: 8, allowVolatile: false })
  const p = parseCatchupArgs(['production', '--check', '--allow-volatile', '--threshold=5', '--max-rounds=2', '--confirm-production'])
  assert.deepEqual(p.rest, ['production', '--confirm-production'])
  assert.deepEqual(p.opts, { mode: 'check', threshold: 5, maxRounds: 2, allowVolatile: true })
  assert.throws(() => parseCatchupArgs(['--threshold=0']))
  assert.throws(() => parseCatchupArgs(['--threshold=1001']))
  assert.throws(() => parseCatchupArgs(['--max-rounds=abc']))
  assert.throws(() => parseCatchupArgs(['--max-rounds=51']))
  assert.throws(() => parseCatchupArgs(['--threshold=1.5']))
})

test('d1:catchup is wired like d1:load', () => {
  const scripts = JSON.parse(readFileSync('package.json', 'utf8')).scripts as Record<string, string>
  assert.ok(scripts['d1:catchup'])
  assert.equal(scripts['d1:catchup'], scripts['d1:load'].replaceAll('load', 'catchup'))
})

test('a failed block logs only a whitelisted class of the reason', async () => {
  const w = world({ integrations: [{ id: 'i1', secret: CANARY }] })
  w.failFile = (n) => n.includes('integrations')
  w.failOut = `X [ERROR] UNIQUE constraint failed: users.email '${CANARY}'`
  const r = await runRound(catalog, w.deps, opts())
  assert.deepEqual(r.failed, [{ table: 'integrations', block: 1, reason: 'UNIQUE' }])
  assert.ok(w.logs.includes('failed block 1 of integrations: UNIQUE'))
  w.logs.length = 0
  w.failOut = `weird ${CANARY}`
  await runRound(catalog, w.deps, opts())
  assert.deepEqual(w.logs, ['failed block 1 of integrations: OTHER'])
})

test('the guard runs before the apply phase and aborts the round with nothing written', async () => {
  const w = world({ parent: [parentRow('p1')] })
  w.guard = () => { throw new Error('triggers appeared') }
  await assert.rejects(runRound(catalog, w.deps, opts()), /triggers appeared/)
  assert.deepEqual(w.applied, [])
  // a level copy has nothing to apply, so the guard is not asked
  const l = world({ parent: [parentRow('p1')] }, { parent: [parentRow('p1')] })
  l.guard = () => { throw new Error('no') }
  await runRound(catalog, l.deps, opts())
})

test('check prints the trigger count and --expect-triggers makes a mismatch fail', async () => {
  const neon = { parent: [parentRow('p1')] }
  const w = world(neon, neon)
  w.trig = 68
  assert.equal(await runCatchup(catalog, w.deps, opts({ mode: 'check' })), 0)
  assert.ok(w.logs.includes('triggers: 68'))
  assert.equal(await runCatchup(catalog, w.deps, opts({ mode: 'check', expectTriggers: 68 })), 0)
  assert.equal(await runCatchup(catalog, w.deps, opts({ mode: 'check', expectTriggers: 55 })), 1)
  assert.ok(w.logs.includes('FAIL: expected 55 triggers, found 68'))
  assert.equal(parseCatchupArgs(['staging', '--check', '--expect-triggers=68']).opts.expectTriggers, 68)
  assert.throws(() => parseCatchupArgs(['--expect-triggers=x']))
})

const textTable = (name: string, cols: string[]): CatalogTable => ({
  name, primaryKey: ['id'], foreignKeys: [], indexes: [],
  columns: cols.map((c) => ({ name: c, udt: 'text', dataType: 'text', notNull: false, generated: false, kind: 'text' as const })),
})
const addrT = textTable('addr', ['id', 'ip', 'ended'])
const swpT = textTable('swp', ['id', 'ip'])
const seedT = (db: DatabaseSync, tb: CatalogTable, rows: Row[]) => {
  const cols = copiedColumns(tb).map((c) => `"${c.name}"`).join(',')
  for (const r of rows) db.exec(`INSERT INTO "${tb.name}" (${cols}) VALUES (${rowLiteral(tb, r)})`)
}
const dumpT = (db: DatabaseSync, tb: CatalogTable) => readAll(db, tb).map((r) => r.pk + ' ' + r.hash).sort()

test('an old holder that ends and a new holder of a partial unique slot converge in one round', async () => {
  const cat: Catalog = { ...fixture, tables: [addrT] }
  // the fake scans Neon in reverse, so the new holder a1 (pk before the old holder b1) is inserted first
  const neon: Row[] = [{ id: 'b1', ip: 'X', ended: '2026-01-01T00:00:00.000Z' }, { id: 'a1', ip: 'X', ended: null }]
  const w = world({}, {})
  seedT(w.db, addrT, [{ id: 'b1', ip: 'X', ended: null }])
  w.neon = { addr: neon }
  assert.equal(await runCatchup(cat, w.deps, opts()), 0)
  assert.ok(w.logs.some((l) => l.startsWith('converged after 1 rounds')), w.logs.join('|'))
  const ref = new DatabaseSync(':memory:')
  ref.exec(DDL.replace('CREATE UNIQUE INDEX', 'CREATE INDEX'))
  seedT(ref, addrT, neon)
  assert.deepEqual(dumpT(w.db, addrT), dumpT(ref, addrT))
})

test('a swap of unique values fails by row count only, never by key', async () => {
  const cat: Catalog = { ...fixture, tables: [swpT] }
  const w = world({}, {})
  seedT(w.db, swpT, [{ id: 's1', ip: 'A-CANARY' }, { id: 's2', ip: 'B-CANARY' }])
  w.neon = { swp: [{ id: 's1', ip: 'B-CANARY' }, { id: 's2', ip: 'A-CANARY' }] }
  assert.equal(await runCatchup(cat, w.deps, opts()), 1)
  assert.ok(w.logs.includes('failed block 1 of swp: UNIQUE'))
  assert.ok(w.logs.includes('failed 2 rows in block 1 of swp: UNIQUE'))
  assert.ok(w.applied.some((n) => /-r2-b1\.sql$/.test(n)))
  for (const l of w.logs) assert.ok(!l.includes('CANARY') && !l.includes('s1'), l)
})

test('delete files hold at most 2000 keys and report their own number', async () => {
  const rows = Array.from({ length: 4500 }, (_, k) => parentRow(`p${String(k).padStart(5, '0')}`))
  const w = world({}, { parent: rows })
  w.failFile = (n) => n.endsWith('-f2.sql')
  w.failOut = 'D1_ERROR: SQLITE_TOOBIG CANARY'
  const r = await runRound(catalog, w.deps, opts())
  assert.deepEqual(w.applied.filter((n) => n.startsWith('del')).sort().map((n) => n.replace(/^del-\d+-/, '')), ['parent-f1.sql', 'parent-f2.sql', 'parent-f3.sql'])
  assert.deepEqual(r.failed, [{ table: 'parent', block: -2, reason: 'TOOBIG' }])
  assert.ok(w.logs.includes('failed delete file 2 of parent: TOOBIG'))
  assert.equal(r.appliedFiles, 3)
  assert.equal(r.failedFiles, 1)
})

test('every failure class prints only its constant', async () => {
  const cases: [string, string][] = [
    ['SQLITE_TOOBIG: statement too long', 'TOOBIG'], ['too many SQL variables', 'LIMIT'], ['exceeded something', 'LIMIT'],
    ['Network timeout', 'TIMEOUT'], ['time limit reached', 'TIMEOUT'], ['near "x": syntax error', 'SYNTAX'],
    ['no such table: t', 'NOSUCH'], ['FOREIGN KEY constraint failed', 'FOREIGN KEY'], ['unheard of', 'OTHER'],
  ]
  for (const [out, cls] of cases) {
    const w = world({ integrations: [{ id: 'i1', secret: CANARY }] })
    w.failFile = () => true
    w.failOut = `${CANARY} ${out} ${CANARY}`
    await runRound(catalog, w.deps, opts())
    assert.deepEqual(w.logs, [`failed block 1 of integrations: ${cls}`], out)
  }
})

test('the round line carries the applied and failed file counts and the duration', async () => {
  const w = world({ parent: [parentRow('p1')] })
  let clock = 0
  w.deps.now = () => (clock += 14 * 60_000)
  await runCatchup(catalog, w.deps, opts())
  assert.ok(w.logs.includes('round 1: 1 upserted, 0 deleted, 0 volatile, 0 failed blocks, sent 1 files, failed 0 files in 14m'), w.logs.join('|'))
})

test('a chain of unique values resolves row by row in the round after the bulk failure', async () => {
  const cat: Catalog = { ...fixture, tables: [swpT] }
  const w = world({}, {})
  // a1 takes the value b1 holds now; b1 (pk after a1) moves away
  seedT(w.db, swpT, [{ id: 'a1', ip: 'Y' }, { id: 'b1', ip: 'X' }])
  w.neon = { swp: [{ id: 'a1', ip: 'X' }, { id: 'b1', ip: 'Z' }] }
  assert.equal(await runCatchup(cat, w.deps, opts()), 0)
  const ref = new DatabaseSync(':memory:')
  ref.exec(DDL)
  seedT(ref, swpT, w.neon.swp!)
  assert.deepEqual(dumpT(w.db, swpT), dumpT(ref, swpT))
  assert.ok(w.logs.some((l) => l.startsWith('converged after 2 rounds')), w.logs.join('|'))
  assert.ok(w.logs.includes('failed block 1 of swp: UNIQUE'))
})

test('the stop line names a UNIQUE class and skips the 2 MB hint; progress resets the streak', async () => {
  const cat: Catalog = { ...fixture, tables: [swpT] }
  const w = world({}, {})
  seedT(w.db, swpT, [{ id: 's1', ip: 'A' }, { id: 's2', ip: 'B' }])
  w.neon = { swp: [{ id: 's1', ip: 'B' }, { id: 's2', ip: 'A' }] }
  assert.equal(await runCatchup(cat, w.deps, opts()), 1)
  assert.ok(w.logs.includes('stopped: swp block 1 failed in 3 rounds in a row: UNIQUE'), w.logs.join('|'))
  assert.ok(!w.logs.some((l) => l.startsWith('hint:')))
})

test('every D1 read happens before the Neon snapshot opens, and the snapshot closes before the first write', async () => {
  const w = world(
    { parent: [parentRow('p1', { name: 'new' })], child: [childRow('c1', 'p1', '1')] },
    { parent: [parentRow('p1')], child: [childRow('c0', 'p1', '2')] },
  )
  const events: string[] = []
  const d = w.deps
  const { readD1, snapshot, applyFile } = d
  d.readD1 = async (tb) => { events.push('read'); return readD1(tb) }
  d.snapshot = async () => {
    events.push('open')
    const sn = await snapshot()
    return { scan: (tb, f) => sn.scan(tb, f), close: async () => { events.push('close'); await sn.close() } }
  }
  d.applyFile = (n, q) => { events.push('apply'); return applyFile(n, q) }
  await runRound(catalog, d, opts())
  const open = events.indexOf('open')
  assert.ok(open > 0)
  assert.equal(events.slice(0, open).filter((e) => e === 'read').length, catalog.tables.length)
  assert.ok(!events.slice(open).includes('read'))
  assert.ok(events.indexOf('close') < events.indexOf('apply'))
})
