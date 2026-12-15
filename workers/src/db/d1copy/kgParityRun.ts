// The logic of `npm run d1:kgparity` (scripts/d1/kgParity.ts): for every graph SOURCES table, up to 200 rows present in both
// databases go through the same extractor and safeDelta, once from the Neon row (the frozen Postgres SQL, read inside the Day 0
// read-only snapshot) and once from the D1 row (the ported SQL, decoded to the Neon driver's JS types). Nodes and edges are
// compared both ways. Nothing is printed or written but counts, node TYPES and field NAMES: never a value, key, title or id
// (the JSON report holds a keyed short hash of each id: a random HMAC key per run, never stored). Every wrangler call is an argv array through deps.run; the only
// database-derived text inlined into D1 SQL is an id that passed the UUID check.
import { createHmac, randomBytes } from 'node:crypto'
import { decodeRow, type Decode } from '../d1Sql'
import { safeDelta, type GraphDelta, type KgEdge, type KgNode, type Row } from '../../kg/extract'
import { renderStatement } from './sqlRender'
import { parseD1Json } from './wrangler'

export interface ParitySource { prefix: string; pk: string; sql: string; decode: Decode<Row>; extract: (r: Row) => GraphDelta }
export interface ParityDeps {
  neon: { query(text: string, params?: unknown[]): Promise<{ rows: Row[] }> }
  run(args: string[]): { ok: boolean; out: string; raw: string }
  d1Name: string
  /** The current SOURCES (decode, extract) and the frozen Postgres SQL, by table. */
  sources: Record<string, ParitySource>
  pg: Record<string, { pk: string; sql: string }>
  log(line: string): void
}

export const MAX_IDS = 200
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

/** Where each SOURCES entry's ids live. Static names only (never database text). A few entries read another table or a grouped key. */
const LIST: Record<string, { table: string; pk: string; distinct?: boolean }> = {
  asset_identification: { table: 'assets', pk: 'asset_id' },
  discovery_sensors: { table: 'discovery_sensors', pk: 'tenant_id', distinct: true },
}
const idSource = (name: string, pk: string) => LIST[name] ?? { table: name, pk }

/** Postgres jsonb stores object keys sorted by length, then bytes; D1 keeps the written order. Sorted copy, deep; Dates and arrays' order are kept. */
export function jsonbKeyOrder(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(jsonbKeyOrder)
  if (v && typeof v === 'object' && !(v instanceof Date)) {
    const keys = Object.keys(v).sort((a, b) => a.length - b.length || Buffer.compare(Buffer.from(a), Buffer.from(b)))
    return Object.fromEntries(keys.map(k => [k, jsonbKeyOrder((v as Record<string, unknown>)[k])]))
  }
  return v
}

/** The same value with every object's keys sorted, so two values that differ only by key order serialise alike. */
const canonical = (v: unknown): string => JSON.stringify(jsonbKeyOrder(v))
const plain = (v: unknown): string => JSON.stringify(v) ?? 'undefined'

export interface NodeDiff {
  /** A node type (a constant of the extractors), or 'edge' for edge differences. */
  nodeType: string
  kind: 'missing_in_d1' | 'extra_in_d1' | 'changed'
  /** Field names only: node fields, props.<name> (name checked against a safe pattern), or edges. */
  fields: string[]
  /** True when only the order of object keys differs (see jsonbKeyOrder). */
  orderOnly: boolean
}

const NODE_FIELDS = ['tenantId', 'visibility', 'roleGroup', 'type', 'title', 'body', 'sourceRef'] as const
const SAFE_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,39}$/
const propName = (k: string) => `props.${SAFE_NAME.test(k) ? k : '<other>'}`

function nodeFields(a: KgNode, b: KgNode): string[] {
  const out: string[] = NODE_FIELDS.filter(f => (a[f] ?? null) !== (b[f] ?? null))
  const pa = a.props ?? {}, pb = b.props ?? {}
  const names = [...new Set([...Object.keys(pa), ...Object.keys(pb)])]
  for (const k of names) if (plain(pa[k]) !== plain(pb[k])) out.push(propName(k))
  // Same names and values, different order of the top-level keys.
  if (!out.some(f => f.startsWith('props.')) && plain(Object.keys(pa)) !== plain(Object.keys(pb))) out.push('props.<key order>')
  return [...new Set(out)]
}

const edgeId = (e: KgEdge) => JSON.stringify([e.from, e.to, e.relation, e.tenantId])

/** Both ways: nodes by key, edges as sets. */
export function compareDeltas(neon: GraphDelta, d1: GraphDelta): NodeDiff[] {
  const diffs: NodeDiff[] = []
  const nb = new Map(d1.nodes.map(n => [n.key, n]))
  const na = new Map(neon.nodes.map(n => [n.key, n]))
  for (const [key, a] of na) {
    const b = nb.get(key)
    if (!b) { diffs.push({ nodeType: a.type, kind: 'missing_in_d1', fields: ['node'], orderOnly: false }); continue }
    const fields = nodeFields(a, b)
    if (fields.length) diffs.push({ nodeType: a.type, kind: 'changed', fields, orderOnly: canonical(a) === canonical(b) })
  }
  for (const [key, b] of nb) if (!na.has(key)) diffs.push({ nodeType: b.type, kind: 'extra_in_d1', fields: ['node'], orderOnly: false })
  const ea = new Set(neon.edges.map(edgeId)), eb = new Set(d1.edges.map(edgeId))
  const lost = [...ea].filter(e => !eb.has(e)).length
  const extra = [...eb].filter(e => !ea.has(e)).length
  if (lost) diffs.push({ nodeType: 'edge', kind: 'missing_in_d1', fields: ['edges'], orderOnly: false })
  if (extra) diffs.push({ nodeType: 'edge', kind: 'extra_in_d1', fields: ['edges'], orderOnly: false })
  return diffs
}

export interface TableResult {
  table: string
  compared: number
  equal: number
  differing: number
  /** Differing rows whose every difference is key order only. */
  orderOnly: number
  /** D1 ids listed (before the UUID check and the Neon intersection). */
  listed: number
  rejectedIds: number
  /** Neon has rows in this table although D1 listed none. */
  neonHasRows: boolean
  /** Rows only one database had (not compared). */
  notInBoth: number
  diffs: Array<{ idHash: string; extractError?: 'neon' | 'd1'; rowMissing?: 'neon' | 'd1'; items: NodeDiff[] }>
}
export interface ParityReport { tables: TableResult[]; compared: number; equal: number; differing: number; orderOnly: number; failures: string[]; warnings: string[]; pass: boolean }

/** A table must compare at least this share of the ids D1 listed, or the run says it measured too little to pass. */
export const MIN_COMPARED_SHARE = 0.5

class Refuse extends Error {}

export async function runKgParity(deps: ParityDeps): Promise<ParityReport> {
  const hmacKey = randomBytes(16)
  const idHash = (table: string, id: string) => createHmac('sha256', hmacKey).update(`${table}:${id}`).digest('hex').slice(0, 12)
  const wrangler = (args: string[], what: string): string => {
    const r = deps.run(args)
    if (!r.ok) throw new Refuse(`${what} failed`)
    return r.raw
  }
  /** `sql` has no parameters or only UUID-checked ids rendered into it by renderStatement. */
  const d1Rows = (sql: string, what: string): Row[] => {
    const rows = parseD1Json(wrangler(['d1', 'execute', deps.d1Name, '--remote', '--json', '--command', sql], what))
    if (!rows) throw new Refuse(`${what} returned no rows object`)
    return rows
  }

  const tables: TableResult[] = []
  for (const [name, src] of Object.entries(deps.sources)) {
    const pg = deps.pg[name]
    if (!pg) throw new Refuse(`no frozen Postgres SQL for ${name}`)
    const { table, pk, distinct } = idSource(name, src.pk)
    const res: TableResult = { table: name, compared: 0, equal: 0, differing: 0, orderOnly: 0, listed: 0, rejectedIds: 0, neonHasRows: false, notInBoth: 0, diffs: [] }
    // 1. D1's first ids in primary-key order, UUID-checked; 2. the ones Neon also has.
    const listed = d1Rows(`SELECT ${distinct ? 'DISTINCT ' : ''}${pk} AS id FROM ${table} WHERE ${pk} IS NOT NULL ORDER BY ${pk} LIMIT ${MAX_IDS}`, `D1 id list (${name})`)
    res.listed = listed.length
    if (listed.length === 0) {
      res.neonHasRows = (await deps.neon.query(`SELECT 1 AS present FROM ${table} WHERE ${pk} IS NOT NULL LIMIT 1`)).rows.length > 0
    }
    const d1Ids = listed.map(r => String(r.id)).filter(id => UUID.test(id))
    res.rejectedIds = listed.length - d1Ids.length
    const have = d1Ids.length
      ? new Set((await deps.neon.query(`SELECT ${pk}::text AS id FROM ${table} WHERE ${pk} = ANY($1::uuid[])`, [d1Ids])).rows.map(r => String(r.id)))
      : new Set<string>()
    const ids = d1Ids.filter(id => have.has(id))
    res.notInBoth = d1Ids.length - ids.length
    if (ids.length) {
      const neonRows = (await deps.neon.query(pg.sql, [ids])).rows
      const d1Raw = d1Rows(renderStatement({ text: src.sql, params: [ids] }), `D1 read (${name})`)
      const byId = (rows: Row[], key: string) => new Map(rows.map(r => [String(r[key]).toLowerCase(), r]))
      const nMap = byId(neonRows, src.pk)
      const dMap = byId(d1Raw.map(r => decodeRow<Row>(r, src.decode)), src.pk)
      const delta = (row: Row | undefined): GraphDelta | 'error' => {
        if (!row) return { nodes: [], edges: [] }
        try { const { nodes, edges } = safeDelta(src.extract(row)); return { nodes, edges } } catch { return 'error' }
      }
      for (const id of ids) {
        const nRow = nMap.get(id), dRow = dMap.get(id)
        res.compared++
        const a = delta(nRow), b = delta(dRow)
        const entry = { idHash: idHash(name, id) }
        if (a === 'error' || b === 'error') {
          res.differing++
          res.diffs.push({ ...entry, extractError: a === 'error' ? 'neon' : 'd1', items: [] })
          continue
        }
        const items = compareDeltas(a, b)
        if (!nRow !== !dRow && items.length === 0) items.push({ nodeType: 'row', kind: nRow ? 'missing_in_d1' : 'extra_in_d1', fields: ['row'], orderOnly: false })
        if (items.length === 0) { res.equal++; continue }
        // Is the whole difference jsonb's key order? Re-extract from the D1 row with every object's keys sorted as Neon does.
        const sorted = dRow ? delta(jsonbKeyOrder(dRow) as Row) : b
        if (sorted !== 'error' && compareDeltas(a, sorted).length === 0) for (const i of items) i.orderOnly = true
        res.differing++
        if (items.every(i => i.orderOnly)) res.orderOnly++
        res.diffs.push({ ...entry, ...(!nRow !== !dRow ? { rowMissing: nRow ? 'd1' as const : 'neon' as const } : {}), items })
      }
    }
    tables.push(res)
    deps.log(`${name}: compared ${res.compared}, equal ${res.equal}, differing ${res.differing} (key order only ${res.orderOnly})` +
      `${res.notInBoth ? `, ${res.notInBoth} id(s) not in both` : ''}${res.rejectedIds ? `, ${res.rejectedIds} non-UUID id(s) refused` : ''}`)
    // Types and field names only, grouped.
    const groups = new Map<string, number>()
    for (const d of res.diffs) {
      if (d.extractError) groups.set(`extract failed on the ${d.extractError} row`, (groups.get(`extract failed on the ${d.extractError} row`) ?? 0) + 1)
      for (const i of d.items) {
        const k = `${i.nodeType} ${i.kind} [${i.fields.join(', ')}]${i.orderOnly ? ' (key order only)' : ''}`
        groups.set(k, (groups.get(k) ?? 0) + 1)
      }
    }
    for (const [k, n] of groups) deps.log(`    ${n} x ${k}`)
  }
  const sum = (f: (t: TableResult) => number) => tables.reduce((s, t) => s + f(t), 0)
  const report: ParityReport = {
    tables, compared: sum(t => t.compared), equal: sum(t => t.equal), differing: sum(t => t.differing), orderOnly: sum(t => t.orderOnly),
    failures: [], warnings: [], pass: false,
  }
  // A comparison that measured nothing, or too little, cannot pass: empty D1, disjoint ids and refused ids all read as "0 differing".
  if (report.compared === 0) report.failures.push('no row was compared in any table')
  for (const t of tables) {
    if (t.rejectedIds > 0) report.failures.push(`${t.table}: ${t.rejectedIds} non-UUID id(s) refused`)
    if (t.listed === 0 && t.neonHasRows) report.failures.push(`${t.table}: D1 has no rows but Neon has some`)
    else if (t.listed === 0) report.warnings.push(`${t.table}: empty in both databases, nothing compared`)
    else if (t.compared === 0) report.failures.push(`${t.table}: D1 lists ${t.listed} id(s) but none was compared`)
    else if (t.compared < Math.ceil(t.listed * MIN_COMPARED_SHARE)) report.failures.push(`${t.table}: only ${t.compared} of ${t.listed} listed id(s) compared (the threshold is ${MIN_COMPARED_SHARE * 100}%)`)
    else if (t.notInBoth > 0) report.warnings.push(`${t.table}: ${t.notInBoth} of ${t.listed} listed id(s) not in both databases`)
  }
  if (report.differing > 0) report.failures.push(`${report.differing} differing row(s)`)
  report.pass = report.failures.length === 0
  deps.log(`kg-parity: ${report.compared} row(s) compared, ${report.equal} equal, ${report.differing} differing (${report.orderOnly} of them key order only)`)
  deps.log(`rule: FAIL on any differing row, on nothing compared, on a refused id, on a table that compares under ${MIN_COMPARED_SHARE * 100}% of the ids D1 lists or has no D1 rows while Neon has some`)
  for (const w of report.warnings) deps.log(`WARN: ${w}`)
  for (const f of report.failures) deps.log(`FAIL: ${f}`)
  if (report.orderOnly > 0) deps.log('Some differences are ONLY the order of jsonb object keys (Neon sorts them by length then bytes, D1 keeps the written order): the owner decides on a key-sorting decode.')
  if (report.differing > 0) deps.log('Accepting a difference (the ledger) is done by hand: this tool has no ledger input.')
  deps.log(report.pass ? 'PASS' : 'FAIL')
  return report
}

/** Runs the compare; a refused step is reported as FAIL with its message (no values) and no report. */
export async function runKgParitySafe(deps: ParityDeps): Promise<ParityReport | null> {
  try { return await runKgParity(deps) } catch (e) {
    deps.log(`FAIL: ${e instanceof Refuse ? e.message : 'unexpected error'}`)
    return null
  }
}
