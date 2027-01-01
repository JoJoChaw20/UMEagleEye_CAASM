/**
 * kg/store.ts — reads and writes of the graph tables, and embeddings. Raw SQL through one
 * query function: vector and tsvector columns are not in the Drizzle schema.
 */
import type { Env } from '../types'
import { wellFormed, type KgEdge, type KgNode, type Row } from './extract'
import { timedBinding } from '../db/client'
import { decodeRow, jsonChunks, type Decode } from '../db/d1Sql'

export interface KgStats { statements: number; rowsRead: number; rowsWritten: number }
export interface Stmt { text: string; params?: unknown[]; decode?: Decode<Row> }
/** One query, plus an optional way to send many as one atomic batch. Any wrapper of a Q must forward `decode` and `batch`. */
export type Q = ((text: string, params?: unknown[], decode?: Decode<Row>) => Promise<Row[]>) & { batch?: (stmts: Stmt[]) => Promise<Row[][]>; stats?: KgStats }

/** Decode for every read of kg_nodes rows: the JS types the Neon driver gave (jsonb -> object, timestamptz -> Date). */
export const NODE_DECODE: Decode<Row> = { props: 'json', updated_at: 'date' }

/** A parameter as D1 takes it: arrays and objects as JSON text, booleans as 1/0, undefined as NULL; a Date is refused. */
export function kgBind(v: unknown): string | number | null {
  if (v === undefined || v === null) return null
  if (v instanceof Date) throw new Error('kgQuery: Date parameter; pass toISOString()')
  if (typeof v === 'boolean') return v ? 1 : 0
  if (typeof v === 'object') return JSON.stringify(v)
  return v as string | number
}

interface D1Result { results?: Row[]; meta?: { rows_read?: number; rows_written?: number } }

export function kgQuery(env: { DB: D1Database }): Q {
  const db = timedBinding(env.DB)
  const stats: KgStats = { statements: 0, rowsRead: 0, rowsWritten: 0 }
  const count = (r: D1Result) => {
    stats.statements++
    stats.rowsRead += r.meta?.rows_read ?? 0
    stats.rowsWritten += r.meta?.rows_written ?? 0
  }
  const prep = (text: string, params: unknown[] | undefined) => db.prepare(text).bind(...(params ?? []).map(kgBind))
  const q: Q = async (text, params = [], decode) => {
    const r = await prep(text, params).all() as D1Result
    count(r)
    return (r.results ?? []).map((row) => decodeRow<Row>(row, decode))
  }
  q.stats = stats
  q.batch = async (stmts) => {
    if (stmts.length === 0) return []
    // The statements count even when the batch fails: D1 charges each one toward the invocation's 1000.
    try {
      const res = await db.batch(stmts.map((s) => prep(s.text, s.params))) as D1Result[]
      res.forEach(count)
      return res.map((r, i) => (r.results ?? []).map((row) => decodeRow<Row>(row, stmts[i]!.decode)))
    } catch (err) {
      stats.statements += stmts.length
      throw err
    }
  }
  return q
}

/**
 * Runs the statements as one atomic batch when the query function has one, else one after another. Every statement still
 * counts toward the invocation's 1000 D1 queries.
 */
export async function runBatch(q: Q, stmts: Stmt[]): Promise<Row[][]> {
  if (stmts.length === 0) return []
  if (q.batch) return q.batch(stmts)
  const out: Row[][] = []
  for (const s of stmts) out.push(await q(s.text, s.params ?? [], s.decode))
  return out
}

const EMBED_MODEL = '@cf/baai/bge-base-en-v1.5'
const EMBED_BATCH = 96
const EMBED_CHARS = 1500

/** Bulk rows (software, packages, addresses) are found by keyword; embedding them adds cost, not recall. */
export const EMBEDDED_TYPES = ['asset', 'event', 'advisory', 'problem', 'status', 'posture', 'agent', 'scan', 'cve', 'ti_event', 'fix_check',
  'doc', 'page', 'route', 'table', 'file', 'chunk', 'technique', 'cwe']

/** Vectors for the texts, or null for the whole batch when the service fails. */
export async function embed(env: Env, texts: string[]): Promise<number[][] | null> {
  if (!env.AI || texts.length === 0) return null
  try {
    const res = await (env.AI as unknown as { run: (m: string, i: unknown) => Promise<{ data?: number[][] }> })
      .run(EMBED_MODEL, { text: texts.map(t => t.slice(0, EMBED_CHARS)) })
    return res.data && res.data.length === texts.length ? res.data : null
  } catch (err) {
    console.error('[kg] embedding failed:', err instanceof Error ? err.message : err)
    return null
  }
}

const embedText = (n: { title: string; body: string }) => `${n.title}\n${n.body}`
/** A vector as the JSON text kg_nodes.embedding holds: float32 precision (8 significant digits), about 8 KB. */
export const vectorText = (v: number[]): string => JSON.stringify(v.map(x => +x.toPrecision(8)))

function lastByKey<T>(items: T[], keyOf: (t: T) => string): T[] {
  return [...new Map(items.map(i => [keyOf(i), i])).values()]
}

/** Row locks last the whole transaction, so every writer takes shared keys in this one order and cannot deadlock. */
function inKeyOrder<T>(items: T[], keyOf: (t: T) => string): T[] {
  return [...items].sort((a, b) => { const x = keyOf(a), y = keyOf(b); return x < y ? -1 : x > y ? 1 : 0 })
}

/** Vectors for the nodes whose text changed. One read plus the AI calls; a failure leaves them out. */
export async function embedChanged(q: Q, env: Env, nodes: KgNode[]): Promise<Map<string, string>> {
  const vectors = new Map<string, string>()
  const toEmbed = lastByKey(nodes, n => n.key).filter(n => EMBEDDED_TYPES.includes(n.type))
  if (toEmbed.length === 0) return vectors
  const known = await q(`SELECT key, title, body FROM kg_nodes WHERE key IN (SELECT value FROM json_each(?1)) AND embedding IS NOT NULL`, [toEmbed.map(n => n.key)])
  const same = new Map(known.map(k => [k.key as string, embedText(k as { title: string; body: string })]))
  const changed = toEmbed.filter(n => same.get(n.key) !== embedText(n))
  for (let i = 0; i < changed.length; i += EMBED_BATCH) {
    const part = changed.slice(i, i + EMBED_BATCH)
    const out = await embed(env, part.map(embedText))
    if (!out) break
    part.forEach((n, j) => { const v = out[j]; if (v) vectors.set(n.key, vectorText(v)) })
  }
  return vectors
}

// A lone surrogate would reach D1 as invalid text: every string is made well-formed.
const wellFormedJson = (_k: string, v: unknown) => (typeof v === 'string' ? wellFormed(v) : v)

const NODE_FIELDS = ['key', 'tenant_id', 'visibility', 'role_group', 'type', 'title', 'body', 'props', 'source_ref', 'embedding']
const jsonField = (f: string) => `json_extract(j.value, '$.${f}')`

/**
 * The writes for these nodes: one statement per chunk of rows (jsonChunks: 400 KB, 500 rows). Text that did not change
 * keeps its embedding. `props` travels as already stringified JSON, so it lands unchanged in the JSON column.
 */
export function nodesStatements(input: KgNode[], vectors: Map<string, string>): Stmt[] {
  const nodes = inKeyOrder(lastByKey(input, n => n.key), n => n.key)
  const wf = (s: string | null | undefined) => (s == null ? null : wellFormed(s))
  const rows = nodes.map(n => ({
    key: wf(n.key), tenant_id: wf(n.tenantId), visibility: wf(n.visibility), role_group: wf(n.roleGroup), type: wf(n.type),
    title: wellFormed(n.title.replace(/\u0000/g, '')), body: wellFormed(n.body.replace(/\u0000/g, '')), props: JSON.stringify(n.props, wellFormedJson),
    source_ref: wf(n.sourceRef), embedding: vectors.get(n.key) ?? null,
  }))
  const text = `
    INSERT INTO kg_nodes (${NODE_FIELDS.join(', ')}, updated_at)
    SELECT ${NODE_FIELDS.map(jsonField).join(', ')}, strftime('%Y-%m-%dT%H:%M:%fZ','now')
    FROM json_each(?1) j WHERE true
    ON CONFLICT(key) DO UPDATE SET
      tenant_id = excluded.tenant_id, visibility = excluded.visibility, role_group = excluded.role_group, type = excluded.type,
      embedding = COALESCE(excluded.embedding, CASE WHEN kg_nodes.title = excluded.title AND kg_nodes.body = excluded.body THEN kg_nodes.embedding END),
      title = excluded.title, body = excluded.body, props = excluded.props, source_ref = excluded.source_ref, updated_at = excluded.updated_at`
  return jsonChunks(rows, 400_000, 500).map(json => ({ text, params: [json] }))
}

/** Writes nodes. An embedding failure still stores the node. */
export async function upsertNodes(q: Q, env: Env, input: KgNode[]): Promise<void> {
  const nodes = lastByKey(input, n => n.key)
  if (nodes.length === 0) return
  await runBatch(q, nodesStatements(nodes, await embedChanged(q, env, nodes)))
}

const EDGE_PARAM_BYTES = 400_000

/**
 * The statements that replace the outgoing edges of the given owner nodes, by difference: the owners' edges that are not in
 * the new set are deleted (an edge matches on from, to, relation and tenant), then the new set is inserted with
 * ON CONFLICT DO NOTHING. The end state is that of delete-then-insert; an unchanged set writes no row. Owners are packed
 * into groups so one JSON parameter holds a whole group's new edges. An owner whose edges alone exceed the limit is
 * deleted whole and re-inserted. An edge whose `from` is no owner is insert-only.
 */
export function edgesStatements(ownerKeys: string[], input: KgEdge[]): Stmt[] {
  const edgeKey = (e: KgEdge) => `${e.from}|${e.to}|${e.relation}`
  const edges = inKeyOrder(lastByKey(input, edgeKey), edgeKey)
  const rowOf = (e: KgEdge) => ({ from_key: e.from, to_key: e.to, relation: e.relation, tenant_id: e.tenantId })
  const owners = [...new Set(ownerKeys)].sort()
  const byOwner = new Map<string, string[]>(owners.map(o => [o, []]))
  for (const e of edges) byOwner.get(e.from)?.push(JSON.stringify(rowOf(e)))

  const groups: Array<{ owners: string[]; rows: string[] }> = []
  const whole: string[] = []
  let cur = { owners: [] as string[], rows: [] as string[] }
  let bytes = 2
  for (const o of owners) {
    const rows = byOwner.get(o)!
    const size = rows.reduce((n, r) => n + r.length + 1, 0)
    if (size > EDGE_PARAM_BYTES) { whole.push(o); continue }
    if (cur.owners.length && bytes + size > EDGE_PARAM_BYTES) { groups.push(cur); cur = { owners: [], rows: [] }; bytes = 2 }
    cur.owners.push(o)
    cur.rows.push(...rows)
    bytes += size
  }
  if (cur.owners.length) groups.push(cur)

  const out: Stmt[] = []
  if (whole.length) out.push({ text: `DELETE FROM kg_edges WHERE from_key IN (SELECT value FROM json_each(?1))`, params: [whole] })
  for (const g of groups) {
    out.push({
      text: `
    DELETE FROM kg_edges WHERE from_key IN (SELECT value FROM json_each(?1))
      AND (from_key, to_key, relation, ifnull(tenant_id, '')) NOT IN (
        SELECT json_extract(j.value, '$.from_key'), json_extract(j.value, '$.to_key'), json_extract(j.value, '$.relation'), ifnull(json_extract(j.value, '$.tenant_id'), '')
        FROM json_each(?2) j)`,
      params: [g.owners, `[${g.rows.join(',')}]`],
    })
  }
  const insert = `
    INSERT INTO kg_edges (from_key, to_key, relation, tenant_id)
    SELECT json_extract(j.value, '$.from_key'), json_extract(j.value, '$.to_key'), json_extract(j.value, '$.relation'), json_extract(j.value, '$.tenant_id')
    FROM json_each(?1) j WHERE true
    ON CONFLICT DO NOTHING`
  for (const json of jsonChunks(edges.map(rowOf), EDGE_PARAM_BYTES, 5000)) out.push({ text: insert, params: [json] })
  return out
}

export async function replaceEdges(q: Q, ownerKeys: string[], input: KgEdge[]): Promise<void> {
  await runBatch(q, edgesStatements(ownerKeys, input))
}

/** The statements that delete the nodes and their outgoing edges. */
export function deleteStatements(keys: string[]): Stmt[] {
  if (keys.length === 0) return []
  return [
    { text: `DELETE FROM kg_nodes WHERE key IN (SELECT value FROM json_each(?1))`, params: [keys] },
    { text: `DELETE FROM kg_edges WHERE from_key IN (SELECT value FROM json_each(?1))`, params: [keys] },
  ]
}

export async function deleteNodes(q: Q, keys: string[]): Promise<void> {
  await runBatch(q, deleteStatements(keys))
}

/** Fills in embeddings a failed or bulk write left empty. Returns how many were filled. */
export async function backfillEmbeddings(q: Q, env: Env, limit = EMBED_BATCH): Promise<number> {
  const rows = await q(`SELECT key, title, body FROM kg_nodes WHERE embedding IS NULL AND type IN (SELECT value FROM json_each(?1)) ORDER BY updated_at LIMIT ?2`, [EMBEDDED_TYPES, limit])
  if (rows.length === 0) return 0
  const out = await embed(env, rows.map(r => embedText(r as { title: string; body: string })))
  if (!out) return 0
  const filled = rows.flatMap((r, i) => { const v = out[i]; return v ? [{ key: r.key, embedding: vectorText(v) }] : [] })
  await runBatch(q, jsonChunks(filled, 1_000_000, 500).map(json => ({
    text: `
    WITH v AS MATERIALIZED (SELECT json_extract(j.value, '$.key') AS key, json_extract(j.value, '$.embedding') AS embedding FROM json_each(?1) j)
    UPDATE kg_nodes SET embedding = v.embedding FROM v WHERE kg_nodes.key = v.key`,
    params: [json],
  })))
  return rows.length
}
