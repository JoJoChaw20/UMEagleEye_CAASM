/**
 * kg/retrieve.ts — finding things in the graph: meaning plus keyword search, walking links,
 * and exact counts. Every query is limited by the caller's Access. The vector search runs on Vectorize, which
 * applies the metadata filter (company, role group, type) before it takes the topK nearest, so a small company is
 * not crowded out by a large one. That filter is only an optimisation: one D1 read then re-checks every hit with
 * accessSql, so a stale vector (a node moved to another company, or its embedding cleared, before the push caught up)
 * can never return a node the caller may not see.
 */
import type { Env } from '../types'
import { accessSql, type Access } from './access'
import { clip, type Row } from './extract'
import { embed, NODE_DECODE, type Q } from './store'
import { inList, pgText, propsHas } from './kgSql'
import { VECTOR_TOPK, vectorFilter } from './vectors'

const STOP = new Set(('a an and are as at be but by can could did do does for from had has have how i in is it its me my of on or our '
  + 'please show should tell than that the their them there these they this to us was we were what when where which who why will with would you your').split(' '))

/** The meaningful words of a question: lower-case, a path kept whole and also word by word, at most 24. */
export function keywordWords(text: string): string[] {
  // A path such as /api/v1/assets is one token in the index, so it is searched whole, and word by word too.
  return [...new Set((text.toLowerCase().match(/[\p{L}\p{N}_.\/-]+/gu) ?? [])
    .map(w => w.replace(/^[.-]+|[.\/-]+$/g, ''))
    .flatMap(w => (w.includes('/') ? [w, ...w.split('/')] : [w]))
    // A word with no letter or number would be an empty phrase for the unicode61 tokenizer.
    .filter(w => w.length > 1 && !STOP.has(w) && /[\p{L}\p{N}]/u.test(w)))].slice(0, 24)
}

/**
 * An FTS5 MATCH expression matching any meaningful word of the question, or null when there is none. Every word is a
 * quoted phrase (an inner quote doubled), so user text never reaches MATCH as syntax: 10.0.0.1 is the phrase "10 0 0 1".
 */
export function ftsQuery(text: string): string | null {
  const words = keywordWords(text)
  return words.length ? words.map(w => `"${w.replace(/"/g, '""')}"`).join(' OR ') : null
}

export interface NodeView { key: string; type: string; title: string; body: string; props: Row; source: string | null }

const view = (r: Row): NodeView => ({ key: r.key, type: r.type, title: r.title, body: clip(r.body, 700), props: r.props, source: r.source_ref ?? null })

const RRF = 60

export type SearchBranchStatus = 'ok' | 'empty' | 'unavailable' | 'timeout' | 'skipped'
export interface SearchGraphOptions {
  types?: string[]
  limit?: number
  /** Only alert and advisory nodes of this priority (kg/priorityFacts.ts props.priority). */
  priority?: 'P1' | 'P2' | 'P3' | 'P4'
  /** The strict evidence-only path needs no AI service, including embeddings. */
  mode?: 'hybrid' | 'keyword'
  timeoutMs?: number
  semanticTimeoutMs?: number
  signal?: AbortSignal
}
export interface SearchGraphResult {
  results: NodeView[]
  status: 'ok' | 'no_match' | 'degraded' | 'unavailable'
  branches: { keyword: SearchBranchStatus; semantic: SearchBranchStatus }
}

interface SearchBranch { rows: Row[]; status: SearchBranchStatus }
const QUERY_TIMEOUT_MS = 2500
const SEMANTIC_TIMEOUT_MS = 1500
const boundedMs = (value: number | undefined, fallback: number) =>
  value != null && Number.isFinite(value) ? Math.max(1, Math.min(Math.floor(value), 10_000)) : fallback
const resultLimit = (value: number | undefined, fallback = 12) =>
  value != null && Number.isFinite(value) ? Math.max(1, Math.min(Math.floor(value), 25)) : fallback

/**
 * Bounds the wait, not the underlying binding/driver operation. Both promise handlers stay attached
 * after a timeout, so a late failure is consumed and a late result cannot change the returned answer.
 * The signal also prevents a slow embedding from starting a vector query after its branch expires.
 */
function searchBranch(run: (signal: AbortSignal) => Promise<Row[]>, timeoutMs: number, parent?: AbortSignal): Promise<SearchBranch> {
  if (parent?.aborted) return Promise.resolve({ rows: [], status: 'unavailable' })
  return new Promise(resolve => {
    const ctl = new AbortController()
    let settled = false
    let timer: ReturnType<typeof setTimeout>
    const finish = (status: SearchBranchStatus, rows: Row[] = []) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      parent?.removeEventListener('abort', abort)
      resolve({ rows, status })
    }
    const abort = () => { ctl.abort(); finish('unavailable') }
    parent?.addEventListener('abort', abort, { once: true })
    timer = setTimeout(() => { ctl.abort(); finish('timeout') }, timeoutMs)
    // Scheduling through a promise also captures a synchronous driver/binding failure.
    void Promise.resolve().then(() => ctl.signal.aborted ? [] : run(ctl.signal)).then(
      rows => finish(rows.length ? 'ok' : 'empty', rows),
      () => finish('unavailable'),
    )
  })
}

/** Reciprocal-rank fusion (k = 60) of ranked branches: a row's score is the sum of 1/(60 + rank); at most `limit` rows, best first. */
export function fuseRrf(branches: Row[][], limit: number): Row[] {
  const scores = new Map<string, { row: Row; score: number }>()
  for (const rows of branches) {
    rows.forEach((row, i) => {
      const cur = scores.get(row.key) ?? { row, score: 0 }
      cur.score += 1 / (RRF + i)
      scores.set(row.key, cur)
    })
  }
  return [...scores.values()].sort((x, y) => y.score - x.score).slice(0, limit).map(x => x.row)
}

/** Independent searches: an unavailable vector index must not discard healthy keyword evidence. */
export async function searchGraphDetailed(q: Q, env: Env, a: Access, text: string, opts: SearchGraphOptions = {}): Promise<SearchGraphResult> {
  const limit = resultLimit(opts.limit)
  const typeFilter = (params: unknown[]) => {
    let out = ''
    if (opts.types?.length) {
      params.push(opts.types)
      out += ` AND ${inList('n.type', params.length)}`
    }
    if (opts.priority) {
      params.push(opts.priority)
      out += ` AND json_extract(n.props, '$.priority') = ?${params.length}`
    }
    return out
  }
  const tsq = ftsQuery(text)
  const keyword = async (): Promise<Row[]> => {
    if (!tsq) return []
    const params: unknown[] = [tsq]
    const where = accessSql(a, 'n', params)
    const types = typeFilter(params)
    return q(`SELECT n.key, n.type, n.title, n.body, n.props, n.source_ref
      FROM kg_nodes_fts JOIN kg_nodes n ON n.rowid = kg_nodes_fts.rowid
      WHERE kg_nodes_fts MATCH ?1 AND ${where}${types}
      ORDER BY bm25(kg_nodes_fts), n.key LIMIT 40`, params, NODE_DECODE)
  }
  const semantic = async (signal: AbortSignal): Promise<Row[]> => {
    const vec = (await embed(env, [text]))?.[0]
    if (signal.aborted) return []
    if (!vec) throw new Error('Embedding unavailable')
    const filter = vectorFilter(a, opts.types?.length ? opts.types : undefined)
    if (!filter) return []
    const found = await env.VECTORIZE!.query(vec, { topK: VECTOR_TOPK, returnMetadata: 'all', filter })
    if (signal.aborted) return []
    const keys = [...new Set(found.matches.map(m => m.metadata?.key).filter((k): k is string => typeof k === 'string'))]
    if (keys.length === 0) return []
    // The access re-check: the filter above is not trusted, the index can be behind D1.
    const params: unknown[] = [keys]
    const where = accessSql(a, 'n', params)
    const types = typeFilter(params)
    const rows = await q(`SELECT n.key, n.type, n.title, n.body, n.props, n.source_ref FROM kg_nodes n
      WHERE ${inList('n.key', 1)} AND n.embedding IS NOT NULL AND ${where}${types}`, params, NODE_DECODE)
    const rank = new Map(keys.map((k, i) => [k, i]))
    return rows.sort((x, y) => rank.get(x.key)! - rank.get(y.key)!)
  }
  const skipped: SearchBranch = { rows: [], status: 'skipped' }
  const [kw, sem] = await Promise.all([
    a.none || !tsq ? Promise.resolve(skipped) : searchBranch(keyword, boundedMs(opts.timeoutMs, QUERY_TIMEOUT_MS), opts.signal),
    a.none || opts.mode === 'keyword' || !env.AI || !env.VECTORIZE ? Promise.resolve(skipped)
      : searchBranch(semantic, boundedMs(opts.semanticTimeoutMs, SEMANTIC_TIMEOUT_MS), opts.signal),
  ])
  const results = fuseRrf([kw.rows, sem.rows], limit).map(view)
  const failed = [kw, sem].some(b => b.status === 'unavailable' || b.status === 'timeout')
  const succeeded = [kw, sem].some(b => b.status === 'ok' || b.status === 'empty')
  return {
    results,
    status: failed ? (succeeded ? 'degraded' : 'unavailable') : results.length ? 'ok' : 'no_match',
    branches: { keyword: kw.status, semantic: sem.status },
  }
}

/** Compatibility API for callers that only need records. Infrastructure failure is never a zero count. */
export async function searchGraph(q: Q, env: Env, a: Access, text: string, opts: SearchGraphOptions = {}): Promise<NodeView[]> {
  const result = await searchGraphDetailed(q, env, a, text, opts)
  if (result.status === 'unavailable') throw new Error('Graph search is temporarily unavailable')
  return result.results
}

export interface GraphIdentityResult {
  results: NodeView[]
  status: 'ok' | 'no_match' | 'ambiguous' | 'unsupported' | 'unavailable' | 'timeout'
  kind: 'record' | 'cve' | 'hostname' | 'ip' | null
}
const RECORD_UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
const UUID_IDENTITY = new RegExp(`^${RECORD_UUID}$`, 'i')
const RECORD_IDENTITY = new RegExp(`^(asset|event|advisory):(${RECORD_UUID})$`, 'i')
const HOSTNAME_IDENTITY = /^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$/i

function isIpIdentity(text: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(text)) return text.split('.').every(part => Number(part) <= 255)
  if (!text.includes(':') || !/^[0-9a-f:]+$/i.test(text)) return false
  try { return new URL(`http://[${text}]/`).hostname.startsWith('[') } catch { return false }
}

/**
 * One bounded, read-only exact lookup. Callers supply an explicit identity, never an entire question
 * as a fuzzy match. Multiple matches are returned as candidates, with no arbitrary winner selected.
 */
export async function lookupGraphIdentity(q: Q, a: Access, identity: string, opts: Pick<SearchGraphOptions, 'types' | 'limit' | 'timeoutMs' | 'signal'> = {}): Promise<GraphIdentityResult> {
  const value = identity.trim()
  let kind: GraphIdentityResult['kind'] = null
  let predicate: string
  let param: unknown
  const record = RECORD_IDENTITY.exec(value)
  if (record) {
    kind = 'record'; predicate = 'n.key = ?1'; param = value.toLowerCase()
  } else if (UUID_IDENTITY.test(value)) {
    kind = 'record'; predicate = inList('n.key', 1)
    param = ['asset', 'event', 'advisory'].map(type => `${type}:${value.toLowerCase()}`)
  } else if (/^CVE-\d{4}-\d{4,}$/i.test(value)) {
    kind = 'cve'; predicate = "n.type = 'cve' AND upper(n.props ->> 'cve') = ?1"; param = value.toUpperCase()
  } else if (isIpIdentity(value)) {
    kind = 'ip'; predicate = "n.type = 'asset' AND lower(n.props ->> 'ip') = ?1"; param = value.toLowerCase()
  } else if (HOSTNAME_IDENTITY.test(value) && !/^[\d.]+$/.test(value)) {
    kind = 'hostname'; predicate = "n.type = 'asset' AND lower(n.props ->> 'hostname') = ?1"; param = value.toLowerCase()
  } else return { results: [], status: 'unsupported', kind }
  if (a.none) return { results: [], status: 'no_match', kind }
  const params: unknown[] = [param]
  const scope = accessSql(a, 'n', params)
  let typeFilter = ''
  if (opts.types?.length) { params.push(opts.types); typeFilter = ` AND ${inList('n.type', params.length)}` }
  const limit = resultLimit(opts.limit)
  params.push(limit + 1)
  const result = await searchBranch(async () => q(`SELECT n.key, n.type, n.title, n.body, n.props, n.source_ref FROM kg_nodes n
    WHERE (${predicate}) AND ${scope}${typeFilter} ORDER BY n.key LIMIT ?${params.length}`, params, NODE_DECODE), boundedMs(opts.timeoutMs, QUERY_TIMEOUT_MS), opts.signal)
  const results = result.rows.slice(0, limit).map(view)
  const status = result.status === 'timeout' || result.status === 'unavailable' ? result.status
    : result.rows.length > 1 ? 'ambiguous' : results.length ? 'ok' : 'no_match'
  return { results, status, kind }
}

export async function getNode(q: Q, a: Access, key: string): Promise<NodeView | null> {
  const params: unknown[] = [key]
  const where = accessSql(a, 'n', params)
  const [row] = await q(`SELECT n.key, n.type, n.title, n.body, n.props, n.source_ref FROM kg_nodes n WHERE n.key = ?1 AND ${where}`, params, NODE_DECODE)
  return row ? { ...view(row), body: clip(row.body, 2500) } : null
}

export interface LinkView { relation: string; from: string; to: string; node: NodeView }

/** Nodes linked to `key`, up to `depth` (at most 2) steps away, within a budget. */
export async function followLinks(q: Q, a: Access, key: string, depth = 1, budget = 30): Promise<LinkView[]> {
  if (!(await getNode(q, a, key))) return []
  const out: LinkView[] = []
  const seen = new Set([key])
  let frontier = [key]
  for (let d = 0; d < Math.min(depth, 2) && frontier.length && out.length < budget; d++) {
    const params: unknown[] = [frontier, budget * 4]
    const where = accessSql(a, 'n', params)
    const rows = await q(`
      SELECT e.from_key, e.to_key, e.relation, n.key, n.type, n.title, n.body, n.props, n.source_ref
      FROM kg_edges e JOIN kg_nodes n ON n.key = CASE WHEN ${inList('e.from_key', 1)} THEN e.to_key ELSE e.from_key END
      WHERE (${inList('e.from_key', 1)} OR ${inList('e.to_key', 1)}) AND ${where}
      ORDER BY n.updated_at DESC LIMIT ?2`, params, NODE_DECODE)
    const next: string[] = []
    for (const r of rows) {
      if (seen.has(r.key) || out.length >= budget) continue
      seen.add(r.key)
      next.push(r.key)
      out.push({ relation: r.relation, from: r.from_key, to: r.to_key, node: { ...view(r), body: clip(r.body, 300) } })
    }
    frontier = next
  }
  return out
}

const SAFE_FIELD = /^[a-zA-Z_]{1,40}$/
const MAX_LIST = 100
const MAX_FILTERS = 6

export interface CountResult {
  total: number
  groups?: Array<{ value: unknown; count: number }>
  items: Array<{ key: string; title: string }>
  shown: number
}

/** Exact count of nodes of one type, with property filters; optionally grouped or listed. */
export async function countNodes(q: Q, a: Access, input: { type: string; where?: Record<string, string | number | boolean>; groupBy?: string; list?: boolean }): Promise<CountResult | { error: string }> {
  const entries = Object.entries(input.where ?? {})
  // Dropping a filter would inflate a count reported as exact, so too many is an error.
  if (entries.length > MAX_FILTERS) return { error: `At most ${MAX_FILTERS} filters are allowed.` }
  const filter = Object.fromEntries(entries)
  if (Object.keys(filter).some(k => !SAFE_FIELD.test(k))) return { error: 'Invalid filter name.' }
  if (input.groupBy && !SAFE_FIELD.test(input.groupBy)) return { error: 'Invalid group name.' }
  const params: unknown[] = [input.type]
  let has: string
  try { has = propsHas('n', filter as Record<string, string | number | boolean>, params) } catch { return { error: 'Invalid filter value.' } }
  // Assets out of service (retired, lost, disposed, archived: extract.ts inService) are not counted unless asked
  // for, as on the dashboard (kg/overview.ts). Nodes synced before inService existed have none and still count.
  const inServiceOnly = input.type === 'asset' && !('inService' in filter) ? ` AND json_type(n.props,'$.inService') IS NOT 'false'` : ''
  const where = `n.type = ?1 AND ${has} AND ${accessSql(a, 'n', params)}${inServiceOnly}`
  const [countRow] = await q(`SELECT count(*) AS total FROM kg_nodes n WHERE ${where}`, params)
  const result: CountResult = { total: Number(countRow?.total ?? 0), items: [], shown: 0 }
  if (input.groupBy) {
    const rows = await q(`SELECT ${pgText('n', input.groupBy)} AS value, count(*) AS count FROM kg_nodes n WHERE ${where} GROUP BY 1 ORDER BY 2 DESC LIMIT 50`, params)
    result.groups = rows.map(r => ({ value: r.value, count: r.count as number }))
    return result
  }
  // list: false gives the total only (the Platform Superadmin never sees record names).
  if (input.list === false) return result
  const items = await q(`SELECT n.key, n.title FROM kg_nodes n WHERE ${where} ORDER BY n.title LIMIT ${MAX_LIST}`, params)
  result.items = items.map(r => ({ key: r.key, title: clip(r.title, 90) }))
  result.shown = result.items.length
  return result
}
