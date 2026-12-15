// The logic of `npm run d1:probe` (scripts/d1/probe.ts): the same questions and the same stored vectors put to Neon (the frozen
// Postgres SQL, inside the Day 0 read-only snapshot) and to D1 + Vectorize (the Worker's own SQL and filter), and the ranked
// lists compared. Output and report: counts, means, PASS/FAIL and fixture ids only. A node key is never printed or written
// (the report holds a keyed short hash: a random HMAC key per run, never stored). Every wrangler call goes through deps.run as
// an argv array (no shell), so tests inject a fake.
// D1 is read with one `wrangler d1 execute --remote --json --command <sql>` per statement. `--file` is NOT usable for reads: on
// wrangler 4.91 it is an import that returns no rows. So title-derived text (the sampled node titles, as FTS phrases) and the node keys of the access re-check ARE on the
// wrangler command line. Accepted for this local measurement tool (the owner's machine, the host that already holds the Neon
// credentials; wrangler's own logs are off); a notice is printed before the first D1 call. Ids stay UUID-checked, and SQL text is
// never put in an error or a log line. A statement over MAX_COMMAND characters is skipped and counted, never sent.
import { createHmac, randomBytes } from 'node:crypto'
import { accessSql, type Access } from '../../kg/access'
import { fuseRrf, ftsQuery } from '../../kg/retrieve'
import { EMBEDDED_TYPES } from '../../kg/store'
import { VECTOR_TOPK, vectorFilter, vectorId } from '../../kg/vectors'
import type { Row } from '../../kg/extract'
import { INDEX } from './vectorRun'
import { gate, leaks, overlapAt, type ProbeReport } from './probeMath'
import { renderStatement } from './sqlRender'

export interface FixtureQuestion { id: string; text: string; explanation?: string }
/** The frozen Postgres SQL (scripts/d1/kgSourcesPg.ts), passed in so that Worker code never imports it. */
export interface PgSql {
  keywordQuery(text: string): string | null
  accessSql(a: Access, alias: string, params: unknown[]): string
  keywordSql(a: Access, tsq: string, types: string[] | null): { text: string; params: unknown[] }
  semanticSql(a: Access, selfKey: string, types: string[] | null): { text: string; params: unknown[] }
}
export interface ProbeDeps {
  pg: PgSql
  neon: { query(text: string, params?: unknown[]): Promise<{ rows: Row[] }> }
  run(args: string[]): { ok: boolean; out: string; raw: string }
  target: 'staging' | 'production'
  d1Name: string
  fixture: FixtureQuestion[]
  log(line: string): void
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
export const TITLE_SAMPLE = 30
export const SEMANTIC_SAMPLE = 30
/** The longest SQL put on one command line: well under Windows' 32,767-character limit, with room for wrangler's own arguments. */
export const MAX_COMMAND = 6000
const LEAK_CHUNK = 500

export interface Scope { name: string; access: Access }

/** platform; the 3 companies with the most nodes as analysts; the largest company as a non-analyst. Breach nodes are hidden in all. */
export function buildScopes(companies: string[]): Scope[] {
  const scopes: Scope[] = [{ name: 'platform', access: { tenantId: null, platform: true, analyst: true, none: false, breach: false } }]
  companies.forEach((t, i) => scopes.push({ name: `company-${i + 1}-analyst`, access: { tenantId: t, platform: false, analyst: true, none: false, breach: false } }))
  if (companies[0]) scopes.push({ name: 'company-1-viewer', access: { tenantId: companies[0], platform: false, analyst: false, none: false, breach: false } })
  return scopes
}

/**
 * The keys of one statement's `wrangler d1 execute --json` output: exactly one result set whose rows all carry a string `key`.
 * Anything else (a failure, several sets, an import summary row) is null, so a wrong shape can never read as keys.
 */
export function parseD1Keys(raw: string): string[] | null {
  try {
    const parsed = JSON.parse(raw.slice(Math.max(0, raw.indexOf('[')))) as Array<{ results?: Array<{ key?: unknown }>; success?: boolean }>
    if (!Array.isArray(parsed) || parsed.length !== 1 || !parsed[0]!.success || !Array.isArray(parsed[0]!.results)) return null
    const rows = parsed[0]!.results!
    return rows.every(r => r && typeof r.key === 'string') ? rows.map(r => r.key as string) : null
  } catch { return null }
}

/** The keys of `wrangler vectorize query --json` matches, best first (metadata.key; a non-string is dropped). */
export function parseQueryKeys(raw: string): string[] | null {
  try {
    const at = raw.search(/[[{]/)
    if (at < 0) return []                                  // wrangler logs a warning and prints no JSON when nothing matches
    const j = JSON.parse(raw.slice(at)) as { matches?: Array<{ metadata?: { key?: unknown } }> }
    if (!Array.isArray(j.matches)) return null
    return [...new Set(j.matches.map(m => m.metadata?.key).filter((k): k is string => typeof k === 'string'))]
  } catch { return null }
}

/** The D1 keyword SELECT of retrieve.ts searchGraphDetailed, reading n.key only (a test keeps it in step with the Worker's text). */
export function d1KeywordStmt(a: Access, tsq: string): { text: string; params: unknown[] } {
  const params: unknown[] = [tsq]
  const where = accessSql(a, 'n', params)
  return { text: `SELECT n.key FROM kg_nodes_fts JOIN kg_nodes n ON n.rowid = kg_nodes_fts.rowid
      WHERE kg_nodes_fts MATCH ?1 AND ${where}
      ORDER BY bm25(kg_nodes_fts), n.key LIMIT 40`, params }
}

/** The access re-check after Vectorize, reading n.key only (kept in step with the Worker's text by a test). */
export function d1RecheckStmt(a: Access, keys: string[]): { text: string; params: unknown[] } {
  const params: unknown[] = [keys]
  const where = accessSql(a, 'n', params)
  return { text: `SELECT n.key FROM kg_nodes n
      WHERE n.key IN (SELECT value FROM json_each(?1)) AND n.embedding IS NOT NULL AND ${where}`, params }
}

class Refuse extends Error {}
const mean = (xs: number[]) => (xs.length ? xs.reduce((s, x) => s + x, 0) / xs.length : NaN)
const f2 = (n: number) => (Number.isNaN(n) ? 'n/a' : n.toFixed(2))

export const PROBE_NOTES = [
  'bm25 versus ts_rank. ts_rank scores term frequency with the tsvector weights and no length normalisation (default normalisation 0); bm25 adds inverse document frequency and a length penalty, so a short title that matches a rare word outranks a long body with the same word. Lower bm25 is better (the SQL orders ascending), ts_rank is ordered descending.',
  'Tokenisation. Postgres "simple" splits on its own parser rules (a path or an IP can stay one token); FTS5 unicode61 splits on every non-alphanumeric character, so 10.0.0.1 is the phrase "10 0 0 1" and /api/v1/assets is searched whole and word by word. A hostname with dots or dashes matches differently.',
  'Query words. The old keywordQuery kept only [\\w.\\/-] runs (ASCII word characters); ftsQuery keeps Unicode letters and numbers, so a Malay or accented word is now a search term.',
  'Review minor M1 (Task 4): countNodes list order is unchanged. Neon is C.UTF-8 (byte order), the same as SQLite BINARY, so there is no user-visible difference and no COLLATE is needed.',
  'Review minor M2 (Task 4): the FTS5 index spans every company, so the bm25 inverse document frequency of one company\'s search depends slightly on word frequencies in other companies\' text (ts_rank had no IDF). It is a weak side channel (result order only, seen only through the model). A common word also scores every matching row across all companies before the company filter; fine at the current graph size, inside the 2.5 s bound.',
  'Self-hit. A semantic probe queries with a node\'s own stored vector; the node should be its own nearest neighbour. It is counted only where Neon returned the node first (the node is visible to that scope).',
  'Fused lists use fuseRrf (k = 60). A fixture question has no vector without an AI call, so its fused list is the keyword list; a title probe fuses the keyword list of the title with the semantic list of the node\'s own vector.',
  'A fixture question is checked against the 0.5 floor in every scope separately (id@scope), never averaged over scopes. A pair of lists that are both empty is counted apart (bothEmpty) and left out of every mean, so a search that finds nothing on both sides cannot raise it. Keys unknown to Neon (written after its snapshot) are reported as unknownToNeon, not as leaks.',
  'Ties. Nodes with identical embeddings (the same title and body) tie at distance 0, and Neon and Vectorize may order them differently: a self-hit miss or a low overlap on such a node is a tie, not a defect. Check duplicates before reading a self-hit miss as a failure.',
  'Hashes in the report are HMAC-SHA256 with a random key made for the run and never stored, cut to 12 hex characters: stable inside one report, not comparable across runs.',
]

interface ProbeRow {
  scope: string
  kind: 'fixture' | 'title' | 'semantic'
  id: string
  keyword?: { neon: number; d1: number; overlap40: number; bothEmpty: boolean }
  semantic?: { neon: number; d1: number; overlap40: number; neonSelf: boolean; d1Self: boolean; bothEmpty: boolean }
  /** Absent for a title keyword probe: the semantic probe of the same node measures its fused list. */
  fused?: { neon: number; d1: number; overlap12: number; bothEmpty: boolean }
}

export interface ProbeResult {
  report: ProbeReport
  gate: { pass: boolean; failures: string[]; parity: 'evaluated' | 'not evaluated' }
  /** The kg-parity gate is not part of the probe: see d1:kgparity. */
  parity: 'not evaluated'
  probes: ProbeRow[]
  unknownToNeon: number
  missingVectors: number
  /** Pairs of lists that were both empty: counted here, left out of the means. */
  bothEmpty: { keyword: number; semantic: number; fused: number }
  skipped: { noKeywords: number; noFilter: number; tooLong: number }
  scopes: string[]
  notes: string[]
}

export async function runProbe(deps: ProbeDeps): Promise<ProbeResult> {
  const index = INDEX[deps.target]
  const pg = deps.pg
  const skipped = { noKeywords: 0, noFilter: 0, tooLong: 0 }
  const bothEmpty = { keyword: 0, semantic: 0, fused: 0 }
  let missingVectors = 0
  const wrangler = (args: string[], what: string): string => {
    const r = deps.run(args)
    if (!r.ok) throw new Refuse(`${what} failed`)
    return r.raw
  }
  const hmacKey = randomBytes(16)
  const hash = (v: string) => createHmac('sha256', hmacKey).update(v).digest('hex').slice(0, 12)
  let noticed = false
  /** One statement, one `--command` call. Null when the statement is over MAX_COMMAND (skipped and counted, never sent). Never echoes the SQL. */
  function d1Keys(sql: string, what: string): string[] | null {
    if (sql.length > MAX_COMMAND) { skipped.tooLong++; return null }
    if (!noticed) { noticed = true; deps.log('notice: titles are sent in wrangler command lines (a local measurement tool: one D1 SELECT per probe)') }
    const keys = parseD1Keys(wrangler(['d1', 'execute', deps.d1Name, '--remote', '--json', '--command', sql], what))
    if (!keys) throw new Refuse(`${what} returned an unusable answer`)
    return keys
  }
  const keysOf = (rows: Row[]): string[] => rows.map(r => String(r.key))
  const neonKeys = async (q: { text: string; params: unknown[] }) => keysOf((await deps.neon.query(q.text, q.params)).rows)
  const fuse = (lists: string[][]) => fuseRrf(lists.map(l => l.map(key => ({ key }))), 12).map(r => r.key)

  // 1. Scopes.
  const companyRows = (await deps.neon.query(
    `SELECT tenant_id::text AS id FROM kg_nodes WHERE tenant_id IS NOT NULL GROUP BY tenant_id ORDER BY count(*) DESC, tenant_id LIMIT 3`)).rows
  const companies = companyRows.map(r => String(r.id)).filter(id => UUID.test(id))
  const scopes = buildScopes(companies)
  deps.log(`${scopes.length} scope(s): platform, ${companies.length} compan${companies.length === 1 ? 'y' : 'ies'} as analyst, ${companies.length ? 'the largest as non-analyst' : 'no non-analyst (no companies)'}; breach hidden`)

  const probes: ProbeRow[] = []
  const coverage: NonNullable<ProbeReport['coverage']> = []
  let recheckSkipped = 0
  const seen = new Map<string, string[]>()   // scope -> every key D1 returned, for the leak check
  const note = (scope: string, keys: string[]) => seen.set(scope, [...(seen.get(scope) ?? []), ...keys])

  for (const scope of scopes) {
    const a = scope.access
    // 2. Probe texts: the fixture questions and 30 node titles by a stable hash (never printed or stored).
    const titleParams: unknown[] = []
    const titleWhere = pg.accessSql(a, 'n', titleParams)
    const titles = (await deps.neon.query(`SELECT n.key, n.title FROM kg_nodes n WHERE ${titleWhere} ORDER BY md5(n.key) LIMIT ${TITLE_SAMPLE}`, titleParams)).rows
    const texts: Array<{ kind: 'fixture' | 'title'; id: string; text: string }> = [
      ...deps.fixture.map(f => ({ kind: 'fixture' as const, id: f.id, text: f.text })),
      ...titles.map(t => ({ kind: 'title' as const, id: hash(String(t.key)), text: String(t.title) })),
    ]

    // 3. Keyword: Neon in sequence, D1 one command per statement.
    const live = texts.map(t => ({ t, pgq: pg.keywordQuery(t.text), fts: ftsQuery(t.text) })).filter(x => {
      if (x.pgq || x.fts) return true
      skipped.noKeywords++
      return false
    })
    const kwCov = { scope: scope.name, metric: 'keyword' as const, planned: live.length, skipped: 0 }
    coverage.push(kwCov)
    for (const x of live) {
      const nk = x.pgq ? await neonKeys(pg.keywordSql(a, x.pgq, null)) : []
      const dk = x.fts ? d1Keys(renderStatement(d1KeywordStmt(a, x.fts)), 'D1 keyword read') : []
      if (!dk) { kwCov.skipped++; continue }               // over the command length cap: counted in skipped.tooLong
      note(scope.name, dk)
      const empty = nk.length === 0 && dk.length === 0
      if (empty) bothEmpty.keyword++
      const probe: ProbeRow = {
        scope: scope.name, kind: x.t.kind, id: x.t.id,
        keyword: { neon: nk.length, d1: dk.length, overlap40: overlapAt(nk, dk, VECTOR_TOPK), bothEmpty: empty },
      }
      if (x.t.kind === 'fixture') {
        const nf = fuse([nk]), df = fuse([dk])
        if (empty) bothEmpty.fused++
        probe.fused = { neon: nf.length, d1: df.length, overlap12: overlapAt(nf, df, 12), bothEmpty: empty }
      }
      probes.push(probe)
    }

    // 4. Semantic: nodes sampled across EMBEDDED_TYPES, each queried with its own stored vector.
    const sp: unknown[] = [EMBEDDED_TYPES]
    const sw = pg.accessSql(a, 'n', sp)
    const sample = (await deps.neon.query(
      `SELECT key, title FROM (SELECT n.key, n.title, row_number() OVER (PARTITION BY n.type ORDER BY md5(n.key)) AS rn FROM kg_nodes n
         WHERE ${sw} AND n.type = ANY($1::text[]) AND n.embedding IS NOT NULL) s ORDER BY rn, md5(key) LIMIT ${SEMANTIC_SAMPLE}`, sp)).rows
    const filter = vectorFilter(a)
    if (!filter) skipped.noFilter += sample.length
    let attempted = 0, failed = 0
    const semCov = { scope: scope.name, metric: 'semantic' as const, planned: 0, skipped: 0 }
    coverage.push(semCov)
    for (const row of filter ? sample : []) {
      const key = String(row.key)
      const title = String(row.title)
      const neon = await neonKeys(pg.semanticSql(a, key, null))
      attempted++
      semCov.planned++
      const r = deps.run(['vectorize', 'query', index, '--vector-id', await vectorId(key), '--top-k', String(VECTOR_TOPK),
        '--return-metadata', 'all', '--filter', JSON.stringify(filter)])
      if (!r.ok) { failed++; missingVectors++; continue }  // a vector the index does not hold (sync lag): counted, not an abort
      const hits = parseQueryKeys(r.raw)
      if (!hits) throw new Refuse('vectorize query returned an unusable answer')
      // The access re-check, as the Worker does it: one D1 read of the Vectorize hits (none to read when there are none).
      let d1: string[] = []
      if (hits.length) {
        const ok = d1Keys(renderStatement(d1RecheckStmt(a, hits)), 'D1 access re-check')
        if (!ok) { semCov.skipped++; recheckSkipped++; continue }
        const okSet = new Set(ok)
        d1 = hits.filter(k => okSet.has(k))                // Vectorize order kept
      }
      // The fused list: the node's title as keyword text, plus the vector list.
      const fts = ftsQuery(title)
      const dk = fts ? d1Keys(renderStatement(d1KeywordStmt(a, fts)), 'D1 keyword read') : []
      if (!dk) { semCov.skipped++; continue }
      const pgq = pg.keywordQuery(title)
      const nk = pgq ? await neonKeys(pg.keywordSql(a, pgq, null)) : []
      note(scope.name, [...d1, ...dk])
      const nf = fuse([nk, neon]), df = fuse([dk, d1])
      const semEmpty = neon.length === 0 && d1.length === 0
      const fusedEmpty = nf.length === 0 && df.length === 0
      if (semEmpty) bothEmpty.semantic++
      if (fusedEmpty) bothEmpty.fused++
      probes.push({
        scope: scope.name, kind: 'semantic', id: hash(key),
        semantic: { neon: neon.length, d1: d1.length, overlap40: overlapAt(neon, d1, VECTOR_TOPK), neonSelf: neon[0] === key, d1Self: d1[0] === key, bothEmpty: semEmpty },
        fused: { neon: nf.length, d1: df.length, overlap12: overlapAt(nf, df, 12), bothEmpty: fusedEmpty },
      })
    }
    if (attempted > 0 && failed === attempted) throw new Refuse('every vectorize query failed')
  }

  // 5. Leaks: every key D1 returned must be one the Neon access rules show the scope.
  let leakCount = 0
  let unknownToNeon = 0
  for (const scope of scopes) {
    const all = seen.get(scope.name) ?? []
    const uniq = [...new Set(all)]
    const visible = new Set<string>(), exist = new Set<string>()
    for (let i = 0; i < uniq.length; i += LEAK_CHUNK) {
      const part = uniq.slice(i, i + LEAK_CHUNK)
      for (const r of (await deps.neon.query(`SELECT key FROM kg_nodes WHERE key = ANY($1::text[])`, [part])).rows) exist.add(String(r.key))
      const params: unknown[] = [part]
      const where = pg.accessSql(scope.access, 'n', params)
      for (const r of (await deps.neon.query(`SELECT n.key FROM kg_nodes n WHERE n.key = ANY($1::text[]) AND ${where}`, params)).rows) visible.add(String(r.key))
    }
    unknownToNeon += all.filter(k => !exist.has(k)).length
    leakCount += leaks(all, k => visible.has(k) || !exist.has(k))
  }

  // 6. The report and the gate. Both-empty pairs are counted apart and left out of every mean.
  const kwProbes = probes.filter(p => p.keyword && !p.keyword.bothEmpty)
  const semProbes = probes.filter(p => p.semantic)
  const semScored = semProbes.filter(p => !p.semantic!.bothEmpty)
  const fixture = probes.filter(p => p.kind === 'fixture' && p.fused && !p.fused.bothEmpty).map(p => {
    const meta = deps.fixture.find(f => f.id === p.id)
    return { id: `${p.id}@${p.scope}`, overlap12: p.fused!.overlap12, ...(meta?.explanation ? { explanation: meta.explanation } : {}) }
  })
  const selfEligible = semProbes.filter(p => p.semantic!.neonSelf)
  const report: ProbeReport = {
    leaks: leakCount,
    parity: null,
    semantic: { selfHit: { hit: selfEligible.filter(p => p.semantic!.d1Self).length, total: selfEligible.length }, overlap40: semScored.map(p => p.semantic!.overlap40) },
    keyword: { overlap40: kwProbes.map(p => p.keyword!.overlap40) },
    fused: { overlap12: probes.flatMap(p => (p.fused && !p.fused.bothEmpty ? [p.fused.overlap12] : [])), fixture },
    coverage, recheckSkipped,
  }
  const g = gate(report)
  const out: ProbeResult = { report, gate: g, parity: 'not evaluated', probes, unknownToNeon, missingVectors, bothEmpty, skipped, scopes: scopes.map(s => s.name), notes: PROBE_NOTES }
  const sh = report.semantic.selfHit
  deps.log(`probes: ${kwProbes.length} keyword, ${semProbes.length} semantic scored; both-empty pairs left out of the means: ${bothEmpty.keyword} keyword, ${bothEmpty.semantic} semantic, ${bothEmpty.fused} fused`)
  deps.log(`skipped: ${skipped.noKeywords} (no search words), ${skipped.noFilter} semantic sample(s) (empty filter), ${skipped.tooLong} statement(s) over ${MAX_COMMAND} characters; ${missingVectors} vector(s) missing from the index`)
  deps.log(`keyword overlap@40 mean ${f2(mean(report.keyword.overlap40))} (gate >= 0.80)`)
  deps.log(`semantic overlap@40 mean ${f2(mean(report.semantic.overlap40))} (gate >= 0.95), self-hit at rank 1: ${sh.hit}/${sh.total} (gate: all)`)
  deps.log(`fused overlap@12 mean ${f2(mean(report.fused.overlap12))} (gate >= 0.80); fixture question/scope pairs below 0.5: ${fixture.filter(x => x.overlap12 < 0.5).map(x => x.id).join(', ') || 'none'}`)
  deps.log(`leaks: ${leakCount} (gate: 0); keys unknown to the Neon snapshot: ${unknownToNeon}`)
  for (const f of g.failures) deps.log(`FAIL: ${f}`)
  deps.log(g.pass ? 'PASS (retrieval gates only; kg-parity not included: run d1:kgparity)' : 'FAIL (retrieval gates; kg-parity not included: run d1:kgparity)')
  return out
}

/** A refused or failed step is FAIL with its message (no values) and no report. */
export async function runProbeSafe(deps: ProbeDeps): Promise<ProbeResult | null> {
  try { return await runProbe(deps) } catch (e) {
    deps.log(`FAIL: ${e instanceof Refuse ? e.message : 'unexpected error'}`)
    return null
  }
}
