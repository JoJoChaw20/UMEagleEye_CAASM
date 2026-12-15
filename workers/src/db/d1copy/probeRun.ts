// The logic of `npm run d1:probe` (scripts/d1/probe.ts): the same questions and the same stored vectors put to Neon (the frozen
// Postgres SQL, inside the Day 0 read-only snapshot) and to D1 + Vectorize (the Worker's own SQL and filter), and the ranked
// lists compared. Output and report: counts, means, PASS/FAIL and fixture ids only. A node key is never printed or written
// (the report holds a short hash). Database-derived text never reaches a command line: D1 statements go through a temp
// `--file` (deleted afterwards); the only values on a command line are vector-id hashes, UUID-checked company ids (in the
// filter) and constants. Every wrangler call goes through deps.run as an argv array, so tests inject a fake.
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import path from 'node:path'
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
  tmpBase: string
  log(line: string): void
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
export const TITLE_SAMPLE = 30
export const SEMANTIC_SAMPLE = 30
const CHUNK = 20
const LEAK_CHUNK = 500

export interface Scope { name: string; access: Access }

/** platform; the 3 companies with the most nodes as analysts; the largest company as a non-analyst. Breach nodes are hidden in all. */
export function buildScopes(companies: string[]): Scope[] {
  const scopes: Scope[] = [{ name: 'platform', access: { tenantId: null, platform: true, analyst: true, none: false, breach: false } }]
  companies.forEach((t, i) => scopes.push({ name: `company-${i + 1}-analyst`, access: { tenantId: t, platform: false, analyst: true, none: false, breach: false } }))
  if (companies[0]) scopes.push({ name: 'company-1-viewer', access: { tenantId: companies[0], platform: false, analyst: false, none: false, breach: false } })
  return scopes
}

/** Every result set of `wrangler d1 execute --json` (one per statement), or null if it failed or is not JSON. */
export function parseD1Sets(raw: string): Row[][] | null {
  try {
    const parsed = JSON.parse(raw.slice(Math.max(0, raw.indexOf('[')))) as Array<{ results?: Row[]; success?: boolean }>
    return Array.isArray(parsed) && parsed.every(p => p.success && Array.isArray(p.results)) ? parsed.map(p => p.results!) : null
  } catch { return null }
}

/** The keys of `wrangler vectorize query --json` matches, best first (metadata.key; a non-string is dropped). */
export function parseQueryKeys(raw: string): string[] | null {
  try {
    const at = raw.search(/[[{]/)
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
const hash = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 12)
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
  'A fixture question\'s fused overlap is the mean over the scopes. Keys unknown to Neon (written after its snapshot) are reported as unknownToNeon, not as leaks.',
]

interface ProbeRow {
  scope: string
  kind: 'fixture' | 'title' | 'semantic'
  id: string
  keyword?: { neon: number; d1: number; overlap40: number }
  semantic?: { neon: number; d1: number; overlap40: number; neonSelf: boolean; d1Self: boolean }
  /** Absent for a title keyword probe: the semantic probe of the same node measures its fused list. */
  fused?: { neon: number; d1: number; overlap12: number }
}

export interface ProbeResult {
  report: ProbeReport
  gate: { pass: boolean; failures: string[] }
  probes: ProbeRow[]
  unknownToNeon: number
  skipped: { noKeywords: number; noFilter: number }
  scopes: string[]
  notes: string[]
}

export async function runProbe(deps: ProbeDeps): Promise<ProbeResult> {
  const index = INDEX[deps.target]
  const pg = deps.pg
  const wrangler = (args: string[], what: string): string => {
    const r = deps.run(args)
    if (!r.ok) throw new Refuse(`${what} failed`)
    return r.raw
  }
  /** Statements (already rendered) go through a temp `--file`, never a command line; one result set per statement. */
  function d1Batch(statements: string[], what: string): Row[][] {
    const out: Row[][] = []
    for (let i = 0; i < statements.length; i += CHUNK) {
      const part = statements.slice(i, i + CHUNK)
      const dir = mkdtempSync(path.join(deps.tmpBase, 'umeagleeye-probe-'))
      try {
        const file = path.join(dir, 'probe.sql')
        writeFileSync(file, part.map(s => `${s};`).join('\n') + '\n')
        const sets = parseD1Sets(wrangler(['d1', 'execute', deps.d1Name, '--remote', '--json', '--file', file, '--yes'], what))
        if (!sets || sets.length !== part.length) throw new Refuse(`${what} returned ${sets ? sets.length : 'no'} result set(s) for ${part.length} statement(s)`)
        out.push(...sets)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    }
    return out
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
  const skipped = { noKeywords: 0, noFilter: 0 }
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

    // 3. Keyword: Neon in sequence, D1 in file batches.
    const live = texts.map(t => ({ t, pgq: pg.keywordQuery(t.text), fts: ftsQuery(t.text) })).filter(x => {
      if (x.pgq || x.fts) return true
      skipped.noKeywords++
      return false
    })
    const neonKw: string[][] = []
    for (const x of live) neonKw.push(x.pgq ? await neonKeys(pg.keywordSql(a, x.pgq, null)) : [])
    const kwStmts = live.filter(x => x.fts).map(x => renderStatement(d1KeywordStmt(a, x.fts!)))
    const kwSets = kwStmts.length ? d1Batch(kwStmts, 'D1 keyword read') : []
    let at = 0
    const d1Kw: string[][] = live.map(x => (x.fts ? keysOf(kwSets[at++]!) : []))
    d1Kw.forEach(k => note(scope.name, k))
    live.forEach((x, i) => {
      const probe: ProbeRow = {
        scope: scope.name, kind: x.t.kind, id: x.t.id,
        keyword: { neon: neonKw[i]!.length, d1: d1Kw[i]!.length, overlap40: overlapAt(neonKw[i]!, d1Kw[i]!, VECTOR_TOPK) },
      }
      if (x.t.kind === 'fixture') {
        const nf = fuse([neonKw[i]!]), df = fuse([d1Kw[i]!])
        probe.fused = { neon: nf.length, d1: df.length, overlap12: overlapAt(nf, df, 12) }
      }
      probes.push(probe)
    })

    // 4. Semantic: nodes sampled across EMBEDDED_TYPES, each queried with its own stored vector.
    const sp: unknown[] = [EMBEDDED_TYPES]
    const sw = pg.accessSql(a, 'n', sp)
    const sample = (await deps.neon.query(
      `SELECT key, title FROM (SELECT n.key, n.title, row_number() OVER (PARTITION BY n.type ORDER BY md5(n.key)) AS rn FROM kg_nodes n
         WHERE ${sw} AND n.type = ANY($1::text[]) AND n.embedding IS NOT NULL) s ORDER BY rn, md5(key) LIMIT ${SEMANTIC_SAMPLE}`, sp)).rows
    const filter = vectorFilter(a)
    if (!filter) skipped.noFilter += sample.length
    const sem: Array<{ key: string; title: string; neon: string[]; hits: string[] }> = []
    for (const row of filter ? sample : []) {
      const key = String(row.key)
      const neon = await neonKeys(pg.semanticSql(a, key, null))
      const hits = parseQueryKeys(wrangler(['vectorize', 'query', index, '--vector-id', await vectorId(key), '--top-k', String(VECTOR_TOPK),
        '--return-metadata', 'all', '--filter', JSON.stringify(filter)], 'vectorize query'))
      if (!hits) throw new Refuse('vectorize query returned no matches object')
      sem.push({ key, title: String(row.title), neon, hits })
    }
    // The access re-check, as the Worker does it: one D1 read of each query's Vectorize hits; and the title keyword list for the fused list.
    const withHits = sem.filter(s => s.hits.length)
    const recheck = withHits.length ? d1Batch(withHits.map(s => renderStatement(d1RecheckStmt(a, s.hits))), 'D1 access re-check') : []
    const d1Sem = new Map<string, string[]>()
    withHits.forEach((s, i) => {
      const ok = new Set(keysOf(recheck[i]!))
      d1Sem.set(s.key, s.hits.filter(k => ok.has(k)))      // Vectorize order kept
    })
    const ftsList = sem.map(s => ftsQuery(s.title))
    const titleSets = d1Batch(ftsList.filter((x): x is string => !!x).map(x => renderStatement(d1KeywordStmt(a, x))), 'D1 keyword read')
    let t = 0
    for (const [i, s] of sem.entries()) {
      const dk = ftsList[i] ? keysOf(titleSets[t++]!) : []
      const pgq = pg.keywordQuery(s.title)
      const nk = pgq ? await neonKeys(pg.keywordSql(a, pgq, null)) : []
      const d1 = d1Sem.get(s.key) ?? []
      note(scope.name, [...d1, ...dk])
      const nf = fuse([nk, s.neon]), df = fuse([dk, d1])
      probes.push({
        scope: scope.name, kind: 'semantic', id: hash(s.key),
        semantic: { neon: s.neon.length, d1: d1.length, overlap40: overlapAt(s.neon, d1, VECTOR_TOPK), neonSelf: s.neon[0] === s.key, d1Self: d1[0] === s.key },
        fused: { neon: nf.length, d1: df.length, overlap12: overlapAt(nf, df, 12) },
      })
    }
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

  // 6. The report and the gate.
  const kwProbes = probes.filter(p => p.keyword)
  const semProbes = probes.filter(p => p.semantic)
  const fixtureMeans = deps.fixture.map(f => {
    const xs = probes.filter(p => p.kind === 'fixture' && p.id === f.id).map(p => p.fused!.overlap12)
    return { id: f.id, overlap12: xs.length ? mean(xs) : 1, ...(f.explanation ? { explanation: f.explanation } : {}) }
  })
  const selfEligible = semProbes.filter(p => p.semantic!.neonSelf)
  const report: ProbeReport = {
    leaks: leakCount,
    parity: null,
    semantic: { selfHit: { hit: selfEligible.filter(p => p.semantic!.d1Self).length, total: selfEligible.length }, overlap40: semProbes.map(p => p.semantic!.overlap40) },
    keyword: { overlap40: kwProbes.map(p => p.keyword!.overlap40) },
    fused: { overlap12: probes.flatMap(p => (p.fused ? [p.fused.overlap12] : [])), fixture: fixtureMeans },
  }
  const g = gate(report)
  const out: ProbeResult = { report, gate: g, probes, unknownToNeon, skipped, scopes: scopes.map(s => s.name), notes: PROBE_NOTES }
  const sh = report.semantic.selfHit
  deps.log(`probes: ${kwProbes.length} keyword, ${semProbes.length} semantic, ${skipped.noKeywords} skipped (no search words), ${skipped.noFilter} semantic sample(s) skipped (empty filter)`)
  deps.log(`keyword overlap@40 mean ${f2(mean(report.keyword.overlap40))} (gate >= 0.80)`)
  deps.log(`semantic overlap@40 mean ${f2(mean(report.semantic.overlap40))} (gate >= 0.95), self-hit at rank 1: ${sh.hit}/${sh.total} (gate: all)`)
  deps.log(`fused overlap@12 mean ${f2(mean(report.fused.overlap12))} (gate >= 0.80); fixture questions below 0.5: ${fixtureMeans.filter(x => x.overlap12 < 0.5).map(x => x.id).join(', ') || 'none'}`)
  deps.log(`leaks: ${leakCount} (gate: 0); keys unknown to the Neon snapshot: ${unknownToNeon}`)
  deps.log('kg-parity is gated by d1:kgparity (run it separately).')
  for (const f of g.failures) deps.log(`FAIL: ${f}`)
  deps.log(g.pass ? 'PASS' : 'FAIL')
  return out
}

/** A refused or failed step is FAIL with its message (no values) and no report. */
export async function runProbeSafe(deps: ProbeDeps): Promise<ProbeResult | null> {
  try { return await runProbe(deps) } catch (e) {
    deps.log(`FAIL: ${e instanceof Refuse ? e.message : 'unexpected error'}`)
    return null
  }
}
