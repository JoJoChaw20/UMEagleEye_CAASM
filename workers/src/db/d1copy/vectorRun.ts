// The logic of `npm run d1:vectorize` (scripts/d1/vectorize.ts): fill, verify or sync the Vectorize index from D1's
// embeddings, through wrangler. Every wrangler call goes through deps.run (an argv array), so tests inject a fake.
// D1 is only read (SELECT, plus the FTS integrity-check). Rows, keys and vectors are never printed: counts and PASS/FAIL only.
// No value read from D1 is put on a command line; vector ids read from the index must be 43-character hashes first.
import { appendFileSync, mkdtempSync, rmSync } from 'node:fs'
import path from 'node:path'
import { parseD1Json } from './wrangler'
import { diffIds, ndjsonLines, parseIndexInfo, parseMetadataIndexes, parseVectorList, type EmbeddedRow } from './vectorFill'
import { VECTOR_DIMS, vectorId } from '../../kg/vectors'

export type VecTarget = 'staging' | 'production'
export type VecMode = 'fill' | 'verify' | 'sync'
export interface VecDeps {
  run(args: string[]): { ok: boolean; out: string; raw: string }
  tmpBase: string
  log(line: string): void
  sleep(ms: number): Promise<void>
  now(): Date
}

const INDEX = { staging: 'umeagleeye-kg-staging', production: 'umeagleeye-kg-prod' } as const
const D1 = { staging: 'umeagleeye-staging', production: 'umeagleeye-prod' } as const
const PAGE = 200
const KEY_PAGE = 1000
const DELETE_CHUNK = 100
const POLL_MS = 10_000
const POLL_LIMIT_MS = 300_000
const ID_RE = /^[A-Za-z0-9_-]{43}$/
const CURSOR_RE = /^[A-Za-z0-9_\-=.+/]{1,512}$/

export function parseVectorizeArgs(argv: string[]): { target: VecTarget; mode: VecMode } {
  const [target, ...rest] = argv
  if (target !== 'staging' && target !== 'production') throw new Error('first argument must be staging or production')
  const modes = rest.filter(a => a === '--fill' || a === '--verify' || a === '--sync')
  const unknown = rest.filter(a => !['--fill', '--verify', '--sync', '--confirm-production'].includes(a))
  if (unknown.length) throw new Error(`unknown argument ${unknown[0]}`)
  if (modes.length !== 1) throw new Error('give exactly one of --fill, --verify, --sync')
  if (target === 'production' && !rest.includes('--confirm-production')) throw new Error('production needs --confirm-production and the owner\'s OK')
  return { target, mode: modes[0]!.slice(2) as VecMode }
}

class Refuse extends Error {}

export async function runVectorize(o: { target: VecTarget; mode: VecMode }, deps: VecDeps): Promise<boolean> {
  const index = INDEX[o.target]
  const d1 = D1[o.target]
  const say = (s: string) => deps.log(`[${o.target} ${o.mode}] ${s}`)

  const wrangler = (args: string[], what: string) => {
    const r = deps.run(args)
    if (!r.ok) throw new Refuse(`${what} failed`)
    return r.raw
  }
  const d1Rows = (sql: string, what: string): Record<string, unknown>[] => {
    const rows = parseD1Json(wrangler(['d1', 'execute', d1, '--remote', '--json', '--command', sql], what))
    if (!rows) throw new Refuse(`${what} returned no rows object`)
    return rows
  }
  const embeddedCount = () => Number(d1Rows('SELECT count(*) AS n FROM kg_nodes WHERE embedding IS NOT NULL', 'D1 count')[0]?.n)

  /** D1's embedded nodes in pages of PAGE by rowid. OFFSET counts pages, so no D1 value feeds the next command. */
  async function* embeddedPages(): AsyncGenerator<EmbeddedRow[]> {
    for (let off = 0; ; off += PAGE) {
      const rows = d1Rows(`SELECT key, embedding, tenant_id, visibility, role_group, type FROM kg_nodes WHERE embedding IS NOT NULL ORDER BY rowid LIMIT ${PAGE} OFFSET ${off}`, 'D1 page read') as unknown as EmbeddedRow[]
      if (rows.length) yield rows
      if (rows.length < PAGE) return
    }
  }
  async function d1KeyIds(): Promise<Set<string>> {
    const ids = new Set<string>()
    for (let off = 0; ; off += KEY_PAGE) {
      const rows = d1Rows(`SELECT key FROM kg_nodes WHERE embedding IS NOT NULL ORDER BY rowid LIMIT ${KEY_PAGE} OFFSET ${off}`, 'D1 key read')
      for (const r of rows) ids.add(await vectorId(String(r.key)))
      if (rows.length < KEY_PAGE) return ids
    }
  }
  function indexIds(): Set<string> {
    const ids = new Set<string>()
    let cursor: string | null = null
    do {
      const args = ['vectorize', 'list-vectors', index, '--count', '1000', ...(cursor ? ['--cursor', cursor] : []), '--json']
      const page = parseVectorList(wrangler(args, 'list-vectors'))
      for (const i of page.ids) ids.add(i)
      if (page.cursor && !CURSOR_RE.test(page.cursor)) throw new Refuse('list-vectors returned an unusable cursor')
      cursor = page.cursor
    } while (cursor)
    return ids
  }
  function checkIndex(): void {
    const g = parseIndexInfo(wrangler(['vectorize', 'get', index, '--json'], 'vectorize get'))
    if (g.dimensions !== VECTOR_DIMS || g.metric !== 'cosine') throw new Refuse(`index is ${g.dimensions}/${g.metric || '?'}, not ${VECTOR_DIMS}/cosine`)
  }

  /** Upserts everything embedded. Returns the ids written and the malformed count. */
  async function fill(): Promise<{ ids: Set<string>; upserted: number; bad: number }> {
    const dir = mkdtempSync(path.join(deps.tmpBase, `umeagleeye-vec-${o.target}-${deps.now().toISOString().replace(/\D/g, '').slice(0, 14)}-`))
    try {
      const file = path.join(dir, 'vectors.ndjson')
      const ids = new Set<string>()
      let bad = 0
      for await (const page of embeddedPages()) {
        const { lines, bad: b } = await ndjsonLines(page)
        bad += b
        for (const l of lines) ids.add(/^\{"id":"([^"]+)"/.exec(l)![1]!)
        if (lines.length) appendFileSync(file, lines.join('\n') + '\n')
      }
      if (ids.size) wrangler(['vectorize', 'upsert', index, '--file', file, '--batch-size', '1000', '--json'], 'vectorize upsert')
      return { ids, upserted: ids.size, bad }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  try {
    checkIndex()
    if (o.mode === 'fill') {
      const r = await fill()
      say(`${r.upserted} upserted, ${r.bad} malformed skipped. Run --verify (index writes are asynchronous).`)
      return true
    }
    if (o.mode === 'sync') {
      const r = await fill()
      const { extra } = diffIds(r.ids, indexIds())
      const bad = extra.filter(i => !ID_RE.test(i))
      if (bad.length) throw new Refuse(`${bad.length} index id(s) are not 43-character hashes; nothing deleted`)
      for (let i = 0; i < extra.length; i += DELETE_CHUNK) {
        wrangler(['vectorize', 'delete-vectors', index, ...extra.slice(i, i + DELETE_CHUNK).map(id => `--ids=${id}`), '--json'], 'delete-vectors')
      }
      say(`${r.upserted} upserted, ${extra.length} extra deleted, ${r.bad} malformed skipped. PASS`)
      return true
    }

    // verify
    const failures: string[] = []
    const names = parseMetadataIndexes(wrangler(['vectorize', 'list-metadata-index', index, '--json'], 'list-metadata-index'))
    if (names.join(',') !== 'role_group,scope,type') failures.push(`metadata indexes are [${names.join(', ')}], want role_group, scope, type`)
    const want = embeddedCount()
    let have = -1
    for (let waited = 0; ; waited += POLL_MS) {
      have = parseIndexInfo(wrangler(['vectorize', 'info', index, '--json'], 'vectorize info')).vectorCount
      if (have === want || waited >= POLL_LIMIT_MS) break
      await deps.sleep(POLL_MS)
    }
    if (have !== want) failures.push(`vectorCount ${have}, D1 embedded nodes ${want}`)
    const d = diffIds(await d1KeyIds(), indexIds())
    if (d.missing.length || d.extra.length) failures.push(`${d.missing.length} id(s) missing from the index, ${d.extra.length} extra`)
    const fts = deps.run(['d1', 'execute', d1, '--remote', '--command', `INSERT INTO kg_nodes_fts(kg_nodes_fts) VALUES('integrity-check')`])
    if (!fts.ok) failures.push('kg_nodes_fts integrity-check failed')
    say(`index ${index}: ${have} vectors, D1 ${want} embedded nodes, ${d.missing.length} missing, ${d.extra.length} extra`)
    for (const f of failures) say(`FAIL: ${f}`)
    say(failures.length ? 'FAIL' : 'PASS')
    return failures.length === 0
  } catch (err) {
    say(`FAIL: ${err instanceof Refuse ? err.message : 'unexpected error'}`)
    return false
  }
}
