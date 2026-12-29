// Applies the built system graph to D1 through wrangler: reads the stored `system:` keys, renders the writes
// (systemWrite.ts) into .sql files under the OS temp directory, runs `wrangler d1 execute --file`, deletes the folder.
// Only the staging and production app databases are accepted. Nothing from D1 reaches a command line; keys are never logged.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import type { KgEdge, KgNode } from '../../kg/extract'
import { staleKeys } from '../../kg/systemGraph'
import { parseD1Json } from './wrangler'
import { systemWriteStatements } from './systemWrite'
import { SYSTEM_D1 } from './systemArgs'

export interface ApplyDeps {
  run(args: string[]): { ok: boolean; out: string; raw: string }
  tmpBase: string
  log(line: string): void
  d1Name: string
  where: { kind: 'remote' } | { kind: 'local'; dir: string }
}
export interface ApplyInput {
  nodes: KgNode[]
  edgesFrom: Map<string, KgEdge[]>
  keep: Set<string>
  /** Stored keys under these prefixes are never deleted (a file that failed to parse built no children). */
  protectedPrefixes: string[]
}

const ALLOWED_D1 = new Set(Object.values(SYSTEM_D1))
const KEY_PAGE = 5000
/** Local wrangler 3.x/4.x rejected a --file whose statements together passed ~100 KB ("statement too long") although each was under it; one statement of up to 90 KB per file, small ones packed. */
const FILE_BYTES = 90_000

export async function applySystemGraph(i: ApplyInput, d: ApplyDeps): Promise<{ nodes: number; edges: number; stale: number }> {
  if (!ALLOWED_D1.has(d.d1Name)) throw new Error(`REFUSED: the system graph is written to ${[...ALLOWED_D1].join(' or ')} only`)
  const place = d.where.kind === 'remote' ? ['--remote'] : ['--local', '--persist-to', d.where.dir]
  const exec = (tail: string[], what: string): string => {
    const r = d.run(['d1', 'execute', d.d1Name, ...place, ...tail])
    if (!r.ok) throw new Error(`${what} failed: ${r.out.split(/\r?\n/).filter(Boolean).slice(-3).join(' | ').slice(0, 300)}`)
    return r.raw
  }
  const select = (sql: string, what: string) => {
    const rows = parseD1Json(exec(['--json', '--command', sql], what))
    if (!rows) throw new Error(`${what} returned no result`)
    return rows
  }

  const existing: string[] = []
  for (let off = 0; ; off += KEY_PAGE) {
    const rows = select(`SELECT key FROM kg_nodes WHERE substr(key, 1, 7) = 'system:' ORDER BY key LIMIT ${KEY_PAGE} OFFSET ${off}`, 'reading stored system keys')
    for (const r of rows) existing.push(String(r.key))
    if (rows.length < KEY_PAGE) break
  }
  const stale = staleKeys(existing, i.keep).filter(k => !i.protectedPrefixes.some(p => k.startsWith(p)))
  const statements = systemWriteStatements(i.nodes, i.edgesFrom, stale)

  const dir = mkdtempSync(path.join(d.tmpBase, 'umeagleeye-sysgraph-'))
  try {
    let n = 0
    for (let from = 0; from < statements.length;) {
      let bytes = 0
      let to = from
      while (to < statements.length && (to === from || bytes + Buffer.byteLength(statements[to]!) < FILE_BYTES)) bytes += Buffer.byteLength(statements[to++]!)
      const file = path.join(dir, `part-${String(n++).padStart(4, '0')}.sql`)
      writeFileSync(file, statements.slice(from, to).join(';\n') + ';\n')
      exec(['--file', file, '--yes'], `applying ${path.basename(file)}`)
      from = to
    }
    const count = Number(select(`SELECT count(*) AS n FROM kg_nodes WHERE substr(key, 1, 7) = 'system:'`, 'counting system nodes')[0]?.n)
    d.log(`applied ${statements.length} statement(s) in ${n} file(s); ${count} system node(s) stored`)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
  return { nodes: i.nodes.length, edges: [...i.edgesFrom.values()].reduce((s, e) => s + e.length, 0), stale: stale.length }
}
