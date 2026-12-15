// The SQL text of a system-graph write for `wrangler d1 execute --file` (no parameters, 100,000 bytes a statement).
// Nodes and edges reuse kg/store.ts's statements, rendered; a slice that renders too large is halved until it fits.
import { edgesStatements, nodesStatements, type Stmt } from '../../kg/store'
import type { KgEdge, KgNode } from '../../kg/extract'
import { jsonChunks } from '../d1Sql'
import { SYSTEM_PREFIX } from '../../kg/systemGraph'
import { renderStatement } from './sqlRender'

const SLICE = 100
/** Writers aim under this, 10% below the 100,000-byte limit (jsonChunks(list, 90_000) in the brief). */
const FIT_BYTES = 90_000
const render = (s: Stmt): string => {
  const sql = renderStatement(s)
  if (Buffer.byteLength(sql) > FIT_BYTES) throw new Error('statement over the writer budget')
  return sql
}
/** A stale list is inlined twice in the edge delete. */
const STALE_BYTES = 40_000

function fitted<T>(items: T[], render: (part: T[]) => string[]): string[] {
  try {
    return render(items)
  } catch (err) {
    if (items.length <= 1) throw err
    const mid = items.length >> 1
    return [...fitted(items.slice(0, mid), render), ...fitted(items.slice(mid), render)]
  }
}

/** Upserts for every node, then the edge differences for every node, then the deletes of stale system keys. */
export function systemWriteStatements(nodes: KgNode[], edgesFrom: Map<string, KgEdge[]>, stale: string[]): string[] {
  const out: string[] = []
  const slices: KgNode[][] = []
  for (let i = 0; i < nodes.length; i += SLICE) slices.push(nodes.slice(i, i + SLICE))
  for (const part of slices) out.push(...fitted(part, p => nodesStatements(p, new Map()).map(render)))
  for (const part of slices) {
    out.push(...fitted(part, p => edgesStatements(p.map(n => n.key), p.flatMap(n => edgesFrom.get(n.key) ?? [])).map(render)))
  }
  const lit = `'${SYSTEM_PREFIX}'`
  const n = SYSTEM_PREFIX.length
  for (const chunk of jsonChunks(stale, STALE_BYTES)) {
    out.push(render({
      text: `DELETE FROM kg_edges WHERE (from_key IN (SELECT value FROM json_each(?1)) OR to_key IN (SELECT value FROM json_each(?1))) AND substr(from_key, 1, ${n}) = ${lit}`,
      params: [chunk],
    }))
    out.push(render({ text: `DELETE FROM kg_nodes WHERE key IN (SELECT value FROM json_each(?1)) AND substr(key, 1, ${n}) = ${lit}`, params: [chunk] }))
  }
  return out
}
