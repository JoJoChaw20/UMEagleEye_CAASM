// Pure block hashing and diff planning for the Neon -> D1 catch-up copy. Rows are keyed by pkLiteral
// with a rowHash; Neon's sorted rows define the blocks, D1 rows are assigned by Neon's key ranges, and
// only blocks whose digests differ are diffed row by row.
import { createHash } from 'node:crypto'

export const BLOCK_ROWS = 1000

export interface KeyedRow { pk: string; hash: string; parts?: string[] }

export interface TablePlan {
  table: string
  neonRows: number
  d1Rows: number
  blocks: number
  differing: number[]
  upsertPks: Set<string>
  /** The upsert keys whose row already exists in D1 (an update, which can free a unique slot). */
  existingPks: Set<string>
  deletes: string[][]
  upserts: number
  deleteCount: number
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

export function sortRows(rows: KeyedRow[]): KeyedRow[] {
  return [...rows].sort((a, b) => cmp(a.pk, b.pk) || cmp(a.hash, b.hash))
}

export function blockDigest(rows: KeyedRow[]): string {
  return createHash('sha256').update(rows.map((r) => r.pk + '\t' + r.hash).join('\n'), 'utf8').digest('hex')
}

export function planTable(table: string, neon: KeyedRow[], d1: KeyedRow[], size = BLOCK_ROWS): TablePlan {
  const n = sortRows(neon)
  const d = sortRows(d1)
  const blocks = Math.max(1, Math.ceil(n.length / size))
  const neonBlocks: KeyedRow[][] = Array.from({ length: blocks }, (_, k) => n.slice(k * size, (k + 1) * size))
  const d1Blocks: KeyedRow[][] = Array.from({ length: blocks }, () => [])
  let k = 0
  for (const r of d) {
    // Rows up to a block's last key belong to it; rows past the last key stay in the last block.
    while (k < blocks - 1 && r.pk > neonBlocks[k]![neonBlocks[k]!.length - 1]!.pk) k++
    d1Blocks[k]!.push(r)
  }
  const neonPks = new Set(n.map((r) => r.pk))
  const differing: number[] = []
  const upsertPks = new Set<string>()
  const existingPks = new Set<string>()
  const deletes: string[][] = []
  for (let b = 0; b < blocks; b++) {
    const nb = neonBlocks[b]!
    const db = d1Blocks[b]!
    if (blockDigest(nb) === blockDigest(db)) continue
    differing.push(b + 1)
    const d1ByPk = new Map<string, string[]>()
    for (const r of db) (d1ByPk.get(r.pk) ?? d1ByPk.set(r.pk, []).get(r.pk)!).push(r.hash)
    const neonByPk = new Map<string, string[]>()
    for (const r of nb) (neonByPk.get(r.pk) ?? neonByPk.set(r.pk, []).get(r.pk)!).push(r.hash)
    for (const [pk, hashes] of neonByPk) {
      const have = d1ByPk.get(pk)
      if (!have || have.join('\n') !== hashes.join('\n')) { upsertPks.add(pk); if (have) existingPks.add(pk) }
    }
    for (const r of db) if (!neonPks.has(r.pk)) deletes.push(r.parts ?? [r.pk])
  }
  return {
    table, neonRows: n.length, d1Rows: d.length, blocks, differing, upsertPks, existingPks, deletes,
    upserts: upsertPks.size, deleteCount: deletes.length,
  }
}
