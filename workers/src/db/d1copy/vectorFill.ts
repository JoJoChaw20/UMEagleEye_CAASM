// Pure helpers for filling, verifying and syncing the Vectorize index from D1's embeddings (scripts/d1/vectorize.ts).
import { VECTOR_DIMS, vectorId, vectorMeta } from '../../kg/vectors'

export interface EmbeddedRow { key: string; embedding: string; tenant_id: string | null; visibility: string; role_group: string; type: string }

function wellFormedVector(text: unknown): number[] | null {
  if (typeof text !== 'string') return null
  try {
    const v: unknown = JSON.parse(text)
    return Array.isArray(v) && v.length === VECTOR_DIMS && v.every(x => typeof x === 'number' && Number.isFinite(x)) ? v as number[] : null
  } catch { return null }
}

/** One NDJSON line per well-formed row ({id, values, metadata}); a malformed embedding is counted in `bad`, not written. */
export async function ndjsonLines(rows: EmbeddedRow[]): Promise<{ lines: string[]; bad: number }> {
  const lines: string[] = []
  let bad = 0
  for (const r of rows) {
    const values = wellFormedVector(r.embedding)
    if (!values) { bad++; continue }
    lines.push(JSON.stringify({ id: await vectorId(r.key), values, metadata: vectorMeta(r) }))
  }
  return { lines, bad }
}

export function diffIds(expected: Set<string>, present: Set<string>): { missing: string[]; extra: string[] } {
  return { missing: [...expected].filter(i => !present.has(i)), extra: [...present].filter(i => !expected.has(i)) }
}

function json(text: string): unknown {
  const at = text.search(/[[{]/)
  if (at < 0) throw new Error('no JSON in wrangler output')
  return JSON.parse(text.slice(at))
}

/** `vectorize info --json` (dimensions, vectorCount) or `get --json` (config.dimensions, config.metric); metric is '' when absent. */
export function parseIndexInfo(text: string): { dimensions: number; metric: string; vectorCount: number } {
  const j = json(text) as { dimensions?: number; vectorCount?: number; vectorsCount?: number; metric?: string; config?: { dimensions?: number; metric?: string } }
  return {
    dimensions: Number(j.dimensions ?? j.config?.dimensions ?? NaN),
    metric: String(j.metric ?? j.config?.metric ?? ''),
    vectorCount: Number(j.vectorCount ?? j.vectorsCount ?? 0),
  }
}

/** Property names of `vectorize list-metadata-index --json`, sorted. */
export function parseMetadataIndexes(text: string): string[] {
  const j = json(text) as { metadataIndexes?: Array<{ propertyName: string }> } | Array<{ propertyName: string }>
  const list = Array.isArray(j) ? j : j.metadataIndexes ?? []
  return list.map(m => String(m.propertyName)).sort()
}

/** One page of `vectorize list-vectors --json`: the ids and the cursor of the next page (null on the last). */
export function parseVectorList(text: string): { ids: string[]; cursor: string | null } {
  const j = json(text) as { vectors?: Array<{ id: string }>; isTruncated?: boolean; nextCursor?: string | null }
  return { ids: (j.vectors ?? []).map(v => String(v.id)), cursor: j.isTruncated && j.nextCursor ? String(j.nextCursor) : null }
}
