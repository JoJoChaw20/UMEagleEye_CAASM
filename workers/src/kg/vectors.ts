/**
 * kg/vectors.ts — keeps the Vectorize index in step with kg_nodes.embedding. The post-load triggers queue every embedding
 * change in kg_vector_outbox (one row per node key, seq counting the changes); pushVectors sends the queued changes and
 * removes a row only when its seq is the one it read, so a change made meanwhile stays queued. The filter a search sends
 * (vectorFilter) admits exactly the nodes accessSql admits.
 */
import type { Access } from './access'
import type { Q } from './store'

export const VECTOR_DIMS = 768
export const VECTOR_TOPK = 40
export const UPSERT_CHUNK = 200
export const DELETE_CHUNK = 100
export const PUSH_LIMIT = 500

/** The vector id of a node key: base64url SHA-256, 43 characters. Keys can pass Vectorize's 64-byte id limit ("system:" keys). */
export async function vectorId(key: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key)))
  let bin = ''
  for (const b of digest) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** What the index stores beside a vector. scope is the company id, else the visibility: the CHECK (visibility = 'company') = (tenant_id IS NOT NULL) makes it unique. */
export function vectorMeta(n: { key: string; tenant_id: string | null; visibility: string; role_group: string; type: string }):
  { key: string; scope: string; type: string; role_group: string } {
  return { key: n.key, scope: n.tenant_id ?? n.visibility, type: n.type, role_group: n.role_group }
}

/**
 * The metadata filter for a query: null when nothing is visible. One namespace is read per query, so global nodes could not
 * sit next to a company's in separate namespaces; scope is a filtered property instead. Vectorize has no $or.
 */
export function vectorFilter(a: Access, types?: string[]): VectorizeVectorMetadataFilter | null {
  if (a.none) return null
  const filter: VectorizeVectorMetadataFilter = {
    scope: { $in: ['all_staff', ...(a.platform ? ['platform'] : []), ...(a.tenantId ? [a.tenantId] : [])] },
  }
  if (!a.analyst) filter.role_group = 'all'
  if (types) {
    const allowed = types.filter(t => t !== 'breach' || a.breach === true)
    if (allowed.length === 0) return null
    filter.type = { $in: allowed }
  } else if (a.breach !== true) filter.type = { $ne: 'breach' }
  return filter
}

export interface PushResult { upserted: number; deleted: number; dropped: number; left: number }

function parseEmbedding(text: unknown): number[] | null {
  if (typeof text !== 'string') return null
  try {
    const v: unknown = JSON.parse(text)
    return Array.isArray(v) && v.length === VECTOR_DIMS && v.every(x => typeof x === 'number' && Number.isFinite(x)) ? v as number[] : null
  } catch { return null }
}

/**
 * Sends up to `limit` queued vector changes to Vectorize: a node with a well-formed embedding is upserted, a node that is gone
 * or has no embedding is deleted from the index, a malformed embedding is dropped from the queue. D1 is read once and written
 * once (the delete of the pushed rows by (key, seq), plus a count). A Vectorize error leaves every row queued and returns
 * zero pushed; the caller must not treat that as progress. Logs counts only.
 */
export async function pushVectors(q: Q, env: { VECTORIZE?: VectorizeIndex }, limit = PUSH_LIMIT): Promise<PushResult> {
  const index = env.VECTORIZE
  if (!index) return { upserted: 0, deleted: 0, dropped: 0, left: 0 }
  const rows = await q(`
    SELECT o.key AS key, o.seq AS seq, n.tenant_id AS tenant_id, n.visibility AS visibility, n.role_group AS role_group, n.type AS type, n.embedding AS embedding
    FROM (SELECT key, seq FROM kg_vector_outbox ORDER BY rowid LIMIT ?1) o LEFT JOIN kg_nodes n ON n.key = o.key`, [limit])
  if (rows.length === 0) return { upserted: 0, deleted: 0, dropped: 0, left: 0 }

  const upserts: VectorizeVector[] = []
  const gone: string[] = []
  let dropped = 0
  for (const r of rows) {
    const key = String(r.key)
    if (r.type === null || r.type === undefined || r.embedding === null || r.embedding === undefined) { gone.push(await vectorId(key)); continue }
    const values = parseEmbedding(r.embedding)
    if (!values) { dropped++; continue }
    upserts.push({
      id: await vectorId(key), values,
      metadata: vectorMeta({ key, tenant_id: (r.tenant_id as string | null) ?? null, visibility: String(r.visibility), role_group: String(r.role_group), type: String(r.type) }),
    })
  }

  try {
    for (let i = 0; i < upserts.length; i += UPSERT_CHUNK) await index.upsert(upserts.slice(i, i + UPSERT_CHUNK))
    for (let i = 0; i < gone.length; i += DELETE_CHUNK) await index.deleteByIds(gone.slice(i, i + DELETE_CHUNK))
  } catch (err) {
    console.error(`[kg] vector push failed (${err instanceof Error ? err.name : 'error'}); ${rows.length} queued change(s) kept`)
    return { upserted: 0, deleted: 0, dropped: 0, left: rows.length }
  }

  const pushed = JSON.stringify(rows.map(r => [r.key, r.seq]))
  const batch = q.batch ?? (async (stmts: Array<{ text: string; params?: unknown[] }>) => { const out = []; for (const s of stmts) out.push(await q(s.text, s.params ?? [])); return out })
  const done = await batch([
    { text: `DELETE FROM kg_vector_outbox WHERE (key, seq) IN (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?1))`, params: [pushed] },
    { text: `SELECT count(*) AS n FROM kg_vector_outbox` },
  ])
  const left = Number(done[1]?.[0]?.n ?? 0)
  console.log(`[kg] vectors pushed: ${upserts.length} upserted, ${gone.length} deleted, ${dropped} dropped, ${left} left`)
  return { upserted: upserts.length, deleted: gone.length, dropped, left }
}
