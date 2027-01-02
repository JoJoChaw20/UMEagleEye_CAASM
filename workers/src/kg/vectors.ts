/**
 * kg/vectors.ts — keeps the Vectorize index in step with kg_nodes.embedding. The post-load triggers queue every embedding
 * change in kg_vector_outbox (one row per node key, seq counting the changes); pushVectors sends the queued changes and
 * removes a row only when its seq is the one it read, so a change made meanwhile stays queued. The filter a search sends
 * (vectorFilter) admits exactly the nodes accessSql admits.
 */
import type { Access } from './access'
import { TENANT_TYPES } from './typeAccess'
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
  // The company types this role may not read (kg/typeAccess.ts) are left out. $nin, not $in, so shared nodes of any
  // type stay in (they are not a closed list). An unknown company type passes here; the SQL re-check hides it.
  const denied = [...TENANT_TYPES.filter(t => !a.types?.includes(t)), ...(a.breach === true ? [] : ['breach'])]
  const unique = [...new Set(denied)]
  if (types) {
    const kept = types.filter(t => !unique.includes(t))
    if (kept.length === 0) return null
    filter.type = { $in: kept }
  } else if (unique.length === 1) filter.type = { $ne: unique[0]! }
  else if (unique.length) filter.type = { $nin: unique }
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

/** Extra Vectorize calls one push may spend isolating a rejected vector (3 normal calls for 500 rows). */
export const SPLIT_BUDGET = 24

interface SplitState { extra: number; ok: boolean; outage: boolean; failedChunks: number }

/**
 * Sends one chunk. On an error it retries in halves, down to single items, so one rejected vector cannot hold back the
 * others; the ids of what still failed go in `failed`. Nothing succeeding at all means an outage: stop splitting at once.
 * The retry spends at most SPLIT_BUDGET extra calls; whatever it does not reach counts as failed and stays queued.
 */
async function sendSplit<T>(items: T[], send: (part: T[]) => Promise<unknown>, idOf: (item: T) => string, failed: Set<string>, st: SplitState): Promise<void> {
  try { await send(items); st.ok = true; return } catch {
    if (st.outage || items.length === 1 || st.extra + 2 > SPLIT_BUDGET) {
      st.failedChunks++
      for (const it of items) failed.add(idOf(it))
      return
    }
    st.extra += 2
    const mid = items.length >> 1
    await sendSplit(items.slice(0, mid), send, idOf, failed, st)
    await sendSplit(items.slice(mid), send, idOf, failed, st)
    if (!st.ok) st.outage = true
  }
}

/**
 * Sends up to `limit` queued vector changes to Vectorize: a node with a well-formed embedding is upserted, a node that is gone
 * or has no embedding is deleted from the index, and a malformed embedding is dropped from the queue and its id deleted from the
 * index (so no older vector of it survives). D1 is read once and written once (the delete of the pushed rows by (key, seq),
 * plus a count). A chunk Vectorize rejects is retried in halves (sendSplit), so one poison vector does not stall the rest; the
 * rows of chunks that still fail stay queued. When nothing at all is pushed the caller must not treat it as progress. Logs counts only.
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
  const rowId: string[] = []          // the vector id of each queued row, same order as rows
  const malformed = new Set<string>() // ids of rows whose embedding was malformed
  for (const r of rows) {
    const key = String(r.key)
    const id = await vectorId(key)
    rowId.push(id)
    if (r.type === null || r.type === undefined || r.embedding === null || r.embedding === undefined) { gone.push(id); continue }
    const values = parseEmbedding(r.embedding)
    if (!values) { malformed.add(id); gone.push(id); continue }
    upserts.push({
      id, values,
      metadata: vectorMeta({ key, tenant_id: (r.tenant_id as string | null) ?? null, visibility: String(r.visibility), role_group: String(r.role_group), type: String(r.type) }),
    })
  }

  const failed = new Set<string>()
  const st: SplitState = { extra: 0, ok: false, outage: false, failedChunks: 0 }
  for (let i = 0; i < upserts.length; i += UPSERT_CHUNK) await sendSplit(upserts.slice(i, i + UPSERT_CHUNK), part => index.upsert(part), v => v.id, failed, st)
  for (let i = 0; i < gone.length; i += DELETE_CHUNK) await sendSplit(gone.slice(i, i + DELETE_CHUNK), part => index.deleteByIds(part), id => id, failed, st)

  const sent = rows.filter((_, i) => !failed.has(rowId[i]!))
  if (st.failedChunks > 0) console.error(`[kg] vector push: ${st.failedChunks} chunk(s) failed after splitting, ${rows.length - sent.length} queued change(s) kept, ${st.extra} extra call(s)`)
  if (sent.length === 0) return { upserted: 0, deleted: 0, dropped: 0, left: rows.length }

  const pushed = JSON.stringify(sent.map(r => [r.key, r.seq]))
  const batch = q.batch ?? (async (stmts: Array<{ text: string; params?: unknown[] }>) => { const out = []; for (const s of stmts) out.push(await q(s.text, s.params ?? [])); return out })
  const done = await batch([
    { text: `DELETE FROM kg_vector_outbox WHERE (key, seq) IN (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?1))`, params: [pushed] },
    { text: `SELECT count(*) AS n FROM kg_vector_outbox` },
  ])
  const left = Number(done[1]?.[0]?.n ?? 0)
  const upserted = upserts.filter(v => !failed.has(v.id)).length
  const dropped = [...malformed].filter(id => !failed.has(id)).length
  const deleted = gone.filter(id => !failed.has(id) && !malformed.has(id)).length
  console.log(`[kg] vectors pushed: ${upserted} upserted, ${deleted} deleted, ${dropped} dropped, ${left} left`)
  return { upserted, deleted, dropped, left }
}
