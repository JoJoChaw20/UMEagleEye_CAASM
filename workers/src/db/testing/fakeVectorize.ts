// A stand-in for the Vectorize binding in tests (Vectorize has no local simulation). Cosine similarity, and the
// documented limits as errors, so a call that Cloudflare would refuse fails in the test too. `lagged` holds
// inserts, upserts and deletes until flush(), like Vectorize's asynchronous mutations.
const MAX_ID_BYTES = 64
const MAX_UPSERT = 1000
const MAX_METADATA_BYTES = 10 * 1024
const MAX_TOPK = 100
const MAX_TOPK_WITH_DATA = 50
const MAX_FILTER_BYTES = 2048
const FILTER_PROPS = ['scope', 'type', 'role_group']
const FILTER_OPS = ['$eq', '$ne', '$in', '$nin']

type Meta = Record<string, string | number | boolean | string[]>
interface Stored { values: number[]; metadata?: Meta }

const bytes = (s: string) => new TextEncoder().encode(s).length

function matches(metadata: Meta | undefined, filter: Record<string, unknown>): boolean {
  return Object.entries(filter).every(([prop, cond]) => {
    const v = metadata?.[prop]
    if (cond === null || typeof cond !== 'object') return v === cond
    return Object.entries(cond as Record<string, unknown>).every(([op, arg]) => {
      switch (op) {
        case '$eq': return v === arg
        case '$ne': return v !== arg
        case '$in': return (arg as unknown[]).includes(v)
        default: return !(arg as unknown[]).includes(v)
      }
    })
  })
}

function checkFilter(filter: Record<string, unknown>): void {
  const size = bytes(JSON.stringify(filter))
  if (size >= MAX_FILTER_BYTES) throw new Error(`Vectorize limit: filter is ${size} bytes (must be under ${MAX_FILTER_BYTES})`)
  for (const [prop, cond] of Object.entries(filter)) {
    if (!FILTER_PROPS.includes(prop)) throw new Error(`Vectorize: no metadata index on property ${prop}`)
    if (cond !== null && typeof cond === 'object') {
      for (const [op, arg] of Object.entries(cond)) {
        if (!FILTER_OPS.includes(op)) throw new Error(`Vectorize fake: operator ${op} is not supported`)
        if ((op === '$in' || op === '$nin') && !Array.isArray(arg)) throw new Error(`Vectorize: ${op} takes an array`)
      }
    }
  }
}

function cosine(a: number[], b: number[]): number {
  let dot = 0, na = 0, nb = 0
  for (let i = 0; i < a.length; i++) { dot += a[i]! * b[i]!; na += a[i]! * a[i]!; nb += b[i]! * b[i]! }
  return na === 0 || nb === 0 ? 0 : dot / Math.sqrt(na * nb)
}

export type FakeVectorize = VectorizeIndex & { flush(): void; size(): number; calls: string[] }

export function fakeVectorize(opts: { dims?: number; lagged?: boolean } = {}): FakeVectorize {
  const dims = opts.dims ?? 768
  const store = new Map<string, Stored>()
  let pending: Array<() => void> = []
  const calls: string[] = []
  const apply = (fn: () => void) => { if (opts.lagged) pending.push(fn); else fn() }

  const checkVector = (v: { id: string; values: ArrayLike<number> }) => {
    if (bytes(v.id) > MAX_ID_BYTES) throw new Error(`Vectorize limit: id is ${bytes(v.id)} bytes (max ${MAX_ID_BYTES})`)
    if (v.values.length !== dims) throw new Error(`Vectorize: wrong dimension ${v.values.length}, the index has ${dims}`)
  }

  const index = {
    calls,
    flush() { const run = pending; pending = []; for (const fn of run) fn() },
    size: () => store.size,
    async describe() { return { id: 'fake', name: 'fake', config: { dimensions: dims, metric: 'cosine' as const }, vectorsCount: store.size } },
    async upsert(vectors: VectorizeVector[]) {
      calls.push('upsert')
      if (vectors.length > MAX_UPSERT) throw new Error(`Vectorize limit: ${vectors.length} vectors in one upsert (max ${MAX_UPSERT})`)
      for (const v of vectors) {
        checkVector(v)
        if (v.metadata && bytes(JSON.stringify(v.metadata)) > MAX_METADATA_BYTES) throw new Error(`Vectorize limit: metadata over ${MAX_METADATA_BYTES} bytes`)
      }
      const copy = vectors.map((v) => ({ id: v.id, values: Array.from(v.values), metadata: v.metadata as Meta | undefined }))
      apply(() => { for (const v of copy) store.set(v.id, { values: v.values, metadata: v.metadata }) })
      return { ids: copy.map((v) => v.id), count: copy.length }
    },
    async insert(vectors: VectorizeVector[]) { return index.upsert(vectors) },
    async deleteByIds(ids: string[]) {
      calls.push('deleteByIds')
      apply(() => { for (const id of ids) store.delete(id) })
      return { ids, count: ids.length }
    },
    async getByIds(ids: string[]) {
      calls.push('getByIds')
      return ids.flatMap((id) => { const v = store.get(id); return v ? [{ id, values: v.values, metadata: v.metadata }] : [] })
    },
    async query(vector: number[] | Float32Array | Float64Array, o: VectorizeQueryOptions = {}) {
      calls.push('query')
      const topK = o.topK ?? 5
      if (vector.length !== dims) throw new Error(`Vectorize: wrong dimension ${vector.length}, the index has ${dims}`)
      const withData = o.returnValues === true || o.returnMetadata === 'all' || o.returnMetadata === true
      if (topK > (withData ? MAX_TOPK_WITH_DATA : MAX_TOPK)) throw new Error(`Vectorize limit: topK ${topK} (max ${withData ? MAX_TOPK_WITH_DATA : MAX_TOPK} here)`)
      if (o.filter) checkFilter(o.filter as Record<string, unknown>)
      const q = Array.from(vector)
      const found = [...store.entries()]
        .filter(([, v]) => !o.filter || matches(v.metadata, o.filter as Record<string, unknown>))
        .map(([id, v]) => ({ id, score: cosine(q, v.values), values: o.returnValues ? v.values : undefined, metadata: o.returnMetadata && o.returnMetadata !== 'none' ? v.metadata : undefined }))
        .sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : 1))
        .slice(0, topK)
      return { matches: found as unknown as VectorizeMatch[], count: found.length }
    },
  }
  return index as unknown as FakeVectorize
}
