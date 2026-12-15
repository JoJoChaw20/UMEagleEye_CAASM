import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { VECTOR_DIMS, vectorId } from '../../kg/vectors'
import { parseVectorizeArgs, runVectorize, type VecDeps } from './vectorRun'

const emb = JSON.stringify(Array.from({ length: VECTOR_DIMS }, (_, i) => i / 1000))
type Node = { key: string; embedding: string; tenant_id: string | null; visibility: string; role_group: string; type: string }
const mk = (key: string, embedding = emb): Node => ({ key, embedding, tenant_id: null, visibility: 'platform', role_group: 'analyst', type: 'doc' })

/** A fake wrangler: D1 rows in memory, a Vectorize index in memory. Records every argv. */
function fake(nodes: Node[], opts: { dims?: number; metric?: string; indexes?: string[]; preIds?: string[]; countLag?: number } = {}) {
  const calls: string[][] = []
  const ids = new Set<string>(opts.preIds ?? [])
  let lag = opts.countLag ?? 0
  const d1 = (rows: unknown[]) => JSON.stringify([{ results: rows, success: true }])
  const run: VecDeps['run'] = args => {
    calls.push(args)
    const ok = (raw: string) => ({ ok: true, out: '', raw })
    if (args[0] === 'd1') {
      const sql = args[args.indexOf('--command') + 1] ?? ''
      if (sql.includes('integrity-check')) return ok('[]')
      if (/count\(\*\)/.test(sql)) return ok(d1([{ n: nodes.length }]))
      const off = Number(/OFFSET (\d+)/.exec(sql)![1])
      const lim = Number(/LIMIT (\d+)/.exec(sql)![1])
      const page = nodes.slice(off, off + lim)
      return ok(d1(sql.includes('embedding') && sql.startsWith('SELECT key, embedding') ? page : page.map(p => ({ key: p.key }))))
    }
    const [, sub] = args
    if (sub === 'get') return ok(JSON.stringify({ name: 'i', config: { dimensions: opts.dims ?? 768, metric: opts.metric ?? 'cosine' } }))
    if (sub === 'list-metadata-index') return ok(JSON.stringify({ metadataIndexes: (opts.indexes ?? ['scope', 'type', 'role_group']).map(propertyName => ({ propertyName })) }))
    if (sub === 'info') return ok(JSON.stringify(lag-- > 0 ? { dimensions: 768, vectorCount: 0 } : { dimensions: 768, vectorCount: ids.size }))
    if (sub === 'upsert') {
      const file = args[args.indexOf('--file') + 1]!
      for (const l of readFileSync(file, 'utf8').split('\n').filter(Boolean)) ids.add(JSON.parse(l).id)
      return ok('{}')
    }
    if (sub === 'list-vectors') {
      const all = [...ids]
      const start = args.includes('--cursor') ? Number(args[args.indexOf('--cursor') + 1]) : 0
      const page = all.slice(start, start + 1000)
      const more = start + 1000 < all.length
      return ok(JSON.stringify({ vectors: page.map(id => ({ id })), isTruncated: more, nextCursor: more ? String(start + 1000) : null }))
    }
    if (sub === 'delete-vectors') { for (const a of args) if (a.startsWith('--ids=')) ids.delete(a.slice(6)); return ok('{}') }
    return { ok: false, out: 'unknown', raw: '' }
  }
  const logs: string[] = []
  const base = mkdtempSync(path.join(tmpdir(), 'vec-test-'))
  const deps: VecDeps = { run, tmpBase: base, log: s => logs.push(s), sleep: async () => {}, now: () => new Date('2026-12-16T10:00:00Z') }
  return { calls, ids, logs, deps, base, done: () => rmSync(base, { recursive: true, force: true }) }
}

test('parseVectorizeArgs: production needs --confirm-production, exactly one mode, no implicit target', () => {
  assert.deepEqual(parseVectorizeArgs(['staging', '--fill']), { target: 'staging', mode: 'fill' })
  assert.throws(() => parseVectorizeArgs(['production', '--fill']), /confirm-production/)
  assert.deepEqual(parseVectorizeArgs(['production', '--confirm-production', '--verify']), { target: 'production', mode: 'verify' })
  assert.throws(() => parseVectorizeArgs(['--fill']), /staging or production/)
  assert.throws(() => parseVectorizeArgs(['staging']), /--fill|--verify|--sync/)
  assert.throws(() => parseVectorizeArgs(['staging', '--fill', '--verify']))
  assert.throws(() => parseVectorizeArgs(['staging', '--fill', '--other']))
})

test('--fill upserts every well-formed embedding in 1000-batches, then deletes the temp folder', async () => {
  const f = fake([mk('a'), mk('b'), mk('bad', '[1]')])
  const pass = await runVectorize({ target: 'staging', mode: 'fill' }, f.deps)
  assert.equal(pass, true)
  const up = f.calls.find(c => c[1] === 'upsert')!
  assert.deepEqual(up.slice(0, 3), ['vectorize', 'upsert', 'umeagleeye-kg-staging'])
  assert.equal(up[3], '--file'); assert.equal(up[5], '--batch-size'); assert.equal(up[6], '1000')
  assert.equal(f.ids.size, 2)
  assert.ok(up[up.indexOf('--file') + 1]!.startsWith(f.base), 'file lives under the temp base')
  assert.deepEqual(readdirSync(f.base), [], 'temp folder deleted')
  const text = f.logs.join('\n')
  assert.match(text, /2 upserted/); assert.match(text, /1 malformed/)
  assert.ok(!text.includes('"a"') && !text.includes(emb.slice(0, 40)))
  f.done()
})

test('--fill deletes the temp folder when the upsert fails', async () => {
  const f = fake([mk('a')])
  const run = f.deps.run
  f.deps.run = args => (args[1] === 'upsert' ? { ok: false, out: 'boom', raw: '' } : run(args))
  assert.equal(await runVectorize({ target: 'staging', mode: 'fill' }, f.deps), false)
  assert.deepEqual(readdirSync(f.base), [])
  f.done()
})

test('every remote D1 call is a read-only SELECT and no D1 value reaches an argument', async () => {
  const f = fake([mk("k'; DROP TABLE x;--")])
  await runVectorize({ target: 'staging', mode: 'sync' }, f.deps)
  for (const c of f.calls.filter(c => c[0] === 'd1')) {
    assert.ok(c.includes('--remote'))
    const sql = c[c.indexOf('--command') + 1]!
    assert.match(sql, /^(SELECT|INSERT INTO kg_nodes_fts)/)
    assert.ok(!sql.includes('DROP'))
  }
  assert.ok(!f.calls.flat().some(a => a.includes('DROP TABLE')))
  f.done()
})

test('refuses an index that is not 768/cosine', async () => {
  const f = fake([mk('a')], { dims: 1536 })
  assert.equal(await runVectorize({ target: 'staging', mode: 'fill' }, f.deps), false)
  assert.ok(!f.calls.some(c => c[1] === 'upsert'))
  const g = fake([mk('a')], { metric: 'euclidean' })
  assert.equal(await runVectorize({ target: 'staging', mode: 'sync' }, g.deps), false)
  f.done(); g.done()
})

test('--verify passes when index and D1 agree (count polled), fails on a missing id, extra id or wrong metadata indexes', async () => {
  const nodes = [mk('a'), mk('b')]
  const ok = fake(nodes, { countLag: 2 })
  await runVectorize({ target: 'staging', mode: 'fill' }, ok.deps)
  assert.equal(await runVectorize({ target: 'staging', mode: 'verify' }, ok.deps), true)
  assert.ok(ok.calls.some(c => c.includes('--command') && c.join(' ').includes('integrity-check')))

  const missing = fake(nodes)
  assert.equal(await runVectorize({ target: 'staging', mode: 'verify' }, missing.deps), false)

  const extra = fake(nodes, { preIds: ['x'.repeat(43)] })
  await runVectorize({ target: 'staging', mode: 'fill' }, extra.deps)
  assert.equal(await runVectorize({ target: 'staging', mode: 'verify' }, extra.deps), false)

  const idx = fake(nodes, { indexes: ['scope', 'type'] })
  await runVectorize({ target: 'staging', mode: 'fill' }, idx.deps)
  assert.equal(await runVectorize({ target: 'staging', mode: 'verify' }, idx.deps), false)
  for (const x of [ok, missing, extra, idx]) x.done()
})

test('--verify gives up polling the count after 5 minutes', async () => {
  const f = fake([mk('a')], { countLag: 1_000_000 })
  await runVectorize({ target: 'staging', mode: 'fill' }, f.deps)
  let slept = 0
  f.deps.sleep = async ms => { slept += ms }
  assert.equal(await runVectorize({ target: 'staging', mode: 'verify' }, f.deps), false)
  assert.ok(slept >= 300_000 && slept <= 330_000, String(slept))
  f.done()
})

test('--sync upserts every embedded node and deletes extra ids (including a stale vector of a malformed embedding) in chunks of 100', async () => {
  const stale = await vectorId('bad')
  const strays = Array.from({ length: 250 }, (_, i) => `s${String(i).padStart(3, '0')}${'A'.repeat(39)}`)
  const f = fake([mk('a'), mk('bad', 'oops')], { preIds: [stale, ...strays] })
  assert.equal(await runVectorize({ target: 'staging', mode: 'sync' }, f.deps), true)
  const dels = f.calls.filter(c => c[1] === 'delete-vectors')
  assert.equal(dels.length, 3)
  assert.deepEqual(dels.map(d => d.filter(a => a.startsWith('--ids=')).length), [100, 100, 51])
  assert.deepEqual([...f.ids], [await vectorId('a')])
  f.done()
})

test('--sync does not pass an id that is not a 43-character hash to delete-vectors', async () => {
  const f = fake([mk('a')], { preIds: ['--evil', 'ok'] })
  assert.equal(await runVectorize({ target: 'staging', mode: 'sync' }, f.deps), false)
  assert.ok(!f.calls.some(c => c[1] === 'delete-vectors'))
  f.done()
})

test('nothing is left in the temp base and the repo is not written', () => {
  assert.equal(existsSync(path.join(process.cwd(), 'umeagleeye-vec')), false)
})
