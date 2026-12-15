import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { VECTOR_DIMS, vectorId } from '../../kg/vectors'
import { parseVectorizeArgs, runVectorize, type VecDeps } from './vectorRun'

const emb = JSON.stringify(Array.from({ length: VECTOR_DIMS }, (_, i) => i / 1000))
type Node = { key: string; embedding: string | null; tenant_id: string | null; visibility: string; role_group: string; type: string }
const mk = (key: string, embedding: string | null = emb): Node => ({ key, embedding, tenant_id: null, visibility: 'platform', role_group: 'analyst', type: 'doc' })

// The flags wrangler 4.91 accepts per subcommand (`wrangler vectorize <sub> --help`); its yargs is strict, so any other flag fails.
const FLAGS: Record<string, string[]> = {
  upsert: ['--file', '--batch-size', '--json'], 'list-vectors': ['--count', '--cursor', '--json'], 'list-metadata-index': ['--json'],
  info: ['--json'], get: ['--json'], 'delete-vectors': ['--ids'],
}
const D1_FLAGS = ['--remote', '--json', '--command']

/**
 * A fake wrangler: D1 rows in memory (rowid = position + 1, deleted slots keep their rowid), a Vectorize index in memory.
 * Fails the test on a flag wrangler would reject. `hook(n, state)` runs before the n-th wrangler call.
 */
function fake(nodes: Array<Node | null>, opts: { dims?: number; metric?: string; indexes?: string[]; preIds?: string[]; countLag?: number; hook?: (n: number, s: { nodes: Array<Node | null>; ids: Set<string> }) => void } = {}) {
  const calls: string[][] = []
  const ids = new Set<string>(opts.preIds ?? [])
  let lag = opts.countLag ?? 0
  const d1 = (rows: unknown[]) => JSON.stringify([{ results: rows, success: true }])
  const live = () => nodes.map((n, i) => ({ n, rid: i + 1 })).filter(x => x.n && x.n.embedding !== null) as Array<{ n: Node; rid: number }>
  const run: VecDeps['run'] = args => {
    opts.hook?.(calls.length, { nodes, ids })
    calls.push(args)
    const ok = (raw: string) => ({ ok: true, out: '', raw })
    if (args[0] === 'd1') {
      for (const a of args.filter(a => a.startsWith('--'))) assert.ok(D1_FLAGS.includes(a) || a === '--yes', `d1 execute does not take ${a}`)
      const sql = args[args.indexOf('--command') + 1] ?? ''
      if (sql.includes('integrity-check')) return ok('[]')
      if (/count\(\*\)/.test(sql)) return ok(d1([{ n: live().length }]))
      assert.ok(!/OFFSET/.test(sql), 'keyset paging, not OFFSET')
      const after = Number(/rowid > (\d+)/.exec(sql)![1])
      const lim = Number(/LIMIT (\d+)/.exec(sql)![1])
      const page = live().filter(x => x.rid > after).slice(0, lim)
      return ok(d1(sql.startsWith('SELECT rowid AS rid, key, embedding') ? page.map(x => ({ rid: x.rid, ...x.n })) : page.map(x => ({ rid: x.rid, key: x.n.key }))))
    }
    assert.equal(args[0], 'vectorize')
    const sub = args[1]!
    const allowed = FLAGS[sub]
    assert.ok(allowed, `unknown vectorize subcommand ${sub}`)
    for (const a of args.slice(3)) if (a.startsWith('--')) assert.ok(allowed.includes(a.split('=')[0]!), `wrangler vectorize ${sub} does not take ${a.split('=')[0]}`)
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
      const cur = args.find(a => a.startsWith('--cursor='))
      const start = cur ? Number(cur.slice(9)) : 0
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
const O = { target: 'staging', mode: 'fill' } as const
const sync = { target: 'staging', mode: 'sync' } as const
const verify = { target: 'staging', mode: 'verify' } as const

test('parseVectorizeArgs: production needs --confirm-production, exactly one mode, no implicit target, flags only with their mode', () => {
  assert.deepEqual(parseVectorizeArgs(['staging', '--fill']), { target: 'staging', mode: 'fill' })
  assert.throws(() => parseVectorizeArgs(['production', '--fill']), /confirm-production/)
  assert.deepEqual(parseVectorizeArgs(['production', '--confirm-production', '--verify']), { target: 'production', mode: 'verify' })
  assert.throws(() => parseVectorizeArgs(['--fill']), /staging or production/)
  assert.throws(() => parseVectorizeArgs(['staging']), /--fill|--verify|--sync/)
  assert.throws(() => parseVectorizeArgs(['staging', '--fill', '--verify']))
  assert.throws(() => parseVectorizeArgs(['staging', '--fill', '--other']))
  assert.deepEqual(parseVectorizeArgs(['staging', '--sync', '--allow-large-delete']), { target: 'staging', mode: 'sync', allowLargeDelete: true })
  assert.deepEqual(parseVectorizeArgs(['staging', '--verify', '--fts-check']), { target: 'staging', mode: 'verify', ftsCheck: true })
  assert.throws(() => parseVectorizeArgs(['staging', '--fill', '--allow-large-delete']))
  assert.throws(() => parseVectorizeArgs(['staging', '--sync', '--fts-check']))
})

test('--fill upserts every well-formed embedding in 1000-batches, then deletes the temp folder', async () => {
  const f = fake([mk('a'), mk('b'), mk('bad', '[1]')])
  assert.equal(await runVectorize(O, f.deps), true)
  const up = f.calls.find(c => c[1] === 'upsert')!
  assert.deepEqual(up.slice(0, 3), ['vectorize', 'upsert', 'umeagleeye-kg-staging'])
  assert.equal(up[3], '--file'); assert.equal(up[5], '--batch-size'); assert.equal(up[6], '1000')
  assert.equal(f.ids.size, 2)
  assert.ok(up[4]!.startsWith(f.base), 'file lives under the temp base')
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
  assert.equal(await runVectorize(O, f.deps), false)
  assert.deepEqual(readdirSync(f.base), [])
  f.done()
})

test('every remote D1 call is a SELECT, no D1 value reaches an argument, and the FTS insert is off by default', async () => {
  const f = fake([mk("k'; DROP TABLE x;--")])
  await runVectorize(sync, f.deps)
  await runVectorize(verify, f.deps)
  for (const c of f.calls.filter(c => c[0] === 'd1')) {
    assert.ok(c.includes('--remote'))
    assert.match(c[c.indexOf('--command') + 1]!, /^SELECT/)
  }
  assert.ok(!f.calls.flat().some(a => a.includes('DROP TABLE')))
  f.done()
})

test('refuses an index that is not 768/cosine', async () => {
  const f = fake([mk('a')], { dims: 1536 })
  assert.equal(await runVectorize(O, f.deps), false)
  assert.ok(!f.calls.some(c => c[1] === 'upsert'))
  const g = fake([mk('a')], { metric: 'euclidean' })
  assert.equal(await runVectorize(sync, g.deps), false)
  f.done(); g.done()
})

test('--fill and --sync refuse before the first upsert unless the metadata indexes are exactly role_group, scope, type', async () => {
  for (const mode of ['fill', 'sync'] as const) for (const indexes of [['scope', 'type'], ['scope', 'type', 'role_group', 'extra'], []]) {
    const f = fake([mk('a')], { indexes })
    assert.equal(await runVectorize({ target: 'staging', mode }, f.deps), false)
    assert.ok(!f.calls.some(c => c[1] === 'upsert' || c[1] === 'delete-vectors'), `${mode} with [${indexes}]`)
    f.done()
  }
})

test('--verify passes when index and D1 agree (count polled), fails on a missing id, extra id or wrong metadata indexes', async () => {
  const nodes = [mk('a'), mk('b')]
  const ok = fake(nodes, { countLag: 2 })
  await runVectorize(O, ok.deps)
  assert.equal(await runVectorize(verify, ok.deps), true)

  const missing = fake(nodes)
  assert.equal(await runVectorize(verify, missing.deps), false)

  const extra = fake(nodes, { preIds: ['x'.repeat(43)] })
  await runVectorize(O, extra.deps)
  assert.equal(await runVectorize(verify, extra.deps), false)

  const idx = fake(nodes)
  await runVectorize(O, idx.deps)
  const run = idx.deps.run
  idx.deps.run = a => (a[1] === 'list-metadata-index' ? { ok: true, out: '', raw: '{"metadataIndexes":[{"propertyName":"scope"},{"propertyName":"type"}]}' } : run(a))
  assert.equal(await runVectorize(verify, idx.deps), false)
  for (const x of [ok, missing, extra, idx]) x.done()
})

test('--verify runs the FTS integrity-check only with --fts-check, and says so when it skips it', async () => {
  const f = fake([mk('a')])
  await runVectorize(O, f.deps)
  f.logs.length = 0
  assert.equal(await runVectorize(verify, f.deps), true)
  assert.ok(!f.calls.some(c => c.join(' ').includes('integrity-check')))
  assert.match(f.logs.join('\n'), /FTS integrity-check skipped/)
  assert.equal(await runVectorize({ ...verify, ftsCheck: true }, f.deps), true)
  assert.ok(f.calls.some(c => c.join(' ').includes('integrity-check')))
  f.done()
})

test('--verify gives up polling the count after 5 minutes', async () => {
  const f = fake([mk('a')], { countLag: 1_000_000 })
  await runVectorize(O, f.deps)
  let slept = 0
  f.deps.sleep = async ms => { slept += ms }
  assert.equal(await runVectorize(verify, f.deps), false)
  assert.ok(slept >= 300_000 && slept <= 330_000, String(slept))
  f.done()
})

test('--sync upserts every embedded node and deletes extra ids (including a stale vector of a malformed embedding) in chunks of 100', async () => {
  const stale = await vectorId('bad')
  const strays = Array.from({ length: 250 }, (_, i) => `s${String(i).padStart(3, '0')}${'A'.repeat(39)}`)
  const nodes = [mk('a'), mk('bad', 'oops'), ...Array.from({ length: 300 }, (_, i) => mk(`n${i}`))]
  const f = fake(nodes, { preIds: [stale, ...strays] })
  assert.equal(await runVectorize({ ...sync, allowLargeDelete: true }, f.deps), true)
  const dels = f.calls.filter(c => c[1] === 'delete-vectors')
  assert.deepEqual(dels.map(d => d.filter(a => a.startsWith('--ids=')).length), [100, 100, 51])
  assert.ok(!f.ids.has(stale) && f.ids.has(await vectorId('a')) && f.ids.size === 301)
  f.done()
})

test('--sync does not pass an id that is not a 43-character hash to delete-vectors', async () => {
  const f = fake([mk('a')], { preIds: ['--evil', 'ok'] })
  assert.equal(await runVectorize({ ...sync, allowLargeDelete: true }, f.deps), false)
  assert.ok(!f.calls.some(c => c[1] === 'delete-vectors'))
  f.done()
})

test('--sync keeps a vector pushed after the index was listed, and one whose embedding was briefly absent from the first read', async () => {
  const nodes: Array<Node | null> = Array.from({ length: 12 }, (_, i) => mk(`n${i}`))
  const idLate = await vectorId('late')
  const stray = 'z'.repeat(43)
  const f = fake(nodes, {
    preIds: [stray, await vectorId('n0')],
    hook: (n, s) => {
      const upserted = f.calls.some(c => c[1] === 'upsert')
      if (n === 3) s.nodes[0]!.embedding = null // n0 is in the index, but D1 shows no embedding during the first read
      if (n === 4) { s.nodes.push(mk('late')); s.ids.add(idLate) } // the Worker embeds and pushes a new node during the run
      if (upserted && s.nodes[0]!.embedding === null) s.nodes[0]!.embedding = emb // n0 is back for the second read
    },
  })
  assert.equal(await runVectorize({ ...sync, allowLargeDelete: true }, f.deps), true)
  assert.ok(f.ids.has(idLate), 'late-pushed vector survives')
  assert.ok(f.ids.has(await vectorId('n0')), 'a vector absent from only one read survives')
  assert.ok(!f.ids.has(stray), 'a real extra is deleted')
  f.done()
})

test('--sync: a row that loses its embedding mid-paging does not make later rows look missing', async () => {
  const nodes: Array<Node | null> = Array.from({ length: 450 }, (_, i) => mk(`n${i}`))
  let pages = 0
  const f = fake(nodes, {
    hook: (_n, s) => {
      if (pages === 2) s.nodes[5]!.embedding = null // after page 1 was read, an earlier row leaves the set
    },
  })
  const run = f.deps.run
  f.deps.run = a => { if (a[0] === 'd1' && a.join(' ').includes('SELECT rowid AS rid, key, embedding')) pages++; return run(a) }
  // every id is already in the index: a row wrongly skipped by the paging would be deleted as an extra
  for (const n of nodes) f.ids.add(await vectorId(n!.key))
  assert.equal(await runVectorize({ ...sync, allowLargeDelete: true }, f.deps), true)
  for (const n of nodes) assert.ok(f.ids.has(await vectorId(n!.key)), 'no valid vector deleted')
  f.done()
})

test('--sync refuses to delete anything when D1 shows no embedded nodes but the index is not empty', async () => {
  const f = fake([mk('a', null)], { preIds: ['q'.repeat(43)] })
  assert.equal(await runVectorize({ ...sync, allowLargeDelete: true }, f.deps), false)
  assert.ok(!f.calls.some(c => c[1] === 'delete-vectors'))
  assert.equal(f.ids.size, 1)
  f.done()
})

test('--sync refuses an oversized delete (over 10% of the index or 1000 ids) without --allow-large-delete', async () => {
  const nodes = Array.from({ length: 10 }, (_, i) => mk(`n${i}`))
  const f = fake(nodes, { preIds: ['a'.repeat(43), 'b'.repeat(43), 'c'.repeat(43)] })
  assert.equal(await runVectorize(sync, f.deps), false)
  assert.ok(!f.calls.some(c => c[1] === 'delete-vectors'))
  assert.match(f.logs.join('\n'), /--allow-large-delete/)
  // one extra in an index of one: ceil(10%) = 1, allowed
  const g = fake(nodes, { preIds: ['a'.repeat(43)] })
  assert.equal(await runVectorize(sync, g.deps), true)
  f.done(); g.done()
})

test('a list-vectors cursor is passed as --cursor=<value>, and one starting with - is refused', async () => {
  const many = Array.from({ length: 1500 }, (_, i) => `${String(i).padStart(4, '0')}${'B'.repeat(39)}`)
  const f = fake([mk('a')], { preIds: many })
  await runVectorize(verify, f.deps)
  assert.ok(f.calls.some(c => c.some(a => a.startsWith('--cursor='))))
  assert.ok(!f.calls.some(c => c.includes('--cursor')))
  const g = fake([mk('a')], { preIds: ['x'.repeat(43)] })
  const run = g.deps.run
  g.deps.run = a => (a[1] === 'list-vectors' ? { ok: true, out: '', raw: '{"vectors":[{"id":"x"}],"isTruncated":true,"nextCursor":"--config=/x"}' } : run(a))
  assert.equal(await runVectorize(verify, g.deps), false)
  f.done(); g.done()
})
