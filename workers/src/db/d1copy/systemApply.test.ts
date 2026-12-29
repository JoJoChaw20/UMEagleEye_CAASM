import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { testDb } from '../testing/sqliteDb'
import type { KgEdge, KgNode } from '../../kg/extract'
import { applySystemGraph, type ApplyDeps } from './systemApply'

const node = (key: string): KgNode => ({ key, tenantId: null, visibility: 'platform', roleGroup: 'analyst', type: 'file', title: key, body: `body of ${key}`, props: {} })

/** A fake wrangler over a testDb: `d1 execute` runs the --command or --file against it. */
function fake(t: ReturnType<typeof testDb>) {
  const calls: string[][] = []
  const files: string[] = []
  const run: ApplyDeps['run'] = args => {
    calls.push(args)
    if (args[0] !== 'd1') return { ok: false, out: 'unexpected', raw: '' }
    const f = args.indexOf('--file')
    if (f >= 0) { const sql = readFileSync(args[f + 1]!, 'utf8'); if (Buffer.byteLength(sql) > 100_000) return { ok: false, out: 'statement too long', raw: '' }; files.push(args[f + 1]!); t.raw.exec(sql); return { ok: true, out: '', raw: '' } }
    const sql = args[args.indexOf('--command') + 1]!
    return { ok: true, out: '', raw: JSON.stringify([{ results: t.raw.prepare(sql).all(), success: true }]) }
  }
  return { calls, files, run }
}

test('applySystemGraph writes through wrangler files, prunes stale system keys only, and deletes its temp folder', async () => {
  const t = testDb()
  t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, body) VALUES ('system:file:old','platform','file','t','b'), ('system:file:a','platform','file','t','old body'), ('tenant:keep','platform','file','t','b')`).run()
  const f = fake(t)
  const base = mkdtempSync(path.join(tmpdir(), 'apply-test-'))
  const nodes = [node('system:file:a'), node('system:file:b')]
  const edges = new Map<string, KgEdge[]>([['system:file:a', [{ from: 'system:file:a', to: 'system:file:b', relation: 'IMPORTS', tenantId: null }]]])
  const logs: string[] = []
  const r = await applySystemGraph({ nodes, edgesFrom: edges, keep: new Set(nodes.map(n => n.key)), protectedPrefixes: [] },
    { run: f.run, tmpBase: base, log: s => logs.push(s), d1Name: 'umeagleeye-staging', where: { kind: 'local', dir: '/x/persist' } })
  assert.deepEqual(r, { nodes: 2, edges: 1, stale: 1 })
  assert.deepEqual((t.raw.prepare(`SELECT key FROM kg_nodes ORDER BY key`).all() as Array<{ key: string }>).map(x => x.key), ['system:file:a', 'system:file:b', 'tenant:keep'])
  assert.equal((t.raw.prepare(`SELECT body FROM kg_nodes WHERE key='system:file:a'`).get() as { body: string }).body, 'body of system:file:a')
  assert.deepEqual(readdirSync(base), [], 'temp folder removed')
  assert.ok(f.files.every(p => p.startsWith(base)))
  for (const c of f.calls) { assert.ok(c.includes('--local')); assert.ok(!c.includes('--remote')); assert.equal(c[c.indexOf('--persist-to') + 1], '/x/persist') }
  assert.ok(!logs.join('\n').includes('system:file:'), 'no keys printed')
  rmSync(base, { recursive: true, force: true }); t.close()
})

test('applySystemGraph protects keys under protected prefixes and deletes the temp folder when wrangler fails', async () => {
  const t = testDb()
  t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, body) VALUES ('system:route:x','platform','route','t','b')`).run()
  const f = fake(t)
  const base = mkdtempSync(path.join(tmpdir(), 'apply-test-'))
  const r = await applySystemGraph({ nodes: [node('system:file:a')], edgesFrom: new Map(), keep: new Set(['system:file:a']), protectedPrefixes: ['system:route:'] },
    { run: f.run, tmpBase: base, log: () => {}, d1Name: 'umeagleeye-staging', where: { kind: 'local', dir: 'd' } })
  assert.equal(r.stale, 0)
  assert.equal((t.raw.prepare(`SELECT count(*) n FROM kg_nodes`).get() as { n: number }).n, 2)
  await assert.rejects(applySystemGraph({ nodes: [node('system:file:a')], edgesFrom: new Map(), keep: new Set(), protectedPrefixes: [] },
    { run: a => (a.includes('--file') ? { ok: false, out: 'boom', raw: '' } : f.run(a)), tmpBase: base, log: () => {}, d1Name: 'umeagleeye-staging', where: { kind: 'local', dir: 'd' } }))
  assert.deepEqual(readdirSync(base), [])
  rmSync(base, { recursive: true, force: true }); t.close()
})

test('applySystemGraph refuses any database but umeagleeye-staging or umeagleeye-prod, and uses --remote for a remote target', async () => {
  const t = testDb()
  const f = fake(t)
  const base = mkdtempSync(path.join(tmpdir(), 'apply-test-'))
  const deps = (d1Name: string): ApplyDeps => ({ run: f.run, tmpBase: base, log: () => {}, d1Name, where: { kind: 'remote' } })
  const o = { nodes: [node('system:file:a')], edgesFrom: new Map<string, KgEdge[]>(), keep: new Set(['system:file:a']), protectedPrefixes: [] }
  for (const bad of ['umeagleeye-other', 'umeagleeye-staging ', 'UMEAGLEEYE-PROD', '']) {
    await assert.rejects(applySystemGraph(o, deps(bad)), /REFUSED/, bad)
  }
  assert.equal(f.calls.length, 0)
  await applySystemGraph(o, deps('umeagleeye-staging'))
  await applySystemGraph(o, deps('umeagleeye-prod'))
  assert.ok(f.calls.some(c => c.includes('umeagleeye-prod')))
  assert.ok(f.calls.every(c => c.includes('--remote') && !c.includes('--local')))
  rmSync(base, { recursive: true, force: true }); t.close()
})

test('applySystemGraph packs files by bytes, not characters (non-ASCII text)', async () => {
  const t = testDb()
  const f = fake(t)
  const base = mkdtempSync(path.join(tmpdir(), 'apply-test-'))
  // 3-byte characters: 100 nodes of ~9 KB of text each is ~27 KB in bytes but ~9 K characters
  const nodes = Array.from({ length: 100 }, (_, i) => ({ ...node(`system:file:u${i}`), body: '€'.repeat(9000) }))
  await applySystemGraph({ nodes, edgesFrom: new Map(), keep: new Set(nodes.map(n => n.key)), protectedPrefixes: [] },
    { run: f.run, tmpBase: base, log: () => {}, d1Name: 'umeagleeye-staging', where: { kind: 'local', dir: 'd' } })
  assert.ok(f.files.length > 1)
  assert.equal((t.raw.prepare(`SELECT count(*) n FROM kg_nodes`).get() as { n: number }).n, 100)
  rmSync(base, { recursive: true, force: true }); t.close()
})
