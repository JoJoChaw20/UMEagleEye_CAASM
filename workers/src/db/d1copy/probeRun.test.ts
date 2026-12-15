import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import type { Row } from '../../kg/extract'
import { accessSql, type Access } from '../../kg/access'
import { searchGraphDetailed } from '../../kg/retrieve'
import { vectorId } from '../../kg/vectors'
import { accessSqlPg, keywordQueryPg, keywordSqlPg, semanticSqlPg } from '../../../scripts/d1/kgSourcesPg'
import { buildScopes, d1KeywordStmt, d1RecheckStmt, parseD1Sets, parseQueryKeys, runProbe, runProbeSafe, type ProbeDeps } from './probeRun'

const A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const PG = { keywordQuery: keywordQueryPg, accessSql: accessSqlPg, keywordSql: keywordSqlPg, semanticSql: semanticSqlPg }
const D1_FLAGS = ['--remote', '--json', '--file', '--yes']
const VEC_FLAGS = ['--vector-id', '--top-k', '--return-metadata', '--filter']
const NODES: Array<{ key: string; title: string }> = [
  { key: 'asset:payroll-1', title: 'alpha payroll server' }, { key: 'asset:payroll-2', title: 'alpha payroll database' }, { key: 'doc:secret-3', title: 'bravo hostname' },
]
const VALUES = ['payroll', 'secret', ...NODES.map(n => n.key)]

interface Opts { hidden?: string[]; unknown?: string[]; failVectorize?: boolean; d1Extra?: string[] }
async function fake(o: Opts = {}) {
  const ids = new Map<string, string>()
  for (const n of NODES) ids.set(await vectorId(n.key), n.key)
  const commands: string[] = []
  const logs: string[] = []
  const files: string[] = []
  const tmpBase = mkdtempSync(path.join(tmpdir(), 'probe-test-'))
  const words = (q: string) => [...q.matchAll(/(?:'|")([^'"]+)(?:'|")/g)].map(m => m[1]!.toLowerCase())
  const match = (ws: string[]) => NODES.filter(n => ws.some(w => n.title.includes(w))).map(n => n.key)
  const deps: ProbeDeps = {
    pg: PG, target: 'staging', d1Name: 'umeagleeye-staging', tmpBase,
    fixture: [{ id: 'fx-01', text: 'alpha servers' }, { id: 'fx-02', text: '"' }, { id: 'fx-03', text: "it's bravo; DROP TABLE x" }],
    log: l => logs.push(l),
    neon: {
      async query(text, params = []) {
        if (text.includes('GROUP BY tenant_id')) return { rows: [{ id: A }] }
        if (text.includes('ORDER BY md5(n.key)')) return { rows: NODES.map(n => ({ ...n })) }
        if (text.includes('row_number()')) return { rows: NODES.map(n => ({ ...n })) }
        if (text.includes('to_tsquery')) return { rows: match(words(String(params[0]))).map(key => ({ key })) }
        if (text.includes('<=>')) { const self = String(params[0]); return { rows: [self, ...NODES.map(n => n.key).filter(k => k !== self)].map(key => ({ key })) } }
        if (text.includes('key = ANY($1::text[])')) {
          const keys = (params[0] as string[])
          const hide = text.includes('tenant_id') || text.includes('visibility')   // the access form
          return { rows: keys.filter(k => !(o.unknown ?? []).includes(k) && !(hide && (o.hidden ?? []).includes(k))).map(key => ({ key })) }
        }
        throw new Error(`fake neon: unexpected SQL ${text.slice(0, 60)}`)
      },
    },
    run(args) {
      commands.push(args.join(' '))
      if (args[0] === 'd1') {
        for (const a of args.filter(x => x.startsWith('--'))) assert.ok(D1_FLAGS.includes(a), `d1 execute does not take ${a}`)
        assert.ok(!args.includes('--command'), 'database text must not go on a command line')
        const sql = readFileSync(args[args.indexOf('--file') + 1]!, 'utf8')
        files.push(sql)
        const sets = sql.split(';\n').filter(s => s.trim()).map(s => {
          if (s.includes('kg_nodes_fts MATCH')) return match(words(/MATCH '((?:[^']|'')*)'/.exec(s)![1]!.replace(/''/g, "'"))).map(key => ({ key }))
          const hits = JSON.parse(/json_each\('(.*?)'\)/s.exec(s)![1]!.replace(/''/g, "'")) as string[]
          return hits.map(key => ({ key }))
        })
        return { ok: true, out: '', raw: JSON.stringify(sets.map(results => ({ results, success: true }))) }
      }
      assert.deepEqual(args.slice(0, 3), ['vectorize', 'query', 'umeagleeye-kg-staging'])
      for (const a of args.slice(3).filter(x => x.startsWith('--'))) assert.ok(VEC_FLAGS.includes(a), `vectorize query does not take ${a}`)
      if (o.failVectorize) return { ok: false, out: 'nope', raw: '' }
      const self = ids.get(args[args.indexOf('--vector-id') + 1]!)!
      const filter = JSON.parse(args[args.indexOf('--filter') + 1]!) as { scope: { $in: string[] } }
      assert.ok(filter.scope.$in.includes('all_staff'))
      const keys = [self, ...NODES.map(n => n.key).filter(k => k !== self), ...(o.d1Extra ?? [])]
      return { ok: true, out: '', raw: JSON.stringify({ count: keys.length, matches: keys.map((key, i) => ({ id: `x${i}`, score: 1 - i / 10, metadata: { key } })) }) }
    },
  }
  return { deps, commands, logs, files, tmpBase }
}

test('buildScopes: platform, up to 3 companies as analysts, the largest also as a non-analyst, breach hidden', () => {
  const s = buildScopes(['t1', 't2'])
  assert.deepEqual(s.map(x => x.name), ['platform', 'company-1-analyst', 'company-2-analyst', 'company-1-viewer'])
  assert.deepEqual(s.map(x => [x.access.analyst, x.access.platform, x.access.breach]), [[true, true, false], [true, false, false], [true, false, false], [false, false, false]])
  assert.deepEqual(buildScopes([]).map(x => x.name), ['platform'])
})

test('parseD1Sets reads every result set; parseQueryKeys reads metadata keys and tolerates a banner', () => {
  assert.deepEqual(parseD1Sets('[{"results":[{"key":"a"}],"success":true},{"results":[],"success":true}]'), [[{ key: 'a' }], []])
  assert.equal(parseD1Sets('[{"results":[],"success":false}]'), null)
  assert.equal(parseD1Sets('junk'), null)
  assert.deepEqual(parseQueryKeys(' wrangler banner\n{"count":2,"matches":[{"id":"1","metadata":{"key":"k1"}},{"id":"2","metadata":{"key":"k2"}},{"id":"3","metadata":{}}]}'), ['k1', 'k2'])
  assert.equal(parseQueryKeys('{"x":1}'), null)
})

test('the probe SQL is the Worker SQL: same text with the column list cut to n.key', async () => {
  const sqls: Array<{ text: string; params: unknown[] }> = []
  const q = Object.assign(async (text: string, params: unknown[] = []) => { sqls.push({ text, params }); return [] as Row[] }, {})
  const a: Access = { tenantId: A, platform: false, analyst: false, none: false, breach: false }
  const env = {
    AI: { run: async () => ({ data: [[0.1]] }) },
    VECTORIZE: { query: async () => ({ matches: [{ id: 'x', score: 1, metadata: { key: 'doc:1' } }] }) },
  }
  await searchGraphDetailed(q, env as never, a, 'alpha bravo')
  const cut = (t: string) => t.replace(/SELECT [\s\S]*? FROM (kg_nodes_fts|kg_nodes n)/, 'SELECT n.key FROM $1')
  const kw = sqls.find(s => s.text.includes('kg_nodes_fts'))!
  const mine = d1KeywordStmt(a, kw.params[0] as string)
  assert.equal(mine.text, cut(kw.text))
  assert.deepEqual(mine.params, kw.params)
  const rc = sqls.find(s => s.text.includes('n.embedding IS NOT NULL'))!
  const mine2 = d1RecheckStmt(a, ['doc:1'])
  assert.equal(mine2.text, cut(rc.text))
  assert.deepEqual(mine2.params, rc.params)
  assert.ok(mine.text.includes(accessSql(a, 'n', [mine.params[0]])))
})

test('runProbe: matching lists give PASS; keys, titles and fixture text reach no log and no command line', async () => {
  const f = await fake()
  const r = (await runProbeSafe(f.deps))!
  assert.ok(r)
  assert.equal(r.gate.pass, true, r.gate.failures.join('; '))
  assert.equal(r.report.leaks, 0)
  assert.equal(f.logs.at(-1), 'PASS')
  assert.deepEqual(r.scopes, ['platform', 'company-1-analyst', 'company-1-viewer'])
  assert.deepEqual([r.report.semantic.selfHit.hit, r.report.semantic.selfHit.total], [9, 9])
  assert.ok(r.skipped.noKeywords >= 3, 'the lone-quote question has no search words')
  const everything = f.logs.join('\n') + JSON.stringify(r) + f.commands.join('\n')
  for (const v of [...VALUES, 'alpha payroll', 'bravo hostname', 'alpha servers', 'DROP TABLE']) assert.ok(!everything.includes(v), `a value leaked: ${v}: ${everything.slice(Math.max(0, everything.indexOf(v) - 80), everything.indexOf(v) + 40)}`)
  assert.ok(f.commands.some(c => c.includes('--filter') && c.includes(A)), 'the filter carries the company id')
  assert.ok(f.files.some(s => s.includes(`MATCH '"bravo" OR "drop" OR "table"'`)), 'question words travel in the temp file, as quoted phrases')
  assert.deepEqual(readdirSync(f.tmpBase), [], 'temp folders removed')
  rmSync(f.tmpBase, { recursive: true, force: true })
})

test('runProbe counts a D1 key the Neon access rules refuse as a leak and fails the gate', async () => {
  const f = await fake({ hidden: ['doc:secret-3'] })
  const r = (await runProbeSafe(f.deps))!
  assert.ok(r.report.leaks > 0)
  assert.equal(r.gate.pass, false)
  assert.ok(r.gate.failures.some(x => x.includes('leak')))
  assert.ok(!f.logs.join('\n').includes('secret'))
  rmSync(f.tmpBase, { recursive: true, force: true })
})

test('runProbe reports keys unknown to Neon without calling them leaks', async () => {
  const f = await fake({ unknown: ['asset:payroll-2'] })
  const r = (await runProbeSafe(f.deps))!
  assert.equal(r.report.leaks, 0)
  assert.ok(r.unknownToNeon > 0)
  rmSync(f.tmpBase, { recursive: true, force: true })
})

test('runProbe: a failing wrangler call is FAIL with no values and no result', async () => {
  const f = await fake({ failVectorize: true })
  assert.equal(await runProbeSafe(f.deps), null)
  assert.equal(f.logs.at(-1), 'FAIL: vectorize query failed')
  rmSync(f.tmpBase, { recursive: true, force: true })
})

test('runProbe fails a semantic gap: D1 returns other nodes than Neon', async () => {
  const f = await fake({ d1Extra: Array.from({ length: 40 }, (_, i) => `asset:extra-${i}`) })
  const r = await runProbe(f.deps)
  assert.ok(r.report.semantic.overlap40.every(x => x < 0.5))
  assert.equal(r.gate.pass, false)
  rmSync(f.tmpBase, { recursive: true, force: true })
})
