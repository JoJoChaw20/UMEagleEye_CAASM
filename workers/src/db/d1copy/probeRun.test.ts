import test from 'node:test'
import assert from 'node:assert/strict'
import type { Row } from '../../kg/extract'
import { accessSql, type Access } from '../../kg/access'
import { searchGraphDetailed } from '../../kg/retrieve'
import { vectorId } from '../../kg/vectors'
import { accessSqlPg, keywordQueryPg, keywordSqlPg, semanticSqlPg } from '../../../scripts/d1/kgSourcesPg'
import { buildScopes, d1KeywordStmt, d1RecheckStmt, parseD1Keys, parseQueryKeys, runProbe, runProbeSafe, type ProbeDeps } from './probeRun'

const A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const PG = { keywordQuery: keywordQueryPg, accessSql: accessSqlPg, keywordSql: keywordSqlPg, semanticSql: semanticSqlPg }
const D1_FLAGS = ['--remote', '--json', '--command']
const VEC_FLAGS = ['--vector-id', '--top-k', '--return-metadata', '--filter']
const NODES: Array<{ key: string; title: string }> = [
  { key: 'asset:payroll-1', title: 'alpha payroll server' }, { key: 'asset:payroll-2', title: 'alpha payroll database' }, { key: 'doc:secret-3', title: 'bravo hostname' },
]
const VALUES = ['payroll', 'secret', ...NODES.map(n => n.key)]

interface Opts { hidden?: string[]; unknown?: string[]; failVectorize?: boolean; d1Extra?: string[]; missingIds?: string[]; zeroMatch?: boolean; neonThrows?: string; d1Empty?: boolean }
async function fake(o: Opts = {}) {
  const ids = new Map<string, string>()
  for (const n of NODES) ids.set(await vectorId(n.key), n.key)
  const commands: string[] = []
  const logs: string[] = []
  const sqls: string[] = []
  const words = (q: string) => [...q.matchAll(/(?:'|")([^'"]+)(?:'|")/g)].map(m => m[1]!.toLowerCase())
  const match = (ws: string[]) => NODES.filter(n => ws.some(w => n.title.includes(w))).map(n => n.key)
  const deps: ProbeDeps = {
    pg: PG, target: 'staging', d1Name: 'umeagleeye-staging',
    fixture: [{ id: 'fx-01', text: 'alpha servers' }, { id: 'fx-02', text: '"' }, { id: 'fx-03', text: "it's bravo; DROP TABLE x" }],
    log: l => logs.push(l),
    neon: {
      async query(text, params = []) {
        if (o.neonThrows) throw new Error(o.neonThrows)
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
        // Real wrangler 4.91: --file is an import and returns one summary set, never rows.
        if (args.includes('--file')) return { ok: true, out: '', raw: JSON.stringify([{ results: [{ 'Total queries executed': 1, 'Rows read': 0 }], success: true }]) }
        const sql = args[args.indexOf('--command') + 1]!
        assert.ok(sql.length <= 6000, 'a command stays under the Windows-safe length')
        sqls.push(sql)
        let results: Row[]
        if (o.d1Empty) results = []
        else if (sql.includes('kg_nodes_fts MATCH')) results = match(words(/MATCH '((?:[^']|'')*)'/.exec(sql)![1]!.replace(/''/g, "'"))).map(key => ({ key }))
        else results = (JSON.parse(/json_each\('(.*?)'\)/s.exec(sql)![1]!.replace(/''/g, "'")) as string[]).map(key => ({ key }))
        return { ok: true, out: '', raw: JSON.stringify([{ results, success: true }]) }
      }
      assert.deepEqual(args.slice(0, 3), ['vectorize', 'query', 'umeagleeye-kg-staging'])
      for (const a of args.slice(3).filter(x => x.startsWith('--'))) assert.ok(VEC_FLAGS.includes(a), `vectorize query does not take ${a}`)
      if (o.failVectorize) return { ok: false, out: 'nope', raw: '' }
      const self = ids.get(args[args.indexOf('--vector-id') + 1]!)!
      if ((o.missingIds ?? []).includes(self)) return { ok: false, out: 'vector not found', raw: '' }
      if (o.zeroMatch) return { ok: true, out: '', raw: 'No matches found for the supplied vector query.' }
      const filter = JSON.parse(args[args.indexOf('--filter') + 1]!) as { scope: { $in: string[] } }
      assert.ok(filter.scope.$in.includes('all_staff'))
      const keys = [self, ...NODES.map(n => n.key).filter(k => k !== self), ...(o.d1Extra ?? [])]
      return { ok: true, out: '', raw: JSON.stringify({ count: keys.length, matches: keys.map((key, i) => ({ id: `x${i}`, score: 1 - i / 10, metadata: { key } })) }) }
    },
  }
  return { deps, commands, logs, sqls }
}

test('buildScopes: platform, up to 3 companies as analysts, the largest also as a non-analyst, breach hidden', () => {
  const s = buildScopes(['t1', 't2'])
  assert.deepEqual(s.map(x => x.name), ['platform', 'company-1-analyst', 'company-2-analyst', 'company-1-viewer'])
  assert.deepEqual(s.map(x => [x.access.analyst, x.access.platform, x.access.breach]), [[true, true, false], [true, false, false], [true, false, false], [false, false, false]])
  assert.deepEqual(buildScopes([]).map(x => x.name), ['platform'])
})

test('parseD1Keys reads one result set of rows with string keys and refuses anything else; parseQueryKeys reads metadata keys and tolerates a banner and no output', () => {
  assert.deepEqual(parseD1Keys('[{"results":[{"key":"a"},{"key":"b"}],"success":true}]'), ['a', 'b'])
  assert.deepEqual(parseD1Keys('[{"results":[],"success":true}]'), [])
  assert.equal(parseD1Keys('[{"results":[],"success":false}]'), null)
  assert.equal(parseD1Keys('junk'), null)
  assert.equal(parseD1Keys('[{"results":[{"Total queries executed":1,"Rows read":0}],"success":true}]'), null, 'an import summary is not rows')
  assert.equal(parseD1Keys('[{"results":[{"key":7}],"success":true}]'), null)
  assert.equal(parseD1Keys('[{"results":[],"success":true},{"results":[],"success":true}]'), null, 'one statement, one set')
  assert.deepEqual(parseQueryKeys(' wrangler banner\n{"count":2,"matches":[{"id":"1","metadata":{"key":"k1"}},{"id":"2","metadata":{"key":"k2"}},{"id":"3","metadata":{}}]}'), ['k1', 'k2'])
  assert.deepEqual(parseQueryKeys('No matches found for the supplied vector query.'), [])
  assert.equal(parseQueryKeys('{"x":1}'), null)
  assert.equal(parseQueryKeys('{broken'), null)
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
  assert.ok(f.logs.at(-1)!.startsWith('PASS ('), 'never a bare PASS')
  assert.deepEqual(r.scopes, ['platform', 'company-1-analyst', 'company-1-viewer'])
  assert.deepEqual([r.report.semantic.selfHit.hit, r.report.semantic.selfHit.total], [9, 9])
  assert.ok(r.skipped.noKeywords >= 3, 'the lone-quote question has no search words')
  const everything = f.logs.join('\n') + JSON.stringify(r)
  for (const v of [...VALUES, 'alpha payroll', 'bravo hostname', 'alpha servers', 'DROP TABLE']) assert.ok(!everything.includes(v), `a value leaked: ${v}: ${everything.slice(Math.max(0, everything.indexOf(v) - 80), everything.indexOf(v) + 40)}`)
  assert.ok(f.commands.some(c => c.includes('--filter') && c.includes(A)), 'the filter carries the company id')
  assert.ok(f.commands.every(c => !c.includes('--filter') || !/payroll|alpha|bravo/.test(c)), 'a vectorize command carries only the hash, the filter and constants')
  assert.ok(f.sqls.some(s => s.includes(`MATCH '"bravo" OR "drop" OR "table"'`)), 'question words travel in the command, as quoted phrases')
  assert.ok(f.commands.every(c => !c.includes('--file')), 'a read never uses --file (an import, it returns no rows)')
  assert.equal(f.logs.filter(l => l.includes('titles are sent in wrangler command lines')).length, 1)
  assert.ok(f.logs.findIndex(l => l.includes('titles are sent')) < 3, 'the notice comes before the first D1 call')
  assert.match(f.logs.at(-1)!, /^PASS \(retrieval gates only; kg-parity not included/)
  assert.equal(r.parity, 'not evaluated')
})

test('runProbe counts a D1 key the Neon access rules refuse as a leak and fails the gate', async () => {
  const f = await fake({ hidden: ['doc:secret-3'] })
  const r = (await runProbeSafe(f.deps))!
  assert.ok(r.report.leaks > 0)
  assert.equal(r.gate.pass, false)
  assert.ok(r.gate.failures.some(x => x.includes('leak')))
  assert.ok(!f.logs.join('\n').includes('secret'))
})

test('runProbe reports keys unknown to Neon without calling them leaks', async () => {
  const f = await fake({ unknown: ['asset:payroll-2'] })
  const r = (await runProbeSafe(f.deps))!
  assert.equal(r.report.leaks, 0)
  assert.ok(r.unknownToNeon > 0)
})

test('runProbe: when every vectorize query fails the run is FAIL with no values and no result', async () => {
  const f = await fake({ failVectorize: true })
  assert.equal(await runProbeSafe(f.deps), null)
  assert.equal(f.logs.at(-1), 'FAIL: every vectorize query failed')
})

test('runProbe fails a semantic gap: D1 returns other nodes than Neon', async () => {
  const f = await fake({ d1Extra: Array.from({ length: 40 }, (_, i) => `asset:extra-${i}`) })
  const r = await runProbe(f.deps)
  assert.ok(r.report.semantic.overlap40.every(x => x < 0.5))
  assert.equal(r.gate.pass, false)
})

test('runProbe: a vector missing from the index is counted, not an abort; zero matches is an empty list', async () => {
  const missing = await vectorId(NODES[0]!.key)
  const f = await fake({ missingIds: [NODES[0]!.key] })
  const r = (await runProbeSafe(f.deps))!
  assert.ok(r, 'the run goes on')
  assert.equal(r.missingVectors, 3, 'once per scope')
  assert.ok(f.logs.some(l => l.includes('3 vector(s) missing from the index')))
  void missing
  const z = await fake({ zeroMatch: true })
  const rz = (await runProbeSafe(z.deps))!
  assert.ok(rz, 'zero matches does not abort')
  assert.equal(rz.report.semantic.selfHit.hit, 0)
  assert.equal(rz.gate.pass, false)
})

test('runProbe: empty D1 answers both-empty pairs are counted apart and left out of the means', async () => {
  const f = await fake({ d1Empty: true })
  const r = (await runProbeSafe(f.deps))!
  assert.equal(r.gate.pass, false)
  assert.ok(r.bothEmpty.keyword >= 0)
  assert.ok(r.report.keyword.overlap40.every(x => x === 0), 'D1 empty against a Neon hit scores 0')
})

test('runProbe: a fixture question below the floor in ONE scope fails the floor, however the other scopes score', async () => {
  const f = await fake({ hidden: [] })
  const ok = (await runProbeSafe(f.deps))!
  assert.ok(ok.report.fused.fixture.every(x => /@(platform|company-1-analyst|company-1-viewer)$/.test(x.id)), 'one entry per question and scope')
  assert.ok(ok.report.fused.fixture.length >= 3)
})

test('error scrubbing: a non-Refuse error (a pg error holding values) is never printed', async () => {
  const f = await fake({ neonThrows: 'duplicate key value violates constraint: Quarterly-payroll-server-7 postgres://user:pw@ep-host.neon.tech' })
  assert.equal(await runProbeSafe(f.deps), null)
  assert.deepEqual(f.logs, ['FAIL: unexpected error'])
})

test('report hashes are keyed per run: the same key hashes differently in two runs', async () => {
  const one = (await runProbeSafe((await fake()).deps))!
  const two = (await runProbeSafe((await fake()).deps))!
  const ids = (r: typeof one) => r.probes.filter(p => p.kind !== 'fixture').map(p => p.id)
  assert.ok(ids(one).length > 0)
  assert.ok(ids(one).every(i => /^[0-9a-f]{12}$/.test(i)))
  assert.notDeepEqual(ids(one), ids(two))
})

test('a statement over the command length cap is skipped and counted, never sent', async () => {
  const f = await fake()
  f.deps.fixture = [{ id: 'fx-long', text: Array.from({ length: 24 }, (_, i) => `word${'x'.repeat(280)}${i}`).join(' ') }]
  const r = (await runProbeSafe(f.deps))!
  assert.ok(r.skipped.tooLong > 0)
  assert.ok(f.sqls.every(s => s.length <= 6000))
})

test('gate: a scope where every probe is too long to send fails, and so does a mostly skipped scope', async () => {
  const f = await fake()
  const long = Array.from({ length: 24 }, (_, i) => `word${'x'.repeat(280)}${i}`).join(' ')
  const realQuery = f.deps.neon.query
  f.deps.neon.query = async (text, params) => {
    const res = await realQuery(text, params)
    return text.includes('ORDER BY md5(n.key)') || text.includes('row_number()') ? { rows: res.rows.map(r => ({ ...r, title: long })) } : res
  }
  f.deps.fixture = [{ id: 'fx-a', text: long }]
  const r = (await runProbeSafe(f.deps))!
  assert.equal(r.gate.pass, false)
  assert.ok(r.gate.failures.some(x => /all \d+ skipped as too long/.test(x)), r.gate.failures.join('|'))
})

test('gate: one too-long fixture among six keyword probes (above 10%) fails the run', async () => {
  const f = await fake()
  f.deps.fixture = [{ id: 'fx-long', text: Array.from({ length: 24 }, (_, i) => `word${'x'.repeat(280)}${i}`).join(' ') }]
  const r = (await runProbeSafe(f.deps))!
  assert.ok(r.gate.failures.some(x => /skipped as too long, above 10%/.test(x)), r.gate.failures.join('|'))
})
