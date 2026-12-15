import test from 'node:test'
import assert from 'node:assert/strict'
import type { GraphDelta, KgNode, Row } from '../../kg/extract'
import { compareDeltas, jsonbKeyOrder, runKgParity, runKgParitySafe, type ParityDeps } from './kgParityRun'

const A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const SECRET_TITLE = 'Quarterly-payroll-server-7'
const D1_FLAGS = ['--remote', '--json', '--command']

const node = (over: Partial<KgNode> = {}): KgNode => ({ key: 'asset:1', tenantId: A, visibility: 'company', roleGroup: 'analyst', type: 'asset', title: 't', body: 'b', props: {}, ...over })
const delta = (nodes: KgNode[], edges: GraphDelta['edges'] = []): GraphDelta => ({ nodes, edges })

test('jsonbKeyOrder sorts keys by length then bytes, deep, and leaves arrays and Dates alone', () => {
  const d = new Date(0)
  const out = jsonbKeyOrder({ zz: 1, b: { yy: 1, x: [{ cc: 1, a: 2 }, 3] }, a: d, aa: 1 }) as Record<string, unknown>
  assert.deepEqual(Object.keys(out), ['a', 'b', 'aa', 'zz'])
  assert.deepEqual(Object.keys(out.b as object), ['x', 'yy'])
  assert.deepEqual(Object.keys(((out.b as Record<string, unknown[]>).x![0]) as object), ['a', 'cc'])
  assert.equal(out.a, d)
})

test('compareDeltas compares both ways and names fields, never values', () => {
  const same = compareDeltas(delta([node()]), delta([node()]))
  assert.deepEqual(same, [])
  const d = compareDeltas(
    delta([node({ title: 'x', props: { os: 'a', hostname: 'h' } }), node({ key: 'asset:gone', type: 'software' })]),
    delta([node({ title: 'y', props: { os: 'a', hostname: 'H' } }), node({ key: 'asset:new', type: 'cve' })], [{ from: 'a', to: 'b', relation: 'r', tenantId: A }]),
  )
  assert.deepEqual(d.map(x => `${x.nodeType} ${x.kind} ${x.fields.join(',')}`).sort(), [
    'asset changed title,props.hostname', 'cve extra_in_d1 node', 'edge extra_in_d1 edges', 'software missing_in_d1 node',
  ])
  assert.ok(d.every(x => !x.orderOnly))
})

test('compareDeltas flags a props key order difference as order only', () => {
  const d = compareDeltas(delta([node({ props: { a: 1, bb: 2 } })]), delta([node({ props: { bb: 2, a: 1 } })]))
  assert.equal(d.length, 1)
  assert.equal(d[0]!.orderOnly, true)
  assert.deepEqual(d[0]!.fields, ['props.<key order>'])
})

test('compareDeltas does not echo a props key that is not a plain field name', () => {
  const d = compareDeltas(delta([node({ props: { 'host name 10.0.0.1': 1 } })]), delta([node({ props: { 'host name 10.0.0.1': 2 } })]))
  assert.deepEqual(d[0]!.fields, ['props.<other>'])
})

interface Fake { deps: ParityDeps; commands: string[]; logs: string[] }
/** One table `things` (pk id). Neon rows have jsonb-sorted props; D1 rows carry the written order as JSON text. */
function fake(o: { d1Ids?: string[]; neonRows?: Row[]; d1Rows?: Row[]; fail?: boolean; extractFirst?: boolean } = {}): Fake {
  const d1Ids = o.d1Ids ?? [A, B]
  const neonRows = o.neonRows ?? [{ id: A, name: 'n', props: { a: 1, bb: 2 } }, { id: B, name: 'n', props: { a: 1, bb: 2 } }]
  const d1Rows = o.d1Rows ?? [{ id: A, name: 'n', props: '{"a":1,"bb":2}' }, { id: B, name: 'n', props: '{"a":1,"bb":2}' }]
  const commands: string[] = []
  const logs: string[] = []
  const deps: ParityDeps = {
    d1Name: 'umeagleeye-staging',
    sources: {
      things: {
        prefix: 'thing', pk: 'id', decode: { props: 'json' },
        sql: 'SELECT id, name, props FROM things WHERE id IN (SELECT value FROM json_each(?1))',
        extract: (r: Row) => {
          const first = Object.entries(r.props as Record<string, unknown>)[0]
          return delta([node({ key: `thing:${r.id}`, title: o.extractFirst ? `${first?.[0]}` : r.name })])
        },
      },
    },
    pg: { things: { pk: 'id', sql: 'SELECT id, name, props FROM things WHERE id = ANY($1::uuid[])' } },
    neon: {
      async query(text, params) {
        if (text.includes('::text AS id')) return { rows: (params![0] as string[]).map(id => ({ id })) }
        assert.match(text, /ANY\(\$1::uuid\[\]\)/)
        return { rows: neonRows }
      },
    },
    run(args) {
      commands.push(args.join(' '))
      if (o.fail) return { ok: false, out: 'boom', raw: '' }
      assert.equal(args[0], 'd1')
      for (const a of args.filter(x => x.startsWith('--'))) assert.ok(D1_FLAGS.includes(a), `d1 execute does not take ${a}`)
      const sql = args[args.indexOf('--command') + 1]!
      const rows = sql.startsWith('SELECT id, name') ? d1Rows : d1Ids.map(id => ({ id }))
      return { ok: true, out: '', raw: JSON.stringify([{ results: rows, success: true }]) }
    },
    log: l => logs.push(l),
  }
  return { deps, commands, logs }
}

test('runKgParity: equal rows give PASS and counts only', async () => {
  const f = fake()
  const r = await runKgParity(f.deps)
  assert.equal(r.pass, true)
  assert.deepEqual([r.compared, r.equal, r.differing], [2, 2, 0])
  assert.ok(f.logs.some(l => l === 'things: compared 2, equal 2, differing 0 (key order only 0)'))
  assert.equal(f.logs.at(-1), 'PASS')
})

test('runKgParity inlines only UUID-checked ids and refuses any other id from D1', async () => {
  const f = fake({ d1Ids: [A, "x'); DROP TABLE kg_nodes;--", B.toUpperCase()] })
  const r = await runKgParity(f.deps)
  assert.equal(r.tables[0]!.rejectedIds, 2)
  assert.equal(r.compared, 1)
  for (const c of f.commands) assert.ok(!/DROP|BBBBBBBB/.test(c), 'a refused id reached a command line')
  const read = f.commands.find(c => c.includes('SELECT id, name'))!
  assert.ok(read.includes(`'["${A}"]'`), 'the id list is one JSON literal')
  assert.ok(!read.includes('?1'))
})

test('runKgParity prints node types and field names for a difference, never a value or an id', async () => {
  const f = fake({ d1Rows: [{ id: A, name: SECRET_TITLE, props: '{"a":1,"bb":2}' }, { id: B, name: 'n', props: '{"a":1,"bb":2}' }] })
  const r = await runKgParity(f.deps)
  assert.equal(r.pass, false)
  assert.deepEqual([r.compared, r.equal, r.differing, r.orderOnly], [2, 1, 1, 0])
  const all = f.logs.join('\n') + JSON.stringify(r)
  assert.ok(f.logs.some(l => l.includes('1 x asset changed [title]')))
  for (const secret of [SECRET_TITLE, A, B, 'umeagleeye']) assert.ok(!all.includes(secret), `report holds ${secret.slice(0, 6)}`)
  assert.match(r.tables[0]!.diffs[0]!.idHash, /^[0-9a-f]{12}$/)
  assert.equal(f.logs.at(-1), 'FAIL')
})

test('runKgParity separates a difference that is only the order of jsonb keys', async () => {
  // The extractor takes the first prop: Neon (sorted) gives "a", D1 (written order) gives "bb".
  const f = fake({ extractFirst: true, d1Rows: [{ id: A, name: 'n', props: '{"bb":2,"a":1}' }, { id: B, name: 'n', props: '{"a":1,"bb":2}' }] })
  const r = await runKgParity(f.deps)
  assert.deepEqual([r.differing, r.orderOnly], [1, 1])
  assert.ok(r.tables[0]!.diffs[0]!.items.every(i => i.orderOnly))
  assert.ok(f.logs.some(l => l.includes('(key order only)')))
  assert.ok(f.logs.some(l => l.includes('key-sorting decode')))
})

test('runKgParity compares a row that exists on one side only', async () => {
  const f = fake({ d1Rows: [{ id: B, name: 'n', props: '{"a":1,"bb":2}' }] })
  const r = await runKgParity(f.deps)
  assert.equal(r.differing, 1)
  assert.equal(r.tables[0]!.diffs[0]!.rowMissing, 'd1')
})

test('runKgParity: a failing wrangler call is a FAIL with no values, and no report', async () => {
  const f = fake({ fail: true })
  assert.equal(await runKgParitySafe(f.deps), null)
  assert.deepEqual(f.logs, ['FAIL: D1 id list (things) failed'])
})
