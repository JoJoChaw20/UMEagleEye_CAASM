import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'
import * as language from '../lib/language'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args: unknown): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name, arguments: JSON.stringify(args) } }], truncated: false })

// The staging company (9 Dec 2026): db-01 and web-01 tie on 2 open alerts, three more devices have 1.
const A = (n: number) => `asset:0000000${n}-aaaa-4aaa-8aaa-00000000000${n}`
const NAMES: Record<string, string> = { [A(1)]: 'KGTEST-alpha-db-01', [A(2)]: 'KGTEST-alpha-web-01', [A(3)]: 'KGTEST-alpha-app-01' }

/** A graph with those open alerts, 19 assets, and the asset names behind access-checked lookups. */
function graph(sqls: string[] = []) {
  return (async (sql: string, params: unknown[] = []) => {
    sqls.push(sql)
    if (sql.includes('GROUP BY 1')) return [{ value: A(1), count: 2 }, { value: A(2), count: 2 }, { value: A(3), count: 1 }, { value: A(4), count: 1 }, { value: A(5), count: 1 }]
    if (/count\(\*\)(::int)? AS total/.test(sql) && sql.includes('n.type = ?1')) return [{ total: params[0] === 'asset' ? 19 : 7 }]
    if (sql.includes('WHERE n.key = ?1')) { const k = String(params[0]); return NAMES[k] ? [{ key: k, type: 'asset', title: NAMES[k], body: '', props: {}, source_ref: null }] : [] }
    if (sql.includes('SELECT n.key, n.title FROM kg_nodes')) return [{ key: 'event:e1', title: 'high open-port on KGTEST-alpha-db-01' }, { key: 'event:e2', title: 'medium weak-tls on KGTEST-alpha-db-01' }]
    return []
  }) as any
}

function run(question: string, replies: ModelReply[], extra: Partial<GraphCtx> = {}, label = 'system') {
  const prompts: string[] = []
  const toolMessages: string[] = []
  const ai = async (messages: ChatMessage[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text(label)
    prompts.push(messages.filter(m => m.role === 'system').map(m => String(m.content)).join('\n'))
    for (const m of messages) if (m.role === 'tool' && !toolMessages.includes(m.content)) toolMessages.push(m.content)
    return replies.shift() ?? text("I don't know.")
  }
  const ctx = { query: graph(), env: {} as Env, ai, user, pickedTenant: null, ...extra } as unknown as GraphCtx
  return { prompts, toolMessages, go: () => runGraphAgent(ctx, question, [], async () => {}) }
}

// ── M-A: "Which asset has the most open alerts?" gets a ranking it can cite ──
const MOST = 'Which asset has the most open alerts?'
const GROUPED = { type: 'event', where: { open: true }, group_by: 'assetKey' }

test('M-A: a ranking answer may say how many devices have open alerts', async () => {
  const answer = '`KGTEST-alpha-db-01` and `KGTEST-alpha-web-01` tie for the most open alerts, 2 each [S1]. The 7 open alerts are spread over 5 assets [S1].'
  const r = run(MOST, [call('count_nodes', GROUPED), text(answer), text(answer)])
  const out = await r.go()
  assert.match(out.content, /tie for the most open alerts/)
})

test('M-A: the result names every device that shares the top count', async () => {
  const r = run(MOST, [call('count_nodes', GROUPED), text("I don't know.")])
  await r.go()
  const ranking = /"ranking":\{[^}]*\}/.exec(r.toolMessages[0] ?? '')?.[0] ?? ''
  assert.match(ranking, /KGTEST-alpha-db-01/)
  assert.match(ranking, /KGTEST-alpha-web-01/)
  assert.match(ranking, /"devices":5/)
})

test('M-A: a ranking question counted without grouping still gets the per-device groups', async () => {
  const answer = '`KGTEST-alpha-db-01` and `KGTEST-alpha-web-01` have the most open alerts, 2 each [S1].'
  const r = run(MOST, [call('count_nodes', { type: 'event', where: { open: true } }), text(answer), text(answer)])
  const out = await r.go()
  assert.match(r.toolMessages[0] ?? '', /"groups"/)
  assert.match(out.content, /2 each/)
})

test('M-A: a ranking question is told how to rank', async () => {
  const r = run(MOST, [text("I don't know.")])
  await r.go()
  assert.match(r.prompts[0] ?? '', /group_by[^.]*assetKey/)
})

test('M-A: a plain count question is not grouped', async () => {
  const r = run('How many open alerts do we have?', [call('count_nodes', { type: 'event', where: { open: true } }), text('There are 7 open alerts [S1].')])
  const out = await r.go()
  assert.doesNotMatch(r.toolMessages[0] ?? '', /"groups"/)
  assert.doesNotMatch(r.prompts[0] ?? '', /group_by[^.]*assetKey/)
  assert.match(out.content, /7 open alerts/)
})


test('M-A: asksAssetRanking: ranking wording only', async () => {
  const { asksAssetRanking } = await import('./agent')
  for (const q of [MOST, 'Which device has the fewest vulnerabilities?', 'What are the top 5 servers by open alerts?', 'the assets with the most critical alerts']) assert.equal(asksAssetRanking(q), true, q)
  for (const q of ['How many open alerts do we have?', 'Which assets have no owner?', 'What is the most common CVE?', 'Is web-01 running?']) assert.equal(asksAssetRanking(q), false, q)
})
