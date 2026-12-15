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

// ── M-B: a question in Malay is answered in Malay ──
const MALAY = 'Berapa banyak aset aktif yang saya ada?'

test('M-B: a Malay question gets the Malay instruction on the company-data path', async () => {
  const r = run(MALAY, [text("I don't know.")])
  await r.go()
  assert.match(r.prompts[0] ?? '', /Bahasa Melayu/)
  assert.doesNotMatch(r.prompts[0] ?? '', /Write the answer in English/)
})

test('M-B: a Malay question gets the Malay instruction on the general path', async () => {
  const r = run('Apakah itu SBOM dan mengapa ia penting?', [text('SBOM ialah senarai komponen perisian.')], {}, 'general')
  await r.go()
  assert.match(r.prompts[0] ?? '', /Bahasa Melayu/)
})

test('M-B: English questions keep the user\'s language', async () => {
  const en = run('How many assets do we have?', [text("I don't know.")])
  await en.go()
  assert.match(en.prompts[0] ?? '', /Write the answer in English/)
  const ms = run('How many assets do we have?', [text("I don't know.")], { lang: 'ms' })
  await ms.go()
  assert.match(ms.prompts[0] ?? '', /Bahasa Melayu/)
})

test('M-B: an asset count says it counts assets in service (active)', async () => {
  const r = run(MALAY, [call('count_nodes', { type: 'asset' }), text("I don't know.")])
  await r.go()
  assert.match(r.toolMessages[0] ?? '', /in service \(active\)/)
})

test('M-B: a cited Malay answer passes verification', async () => {
  const answer = 'Anda mempunyai **19** aset aktif (dalam perkhidmatan) [S1].'
  const r = run(MALAY, [call('count_nodes', { type: 'asset' }), text(answer)])
  const out = await r.go()
  assert.match(out.content, /19\*\* aset aktif/)
})

test('M-B: an unsupported number in a Malay answer is still refused', async () => {
  const answer = 'Anda mempunyai 23 aset aktif [S1].'
  const r = run(MALAY, [call('count_nodes', { type: 'asset' }), text(answer), text(answer)])
  const out = await r.go()
  assert.doesNotMatch(out.content, /23 aset/)
})

test('M-B: looksMalay tells Malay questions from English ones', () => {
  const looksMalay = (language as Record<string, unknown>).looksMalay as ((q: string) => boolean) | undefined
  assert.equal(typeof looksMalay, 'function')
  for (const q of [MALAY, 'Apakah tempoh SLA untuk amaran kritikal saya?', 'Adakah pelayan web saya terdedah kepada internet?', 'Tunjukkan senarai aset yang tidak mempunyai ejen']) assert.equal(looksMalay!(q), true, q)
  for (const q of ['Which asset has the most open alerts?', 'What is an SLA in vulnerability management?', 'Is the data on my SBOM page up to date?', 'How do I harden SSH on Ubuntu?', 'RMiT status']) assert.equal(looksMalay!(q), false, q)
})
