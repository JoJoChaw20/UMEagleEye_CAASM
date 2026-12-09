import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_superadmin', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args = '{}'): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name, arguments: args } }], truncated: false })
const LIVE = {
  source: 'live', integration: { name: 'Azure prod', kind: 'azure' }, fetched_at: '2026-12-08T00:00:00.000Z',
  records: [{ external_id: '/subscriptions/s/vm/web-01', name: 'web-01', status_label: 'PowerState/running' }],
}

function ctxWith(extra: Partial<GraphCtx>, replies: ModelReply[]) {
  const offered: string[][] = []
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    if (tools) offered.push((tools as { function: { name: string } }[]).map(t => t.function.name))
    return replies.shift() ?? text("I don't know.")
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, ...extra } as unknown as GraphCtx
  return { ctx, offered }
}

test('lookup_integration: offered only when wired', async () => {
  const without = ctxWith({}, [text('No data [S1].')])
  await runGraphAgent(without.ctx, 'Is web-01 running in Azure right now?', [], async () => {})
  assert.ok(!without.offered.flat().includes('lookup_integration'))
  const wired = ctxWith({ integration: async () => LIVE }, [text('Nothing.')])
  await runGraphAgent(wired.ctx, 'Is web-01 running in Azure right now?', [], async () => {})
  assert.ok(wired.offered[0]!.includes('lookup_integration'))
})

test('lookup_integration: cited as integration', async () => {
  const asked: unknown[] = []
  const { ctx } = ctxWith({ integration: async (args) => { asked.push(args); return LIVE } },
    [call('lookup_integration', '{"query":"web-01","integration":"azure"}'), text('web-01 is running [S1].')])
  const r = await runGraphAgent(ctx, 'Is web-01 running in Azure right now?', [], async () => {})
  assert.deepEqual(asked, [{ query: 'web-01', integration: 'azure' }])
  assert.match(r.content, /web-01 is running/)
  assert.equal(r.sources[0]?.type, 'integration')
  assert.equal(r.sources[0]?.key, 'integration:azure:/subscriptions/s/vm/web-01')
})

test('lookup_integration: no record cites the query', async () => {
  const empty = { ...LIVE, integration: { name: 'AWS', kind: 'aws' }, records: [] }
  const { ctx } = ctxWith({ integration: async () => empty }, [call('lookup_integration', '{"query":"web-09"}'), text('web-09 was not found [S1].')])
  const r = await runGraphAgent(ctx, 'Is web-09 in AWS right now?', [], async () => {})
  assert.equal(r.sources[0]?.key, 'integration:aws:web-09')
})

test('lookup_integration: a bad argument is refused by the schema', async () => {
  let ran = 0
  const { ctx } = ctxWith({ integration: async () => { ran++; return LIVE } },
    [call('lookup_integration', '{"query":"web-01","integration":"gcp"}'), call('lookup_integration', '{"query":"web-01","extra":1}'), text("I don't know.")])
  await runGraphAgent(ctx, 'Is web-01 running in Azure right now?', [], async () => {})
  assert.equal(ran, 0)
})

// ── R2: "no live integration" is the answer, not "I don't know" ──
const LIVE_QUESTION = 'Look up the server KGTEST-alpha-web-01 directly in my AWS account.'

test('R2: lookup_integration with no integration set up: the user is told, cited', async () => {
  const { ctx } = ctxWith({ integration: async () => ({ error: 'No live integration is set up.' }) },
    [call('lookup_integration', '{"query":"KGTEST-alpha-web-01","integration":"aws"}'), text('No live integration is set up, so `KGTEST-alpha-web-01` cannot be read live from AWS [S1].')])
  const r = await runGraphAgent(ctx, LIVE_QUESTION, [], async () => {})
  assert.match(r.content, /No live integration is set up/)
  assert.equal(r.sources[0]?.type, 'integration')
})

test('R2: a failed live lookup is still not a source', async () => {
  const { ctx } = ctxWith({ integration: async () => ({ error: 'The live lookup failed.', synced_hint: 'Answer from the synced inventory and say when it was synced.' }) },
    [call('lookup_integration', '{"query":"KGTEST-alpha-web-01","integration":"aws"}'), text('The live lookup failed [S1].')])
  const r = await runGraphAgent(ctx, LIVE_QUESTION, [], async () => {})
  assert.equal(r.sources.length, 0)
})

test('R2: a name the model invented is not made citable by a refusal', async () => {
  const { ctx } = ctxWith({ integration: async () => ({ error: 'No live integration is set up.' }) },
    [call('lookup_integration', '{"query":"db-77","integration":"aws"}'), text('No live integration is set up, so `db-77` cannot be read [S1].')])
  const r = await runGraphAgent(ctx, LIVE_QUESTION, [], async () => {})
  assert.doesNotMatch(r.content, /db-77/)
})
