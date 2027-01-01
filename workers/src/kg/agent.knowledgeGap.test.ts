// Plan B: a knowledge search that found nothing is noted (the route's noteGap runner), so the gap can be learned.
import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (query: string): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name: 'search_knowledge', arguments: JSON.stringify({ query }) } }], truncated: false })

function ctxWith(replies: ModelReply[]) {
  const gaps: string[] = []
  const ai = async (messages: ChatMessage[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    return replies.shift() ?? text('Nothing found.')
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, noteGap: (q: string) => { gaps.push(q) } } as unknown as GraphCtx
  return { ctx, gaps }
}

test('search_knowledge notes the words when nothing matched, and not when it found an entry', async () => {
  const miss = ctxWith([call('zzqx flurbo wibblewort'), text('I have no guidance on that.')])
  await runGraphAgent(miss.ctx, 'What is zzqx flurbo wibblewort?', [], async () => {})
  assert.deepEqual(miss.gaps, ['zzqx flurbo wibblewort'])
  const hit = ctxWith([call('ssh port 22 exposed'), text('Restrict SSH [K1].')])
  await runGraphAgent(hit.ctx, 'How do I secure SSH on port 22?', [], async () => {})
  assert.deepEqual(hit.gaps, [])
})
