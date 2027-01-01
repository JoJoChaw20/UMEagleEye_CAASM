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

test('an entry learned from an official page comes to the model marked as quoted and not checked by a person', async () => {
  const seen: string[] = []
  const replies = [call('zzqx flurbo wibblewort'), text('Turn off wibblewort [K1].')]
  const ai = async (messages: ChatMessage[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    seen.push(JSON.stringify(messages))
    return replies.shift() ?? text('Nothing found.')
  }
  const learned = [{ id: 'kl-3', title: 'Zzqx flurbo', tags: ['zzqx', 'flurbo'], guidance: 'Turn off wibblewort on every zzqx flurbo server.', source: { name: 'MITRE CWE', url: 'https://cwe.mitre.org/data/definitions/79.html' }, reviewed: '2027-01-02' }]
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, learned: async () => learned } as unknown as GraphCtx
  const r = await runGraphAgent(ctx, 'What is zzqx flurbo wibblewort?', [], async () => {})
  assert.match(seen[1]!, /quoted word for word from the official page/i)
  assert.equal(r.sources.find((s) => s.type === 'knowledge')?.url, 'https://cwe.mitre.org/data/definitions/79.html')
})
