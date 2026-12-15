import test from 'node:test'
import assert from 'node:assert/strict'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply, ToolCall } from './guard'
import type { Q } from './store'
import type { Env } from '../types'

// The count_nodes tool end to end: a user without breach access gets the refusal, and no count query runs.
const A = '22222222-2222-2222-2222-222222222222'
const ANALYST = ['asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view']

const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const tools = (...calls: ToolCall[]): ModelReply => ({ text: '', toolCalls: calls, truncated: false })
const call = (name: string, args: unknown): ToolCall => ({ id: 'c1', type: 'function', function: { name, arguments: JSON.stringify(args) } })

function setup(actions: string[], replies: ModelReply[]) {
  const sql: string[] = []
  const q: Q = async (text) => {
    sql.push(text)
    if (text.includes('count(*) FILTER')) return [{ n: 0, quarantined: 0 }]
    if (text.includes('SELECT updated_at')) return [{ updated_at: new Date().toISOString() }]
    if (/count\(\*\)(::int)? AS total/.test(text)) return [{ total: 0 }]
    return []
  }
  const seen: ChatMessage[][] = []
  let classified = false
  let next = 0
  const ai: GraphCtx['ai'] = async (messages) => {
    if (!classified) { classified = true; return text('system') }
    if (String(messages[0]?.content ?? '').includes('reviewing an assistant')) return text('{"ok": true, "reasons": []}')
    seen.push(messages.map(m => ({ ...m })) as ChatMessage[])
    return replies[next++] ?? text("I don't know.")
  }
  const store = new Map<string, string>()
  const kv = { get: async (k: string) => store.get(k) ?? null, put: async (k: string, v: string) => { store.set(k, v) }, delete: async (k: string) => { store.delete(k) } }
  const env = { DATABASE_URL: 'x', KV_CACHE: kv, ADVISORY_QUEUE: { send: async () => {} } } as unknown as Env
  const ctx: GraphCtx = { query: q, env, ai, user: { userId: 'u1', role: 'tenant_user', tenantId: A, actions } }
  const toolResult = () => String(seen[1]?.find(m => m.role === 'tool')?.content)
  return { ctx, sql, toolResult }
}

for (const type of ['breach', 'Breaches']) {
  test(`count_nodes type ${type} is refused, not counted, for an analyst without breach.view`, async () => {
    const claim = 'You have 0 breaches [S1].'
    const s = setup(ANALYST, [tools(call('count_nodes', { type })), text(claim), text(claim)])
    const r = await runGraphAgent(s.ctx, 'how many breaches do we have?', [], async () => {})
    assert.match(s.toolResult(), /cannot see the breach register/)
    assert.ok(!s.sql.some(t => t.includes('AS total')), 'no count query ran')
    assert.ok(!r.content.includes('0 breaches'))
  })
}

test('count_nodes type breach is counted for an analyst who holds breach.view', async () => {
  const s = setup([...ANALYST, 'breach.view'], [tools(call('count_nodes', { type: 'breach' })), text("I don't know.")])
  await runGraphAgent(s.ctx, 'how many breaches do we have?', [], async () => {})
  assert.doesNotMatch(s.toolResult(), /cannot see the breach register/)
  const count = s.sql.find(t => t.includes('AS total')) ?? ''
  assert.ok(count.includes('FROM kg_nodes n'))
  assert.ok(!count.includes("<> 'breach'"))
})
