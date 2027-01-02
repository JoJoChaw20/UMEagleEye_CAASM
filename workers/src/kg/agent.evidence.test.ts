import test from 'node:test'
import assert from 'node:assert/strict'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply, ToolCall } from './guard'
import type { Q } from './store'
import type { Env } from '../types'

// Breach and identification nodes as count_nodes and the tool descriptions see them.
const A = '22222222-2222-2222-2222-222222222222'
const ANALYST = ['asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view']

const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const tools = (...calls: ToolCall[]): ModelReply => ({ text: '', toolCalls: calls, truncated: false })
const call = (name: string, args: unknown): ToolCall => ({ id: 'c1', type: 'function', function: { name, arguments: JSON.stringify(args) } })

function setup(user: GraphCtx['user'], replies: ModelReply[], total = 0) {
  const sql: Array<{ text: string; params: unknown[] }> = []
  const q: Q = async (text, params = []) => {
    sql.push({ text, params })
    if (text.includes('count(*) FILTER')) return [{ n: 0, quarantined: 0 }]
    if (text.includes('SELECT updated_at')) return [{ updated_at: new Date().toISOString() }]
    if (/count\(\*\)(::int)? AS total/.test(text)) return [{ total }]
    return []
  }
  const seen: ChatMessage[][] = []
  const offered: unknown[][] = []
  let classified = false
  let next = 0
  const ai: GraphCtx['ai'] = async (messages, toolSpecs) => {
    if (!classified) { classified = true; return text('system') }
    if (String(messages[0]?.content ?? '').includes('reviewing an assistant')) return text('{"ok": true, "reasons": []}')
    seen.push(messages.map(m => ({ ...m })) as ChatMessage[])
    if (toolSpecs) offered.push(toolSpecs)
    return replies[next++] ?? text("I don't know.")
  }
  const store = new Map<string, string>()
  const kv = { get: async (k: string) => store.get(k) ?? null, put: async (k: string, v: string) => { store.set(k, v) }, delete: async (k: string) => { store.delete(k) } }
  const env = { KV_CACHE: kv, ADVISORY_QUEUE: { send: async () => {} } } as unknown as Env
  const ctx: GraphCtx = { query: q, env, ai, user }
  const toolResult = () => String(seen[1]?.find(m => m.role === 'tool')?.content)
  const counts = () => sql.filter(s => s.text.includes('AS total') && s.text.includes('FROM kg_nodes n'))
  return { ctx, sql, toolResult, counts, offered }
}

const PLATFORM: GraphCtx['user'] = { userId: 'p1', role: 'superadmin', tenantId: null, actions: [] }

for (const type of ['breach', 'Breaches', 'Breach']) {
  test(`count_nodes type ${type}: the Platform Superadmin with no company picked gets a refusal, not 0`, async () => {
    const claim = 'There are 0 breaches [S1].'
    const s = setup(PLATFORM, [tools(call('count_nodes', { type })), text(claim), text(claim)])
    const r = await runGraphAgent(s.ctx, 'how many breaches are there?', [], async () => {})
    assert.match(s.toolResult(), /No company is selected/)
    assert.equal(s.counts().length, 0, 'no count query ran')
    assert.ok(!r.content.includes('0 breaches'))
  })
}

for (const type of ['Breaches', 'Breach', ' BREACH ']) {
  test(`count_nodes type "${type}" counts breach nodes for an analyst who holds breach.view`, async () => {
    const user = { userId: 'u1', role: 'tenant_user', tenantId: A, actions: [...ANALYST, 'breach.view'] }
    const s = setup(user, [tools(call('count_nodes', { type })), text("I don't know.")], 3)
    await runGraphAgent(s.ctx, 'how many breaches do we have?', [], async () => {})
    const count = s.counts()[0]
    assert.ok(count, 'a count query ran')
    assert.equal(count.params[0], 'breach')
    assert.match(s.toolResult(), /"total":3/)
  })
}

test('count_nodes reads a company type in any spelling, so "Assets" counts assets, not a type no node has', async () => {
  const user = { userId: 'u1', role: 'tenant_user', tenantId: A, actions: [...ANALYST, 'breach.view'] }
  const s = setup(user, [tools(call('count_nodes', { type: 'Assets' })), text("I don't know.")])
  await runGraphAgent(s.ctx, 'how many assets do we have?', [], async () => {})
  assert.equal(s.counts()[0]?.params[0], 'asset')
})

test('count_nodes keeps a type that is not a company type as given', async () => {
  const user = { userId: 'u1', role: 'tenant_user', tenantId: A, actions: [...ANALYST, 'breach.view'] }
  const s = setup(user, [tools(call('count_nodes', { type: 'Docs' })), text("I don't know.")])
  await runGraphAgent(s.ctx, 'how many docs are there?', [], async () => {})
  assert.equal(s.counts()[0]?.params[0], 'Docs')
})

test('the tool descriptions name breach and identification', async () => {
  const user = { userId: 'u1', role: 'tenant_user', tenantId: A, actions: [...ANALYST, 'breach.view'] }
  const s = setup(user, [text("I don't know.")])
  await runGraphAgent(s.ctx, 'how many breaches do we have?', [], async () => {})
  const specs = JSON.stringify(s.offered[0] ?? [])
  const fn = (name: string) => JSON.stringify((s.offered[0] as Array<{ function?: { name?: string } }>).find(t => t.function?.name === name) ?? {})
  assert.ok(specs.length > 2, 'tools were offered')
  for (const name of ['search_graph', 'count_nodes']) {
    assert.ok(fn(name).includes('breach (a PDPA breach register entry; only for roles that may view the breach register)'), name)
    assert.ok(fn(name).includes('identification (how a device was identified, with the evidence)'), name)
  }
})
