import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name, arguments: '{}' } }], truncated: false })
const COVERAGE = { counts: { retired_active: 0, not_seen: 2, no_agent: 4, not_in_register: 0, no_owner: 3, waiting: 1, unidentified: 5, network: 1 },
  networks: [{ subnet: '192.168.10.0/24', gap: 'no_agent', assets: 6, last_full_scan_at: null }], confirmed: { count: 7, total: 12, percent: 58 }, register_connected: false }

function ctxWith(coverage: GraphCtx['coverage'], replies: ModelReply[]) {
  const offered: string[][] = []
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    if (tools) offered.push((tools as { function: { name: string } }[]).map(t => t.function.name))
    return replies.shift() ?? text("I don't know.")
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, coverage } as unknown as GraphCtx
  return { ctx, offered }
}

test('get_coverage: offered only when the route wires it', async () => {
  const without = ctxWith(undefined, [text('No data [S1].')])
  await runGraphAgent(without.ctx, 'Which of my assets have no owner?', [], async () => {})
  assert.ok(!without.offered.flat().includes('get_coverage'))
  const wired = ctxWith(async () => COVERAGE, [text('Nothing.')])
  await runGraphAgent(wired.ctx, 'Which of my assets have no owner?', [], async () => {})
  assert.ok(wired.offered[0]!.includes('get_coverage'))
})

test('get_coverage: the coverage counts ground the answer, cited', async () => {
  const { ctx } = ctxWith(async () => COVERAGE, [call('get_coverage'), text('3 assets in My Assets have no owner, and 4 computers have no agent [S1].')])
  const r = await runGraphAgent(ctx, 'How many of my assets have no owner or no agent?', [], async () => {})
  assert.match(r.content, /3 assets in My Assets have no owner/)
  assert.equal(r.sources[0]?.type, 'coverage')
})
