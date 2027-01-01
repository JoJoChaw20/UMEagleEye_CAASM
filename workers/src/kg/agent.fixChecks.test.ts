// The chat's get_playbook_results (Plan A): how well the fix checks worked, from the route's runner; cited.
import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view', 'scan.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args = '{}'): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name, arguments: args } }], truncated: false })
const STATS = { days: 30, playbooks: [{ playbook_id: 'verify-package-cve', playbook_name: 'Verify package CVE fix', runs: 4, closed: 3, still_detected: 1, came_back: 1, auto_started: 2, median_days_to_close: 2 }] }

function ctxWith(playbookStats: GraphCtx['playbookStats'], replies: ModelReply[]) {
  const offered: string[][] = []
  const asked: unknown[] = []
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    if (tools) offered.push((tools as { function: { name: string } }[]).map(t => t.function.name))
    return replies.shift() ?? text("I don't know.")
  }
  const wrapped = playbookStats ? async (days: 30 | 90) => { asked.push(days); return playbookStats(days) } : undefined
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, playbookStats: wrapped } as unknown as GraphCtx
  return { ctx, offered, asked }
}

test('get_playbook_results: offered only when the route wires it', async () => {
  const without = ctxWith(undefined, [text('No data.')])
  await runGraphAgent(without.ctx, 'How are our fix checks doing?', [], async () => {})
  assert.ok(!without.offered.flat().includes('get_playbook_results'))
  const wired = ctxWith(async () => STATS, [text('Nothing.')])
  await runGraphAgent(wired.ctx, 'How are our fix checks doing?', [], async () => {})
  assert.ok(wired.offered[0]!.includes('get_playbook_results'))
})

test('get_playbook_results: the scores ground the answer, cited; the window defaults to 30 days and may be 90', async () => {
  const w = ctxWith(async () => STATS, [call('get_playbook_results'), text('3 of 4 fix checks fixed the problem first time; 1 came back [S1].')])
  const r = await runGraphAgent(w.ctx, 'How are our fix checks doing?', [], async () => {})
  assert.match(r.content, /3 of 4 fix checks/)
  assert.equal(r.sources[0]?.type, 'fix_checks')
  assert.deepEqual(w.asked, [30])
  const w90 = ctxWith(async () => STATS, [call('get_playbook_results', '{"days":90}'), text('ok [S1].')])
  await runGraphAgent(w90.ctx, 'How did our fix checks do this quarter?', [], async () => {})
  assert.deepEqual(w90.asked, [90])
})
