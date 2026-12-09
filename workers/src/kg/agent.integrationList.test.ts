import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { CHAT_SUBREQUESTS, RESULT_CHARS, resultText, runGraphAgent, type GraphCtx } from './agent'
import { LIVE_INTEGRATION_SUBREQUESTS } from './integrationLookup'
import { LIST_MAX, LIST_RESULT_CHARS, LIVE_LIST_SUBREQUESTS } from './integrationList'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_superadmin', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args = '{}', id = 'c1'): ModelReply => ({ text: '', toolCalls: [{ id, type: 'function', function: { name, arguments: args } }], truncated: false })
const LISTED = {
  source: 'live', integration: { name: 'AWS prod', kind: 'aws' }, fetched_at: '2026-12-09T00:00:00.000Z', filter: 'public',
  records: [{ external_id: 'i-0abc', name: 'web-01', status: 'running', public_ips: ['203.0.113.5'] }], shown: 1, complete: true,
}
const QUESTION = 'Which EC2 instances are public right now?'

function ctxWith(extra: Partial<GraphCtx>, replies: ModelReply[]) {
  const offered: string[][] = []
  const toolResults: string[] = []
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    for (const m of messages) if (m.role === 'tool') toolResults.push(String(m.content))
    if (tools) offered.push((tools as { function: { name: string } }[]).map(t => t.function.name))
    return replies.shift() ?? text("I don't know.")
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, ...extra } as unknown as GraphCtx
  return { ctx, offered, toolResults }
}

test('list_integration: offered only when wired', async () => {
  const without = ctxWith({}, [text('No data [S1].')])
  await runGraphAgent(without.ctx, QUESTION, [], async () => {})
  assert.ok(!without.offered.flat().includes('list_integration'))
  const wired = ctxWith({ integrationList: async () => LISTED }, [text('Nothing.')])
  await runGraphAgent(wired.ctx, QUESTION, [], async () => {})
  assert.ok(wired.offered[0]!.includes('list_integration'))
})

test('list_integration: cited as integration', async () => {
  const asked: unknown[] = []
  const { ctx } = ctxWith({ integrationList: async (args) => { asked.push(args); return LISTED } },
    [call('list_integration', '{"integration":"aws","filter":"public"}'), text('web-01 is public [S1].')])
  const r = await runGraphAgent(ctx, QUESTION, [], async () => {})
  assert.deepEqual(asked, [{ integration: 'aws', filter: 'public' }])
  assert.equal(r.sources[0]?.key, 'integration-list:aws:public')
  assert.equal(r.sources[0]?.type, 'integration')
})

test('list_integration: a missing filter is passed on as given and cited as all', async () => {
  const asked: unknown[] = []
  const { ctx } = ctxWith({ integrationList: async (args) => { asked.push(args); return { ...LISTED, filter: 'all' } } },
    [call('list_integration', '{"integration":"aws"}'), text('One instance [S1].')])
  const r = await runGraphAgent(ctx, 'List my EC2 instances right now.', [], async () => {})
  assert.deepEqual(asked, [{ integration: 'aws' }])
  assert.equal(r.sources[0]?.key, 'integration-list:aws:all')
})

test('list_integration: a refusal is a citable outcome', async () => {
  const { ctx } = ctxWith({ integrationList: async () => ({ error: 'No live integration is set up.' }) },
    [call('list_integration', '{"integration":"aws","filter":"public"}'), text('No live integration is set up, so nothing can be listed live [S1].')])
  const r = await runGraphAgent(ctx, QUESTION, [], async () => {})
  assert.match(r.content, /No live integration is set up/)
  assert.equal(r.sources[0]?.type, 'integration')
  assert.equal(r.sources[0]?.key, 'integration-list:aws:public')
})

test('list_integration: bad filter never reaches the runner', async () => {
  let ran = 0
  const { ctx, toolResults } = ctxWith({ integrationList: async () => { ran++; return LISTED } },
    [call('list_integration', '{"integration":"aws","filter":"x"}'), text("I don't know.")])
  await runGraphAgent(ctx, QUESTION, [], async () => {})
  assert.equal(ran, 0)
  assert.ok(toolResults.some(t => t.includes('Invalid arguments')))
})

test('list_integration: a maximal list and its ref stay under RESULT_CHARS, so the note is never cut', () => {
  const long = 'x'.repeat(100)
  const records = Array.from({ length: LIST_MAX }, (_, i) => ({
    external_id: `rg-${long}/vm-${i}`, name: `${long}-${i}`, status: 'running', status_label: 'PowerState/running', region: 'southeastasia',
    size: 'Standard_D4s_v3', os: long, asset_tag: null, private_ips: ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'], public_ips: ['203.0.113.5'],
  }))
  // Trim to what the runner would keep under LIST_RESULT_CHARS, as it does.
  const build = (n: number) => ({ ...LISTED, records: records.slice(0, n), shown: n, complete: false, note: 'This list is not complete (x). Do not say that none exist.', scope_note: 'Scope.' })
  let n = LIST_MAX
  while (n > 0 && JSON.stringify(build(n)).length > LIST_RESULT_CHARS) n--
  const withRef = { ref: 'S1', ...build(n) }
  const out = resultText(withRef)
  assert.ok(out.length < RESULT_CHARS, `${out.length}`)
  assert.ok(!out.includes('"truncated":true'))
  assert.ok(out.includes('Do not say that none exist.'))
})

test('a chat using lookup_integration and list_integration stays within 45 subrequests', async () => {
  let used = 4 // the route's own: auth query, rate limit read and write, speed data point
  const replies: ModelReply[] = [
    { text: '', toolCalls: [
      { id: 'a', type: 'function', function: { name: 'lookup_integration', arguments: '{"query":"web-01","integration":"aws"}' } },
      { id: 'b', type: 'function', function: { name: 'list_integration', arguments: '{"integration":"aws","filter":"public"}' } },
    ], truncated: false },
    text('web-01 is public [S1].'),
  ]
  const ai = async (messages: ChatMessage[]) => {
    used++
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    return replies.shift() ?? text("I don't know.")
  }
  const ctx = {
    query: (async () => { used++; return [] }) as any, env: {} as Env, ai, user, pickedTenant: null,
    integration: async () => { used += LIVE_INTEGRATION_SUBREQUESTS; return { ...LISTED, records: LISTED.records } },
    integrationList: async () => { used += LIVE_LIST_SUBREQUESTS; return LISTED },
  } as unknown as GraphCtx
  const r = await runGraphAgent(ctx, QUESTION, [], async () => {})
  assert.ok(used <= CHAT_SUBREQUESTS, `used ${used}`)
  assert.match(r.content, /web-01 is public/)
  assert.equal(r.failed, false)
})
