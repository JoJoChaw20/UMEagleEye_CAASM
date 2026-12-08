import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { namesFramework, runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args = '{}'): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name, arguments: args } }], truncated: false })
const SECTION = { targets: [{ severity: 'critical', hours: 24 }] }
const FRAMEWORKS = { rmit: [{ requirement: '10.49', status: 'met', figure: '95%' }], pdpa: [], breaches: { open: 1, closed: 2 } }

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

test('get_section: offered only when the route wires it', async () => {
  const without = ctxWith({}, [text('No data [S1].')])
  await runGraphAgent(without.ctx, 'What are our fix-time targets?', [], async () => {})
  assert.ok(!without.offered.flat().includes('get_section'))
  const wired = ctxWith({ sections: async () => SECTION }, [text('Nothing.')])
  await runGraphAgent(wired.ctx, 'What are our fix-time targets?', [], async () => {})
  assert.ok(wired.offered[0]!.includes('get_section'))
})

test('get_section: the section result grounds the answer, cited', async () => {
  const { ctx } = ctxWith({ sections: async () => SECTION }, [call('get_section', '{"section":"alert_rules"}'), text('Critical alerts are due in 24 hours [S1].')])
  const r = await runGraphAgent(ctx, 'What are our fix-time targets?', [], async () => {})
  assert.match(r.content, /due in 24 hours/)
  assert.equal(r.sources[0]?.type, 'section')
})

test('get_section: an unknown section name is refused by the schema', async () => {
  let ran = 0
  const { ctx } = ctxWith({ sections: async () => { ran++; return SECTION } }, [call('get_section', '{"section":"bogus"}'), text("I don't know.")])
  const r = await runGraphAgent(ctx, 'What are our fix-time targets?', [], async () => {})
  assert.equal(ran, 0)
  assert.equal(r.sources.length, 0)
})

test('get_frameworks: offered only when wired', async () => {
  const without = ctxWith({}, [text('No data [S1].')])
  await runGraphAgent(without.ctx, 'Are we meeting RMiT?', [], async () => {})
  assert.ok(!without.offered.flat().includes('get_frameworks'))
  const wired = ctxWith({ frameworks: async () => FRAMEWORKS }, [text('Nothing.')])
  await runGraphAgent(wired.ctx, 'Are we meeting RMiT?', [], async () => {})
  assert.ok(wired.offered[0]!.includes('get_frameworks'))
})

test('get_frameworks fits for a framework question without a fresh status: cited as frameworks', async () => {
  let ran = 0
  const { ctx } = ctxWith({ frameworks: async () => { ran++; return FRAMEWORKS } }, [call('get_frameworks'), text('RMiT 10.49 is met at 95% [S1].')])
  const r = await runGraphAgent(ctx, 'How do we stand on RMiT?', [], async () => {})
  assert.equal(ran, 1)
  assert.match(r.content, /RMiT 10.49 is met/)
  assert.equal(r.sources[0]?.type, 'frameworks')
})

test('namesFramework: framework words only', () => {
  for (const q of ['How are we doing on PDPA?', 'RMiT status', 'are we compliant', 'tahap pematuhan']) assert.equal(namesFramework(q), true, q)
  for (const q of ['which assets have no owner', 'drift on web-01']) assert.equal(namesFramework(q), false, q)
})

test('a non-framework question still refreshes problems', async () => {
  const sqls: string[] = []
  const { ctx } = ctxWith({ query: (async (sql: string) => { sqls.push(sql); return [] }) as any }, [text("I don't know.")])
  await runGraphAgent(ctx, 'Which assets have no owner?', [], async () => {})
  assert.ok(sqls.some(q => q.includes('FROM agents WHERE tenant_id')))
})
