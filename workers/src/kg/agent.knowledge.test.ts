import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args = '{}'): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name, arguments: args } }], truncated: false })

/** One run with the classifier's label fixed; records every message list the answer calls saw. */
function run(question: string, label: string, replies: ModelReply[], extra: Partial<GraphCtx> = {}) {
  const seen: ChatMessage[][] = []
  const ai = async (messages: ChatMessage[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text(label)
    seen.push([...messages])
    return replies.shift() ?? text("I don't know.")
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, ...extra } as unknown as GraphCtx
  return { seen, go: () => runGraphAgent(ctx, question, [], async () => {}) }
}

// ── R4: knowledge questions on the company-data path use the knowledge base ──
const SNMP = 'How should I secure SNMP on my switches and printers?'

test('R4: a company-data answer cited only to the knowledge base is released', async () => {
  const r = run(SNMP, 'system', [call('search_knowledge', '{"query":"secure SNMP"}'), text('Use SNMPv3 with authentication and encryption, and change default community strings [K1].')])
  const out = await r.go()
  assert.match(out.content, /SNMPv3/)
  assert.ok(out.sources.some(s => s.type === 'knowledge'))
})

test('R4: a knowledge question on the company-data path gets the matching entries up front', async () => {
  const q = 'What is the difference between CVSS and EPSS, and which should I use to prioritise patching?'
  const r = run(q, 'system', [text('CVSS describes how bad exploitation would be, EPSS how likely it is [K1].')])
  const out = await r.go()
  const first = r.seen[0]!.map(m => String(m.content ?? '')).join('\n')
  assert.match(first, /estimates the probability/)
  assert.match(out.content, /how likely it is/)
  assert.ok(out.sources.some(s => s.type === 'knowledge'))
})

test('R4: a plain company question gets no knowledge entries up front', async () => {
  const r = run('Which assets have no owner?', 'system', [text("I don't know.")])
  await r.go()
  assert.doesNotMatch(r.seen[0]!.map(m => String(m.content ?? '')).join('\n'), /knowledge base/i)
})

test('R4: a knowledge citation does not vouch for a company count', async () => {
  const r = run(SNMP, 'system', [call('search_knowledge', '{"query":"secure SNMP"}'), text('You have 4242 switches with SNMP open; use SNMPv3 [K1].')])
  const out = await r.go()
  assert.doesNotMatch(out.content, /4242/)
})
