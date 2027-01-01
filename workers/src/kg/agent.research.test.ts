// Plan B: the chat's research_official tool, from the route's runner; L-numbered and cited.
import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args: string): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name, arguments: args } }], truncated: false })
const FOUND = { cves: [], techniques: [{ id: 'T1055', name: 'Process Injection', url: 'https://attack.mitre.org/techniques/T1055/' }], weaknesses: [], nvd: 'ok', label: 'From official data, not yet reviewed' }

function ctxWith(research: GraphCtx['research'], replies: ModelReply[]) {
  const offered: string[][] = []
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    if (tools) offered.push((tools as { function: { name: string } }[]).map(t => t.function.name))
    return replies.shift() ?? text("I don't know.")
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, research } as unknown as GraphCtx
  return { ctx, offered }
}

test('research_official: offered only when wired; the result is an L ref with the official link', async () => {
  const without = ctxWith(undefined, [text('No.')])
  await runGraphAgent(without.ctx, 'What is process injection?', [], async () => {})
  assert.ok(!without.offered.flat().includes('research_official'))
  const asked: string[] = []
  const w = ctxWith(async (q) => { asked.push(q); return FOUND }, [call('research_official', '{"query":"process injection"}'), text('Process injection is ATT&CK T1055 [L1].')])
  const r = await runGraphAgent(w.ctx, 'What is process injection?', [], async () => {})
  assert.ok(w.offered[0]!.includes('research_official'))
  assert.deepEqual(asked, ['process injection'])
  const src = r.sources.find(s => s.type === 'official')
  assert.ok(src, 'cited as official')
  assert.equal(src!.url, 'https://attack.mitre.org/techniques/T1055/')
  assert.doesNotMatch(`${src!.key} ${src!.title}`, /process|injection/i, 'the ref carries no words of the question')
})
