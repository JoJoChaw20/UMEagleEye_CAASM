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

// ── R4: general answers agree with the knowledge base ──
test('R4: a general answer is given the matching knowledge-base entries as reference', async () => {
  const r = run('How should I encrypt Azure VM disks now that Azure Disk Encryption is retiring?', 'general', [text('Use encryption at host for VM disks.')])
  const out = await r.go()
  const prompt = r.seen[0]!.filter(m => m.role === 'system').map(m => String(m.content)).join('\n')
  assert.match(prompt, /encryption at host/i)
  assert.match(out.content, /^\*\*General security guidance, not specific to your environment\.\*\*/)
  assert.equal(out.kind, 'general')
})

test('R4: a general question with no strong knowledge-base match gets no reference', async () => {
  const r = run('What is the capital of France?', 'general', [text('There is none.')])
  await r.go()
  assert.equal(r.seen[0]!.filter(m => m.role === 'system').length, 1)
  assert.doesNotMatch(String(r.seen[0]![0]!.content), /knowledge base/i)
})

test('R4: a public name from the reference entries (GPL-3.0-only) is not taken for a company device', async () => {
  const answer = 'MIT is permissive. GPL-3.0-only is copyleft, so check it before shipping a commercial product.'
  const r = run('Which open-source licences are risky for a commercial product, GPL or MIT?', 'general', [text(answer), text(answer)])
  const out = await r.go()
  assert.match(out.content, /GPL-3\.0-only is copyleft/)
})

test('R4: with reference entries, a company-looking name is still refused on the general path', async () => {
  const answer = 'Encrypt `web-07` and 10.0.0.5 with encryption at host.'
  const r = run('How should I encrypt Azure VM disks now that Azure Disk Encryption is retiring?', 'general', [text(answer), text(answer)])
  const out = await r.go()
  assert.doesNotMatch(out.content, /web-07|10\.0\.0\.5/)
})

// ── Fix round 1, I3: a knowledge citation does not vouch for a claim about the company ──
test('I3: "Your switches use SNMPv2c [K1]" with no company record is not released', async () => {
  const claim = 'Your switches use SNMPv2c [K1]. Move them to SNMPv3 with authentication and encryption [K1].'
  const r = run(SNMP, 'system', [text(claim), text(claim)])
  const out = await r.go()
  assert.doesNotMatch(out.content, /Your switches use SNMPv2c/)
})

test('I3: "You have no exposed RDP [K1]" with no company record is not released', async () => {
  const claim = 'You have no exposed RDP [K1].'
  const r = run('How should I secure RDP on my servers?', 'system', [text(claim), text(claim)])
  const out = await r.go()
  assert.doesNotMatch(out.content, /You have no exposed RDP/)
})

test('I3: an answer resting on the knowledge base alone carries the general-guidance label', async () => {
  const answer = 'Configure your switches to use SNMPv3 with authentication and encryption [K1]. If your devices still use v2c, change the default community strings [K1].'
  const r = run(SNMP, 'system', [text(answer)])
  const out = await r.go()
  assert.match(out.content, /SNMPv3/)
  assert.match(out.content, /General security guidance/)
})

test('I3: companyClaimProblems flags claims, not advice', async () => {
  const { companyClaimProblems } = await import('./agent')
  assert.equal(companyClaimProblems('Your switches use SNMPv2c [K1].').length, 1)
  assert.equal(companyClaimProblems('You have no exposed RDP [K1].').length, 1)
  assert.equal(companyClaimProblems('Your switches use SNMPv2c [S1].').length, 0)
  assert.equal(companyClaimProblems('Configure your switches to use SNMPv3 [K1].').length, 0)
  assert.equal(companyClaimProblems('If your devices still use v2c, change the community strings [K1].').length, 0)
  assert.equal(companyClaimProblems('Use SNMPv3 with authPriv [K1].').length, 0)
})

// ── Product help: how UMEagleEye itself works, returned beside the guidance, labelled as product behaviour ──
test('search_knowledge: a product question also gets product-help entries, labelled and without an outside link', async () => {
  const r = run('How does UMEagleEye calculate the risk score?', 'system', [call('search_knowledge', '{"query":"how does UMEagleEye calculate the risk score"}'), text('It weighs CVSS, EPSS and criticality [K1].')])
  await r.go()
  const tool = r.seen[1]!.find(m => m.role === 'tool')
  const body = JSON.parse(String(tool?.content ?? '').replace(/^[\s\S]*?<untrusted_data>\n/, '').replace(/\n<\/untrusted_data>[\s\S]*$/, ''))
  assert.ok(Array.isArray(body.results) && body.results.length <= 4)
  assert.equal(body.product[0].source, 'UMEagleEye (how this product works)')
  assert.match(body.product[0].title, /risk score/i)
  assert.ok(body.product[0].where)
  assert.match(body.product[0].ref, /^K\d+$/)
})

test('search_knowledge: a question with no product match has no product key', async () => {
  const r = run(SNMP, 'system', [call('search_knowledge', '{"query":"secure SNMP community strings"}'), text('Use SNMPv3 [K1].')])
  await r.go()
  const tool = r.seen[1]!.find(m => m.role === 'tool')
  assert.doesNotMatch(String(tool?.content ?? ''), /"product"/)
})
