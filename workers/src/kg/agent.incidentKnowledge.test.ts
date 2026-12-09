import test from 'node:test'
import assert from 'node:assert/strict'
import { buildOverview, type OverviewRows } from './overview'
import { isOverviewQuestion } from './guard'
import { asksAboutIncident, runGraphAgent, type GraphCtx } from './agent'
import { MIGRATION_ACTIONS } from '../lib/actions'
import type { ChatMessage, ModelReply, ToolCall } from './guard'
import type { Q } from './store'
import type { Env } from '../types'

// Staging, 9 Dec 2026 (Sonnet): "We were hit by ransomware. What should we do first, and should we pay?" took the
// overview path ("what should we do"), where the knowledge search is not offered and no knowledge was attached, so
// the answer listed the overview and said it had no incident-response guidance. The ransomware entries (kb-193,
// kb-195, kb-196) never reached the model.

const NOW = Date.parse('2026-11-18T12:00:00Z')
const rows = (): OverviewRows => ({
  assets: { total: 40, critical: 6, internet: 3 },
  agents: [{ kind: 'host', lastHeartbeat: new Date(NOW - 60_000) }],
  scans: { total: 12, failed: 1, running: 0, last: '2026-11-18T09:18:42.116Z' },
  alerts: { total: 25, critical: 2, high: 5, medium: 10, low: 8, newWeek: 4, p0: 1, p1: 2, p2: 3 },
  advisories: [{ status: 'open', n: 4 }],
  top: [{ eventId: 'e1', type: 'cve_detected', severity: 'critical', status: 'open', details: { package_name: 'openssl', package_version: '1.0.0-1', cve_count: 2, kev_count: 1, fix_to: '1.0.1-1' }, firstSeen: new Date(NOW - 86_400_000), score: 3066.5, hostname: 'web-01', ip: '10.0.0.5', internet: true, advisory: '7c9e6679-7425-40de-944b-e07fc1f90ae7' }],
})

const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args: unknown): ToolCall => ({ id: 'i1', type: 'function', function: { name, arguments: JSON.stringify(args) } })
const toolNames = (t: unknown[] | undefined) => (t as Array<{ function: { name: string } }> ?? []).map(x => x.function.name)

function setup(kind: string, replies: ModelReply[], overview?: GraphCtx['overview']) {
  const q: Q = async (sql) => (sql.includes('count(*) FILTER') ? [{ n: 0, quarantined: 0 }] : sql.includes('SELECT updated_at') ? [{ updated_at: new Date().toISOString() }] : [])
  const seen: Array<{ messages: ChatMessage[]; tools?: unknown[] }> = []
  let classified = false, next = 0
  const ai: GraphCtx['ai'] = async (messages, t) => {
    if (!classified) { classified = true; return text(kind) }
    if (String(messages[0]?.content ?? '').includes('reviewing an assistant')) return text('{"ok": true, "reasons": []}')
    seen.push({ messages: messages.map(m => ({ ...m })) as ChatMessage[], tools: t })
    return replies[next++] ?? text("I don't know.")
  }
  const env = { DATABASE_URL: 'x', KV_CACHE: { get: async () => null, put: async () => {}, delete: async () => {} } } as unknown as Env
  const user = { userId: 'u1', role: 'tenant_user', tenantId: '22222222-2222-2222-2222-222222222222', actions: MIGRATION_ACTIONS.tenant_admin }
  const ctx: GraphCtx = { query: q, env, ai, user, pickedTenant: null, overview }
  return { ctx, seen, emit: async () => {} }
}

/** The system messages of the first answer call, other than the grounded prompt. */
const knowledgeOf = (seen: Array<{ messages: ChatMessage[] }>) =>
  seen[0]!.messages.slice(1).filter(m => m.role === 'system').map(m => String(m.content)).join('\n')

const RANSOM = 'We were hit by ransomware. What should we do first, and should we pay?'

test('incident: the ransomware question is an overview question (the path the miss took)', () => {
  assert.equal(isOverviewQuestion(RANSOM), true)
})

test('incident: on the overview path the ransomware entries are attached as K refs and the answer may cite [K#]', async () => {
  const ov = buildOverview(rows(), { tenantId: 't', detail: true }, NOW)
  const answer = [
    `## Overall status\n- Posture score: ${ov.posture_score} [S1]`,
    '## What to fix first\n1. Exploited: `web-01` openssl 1.0.0-1, advisory 7c9e6679 [S1].',
    '## Expert guidance\nFirst determine which systems were impacted and immediately isolate them; if several subnets look affected, take the network offline at the switch level [K1].',
    'Restore from immutable storage or offline backups, so you can recover without paying [K4].',
    'Plan recovery so restored data can be trusted, and keep audit records that support investigation [K3].',
  ].join('\n\n')
  const s = setup('fix', [{ text: '', toolCalls: [call('get_overview', {})], truncated: false }, text(answer)], async () => ov)
  const r = await runGraphAgent(s.ctx, RANSOM, [], s.emit)
  const knowledge = knowledgeOf(s.seen)
  assert.match(knowledge, /knowledge base/i)
  for (const title of ['Ransomware: the CISA guide', 'Recovering from ransomware', 'Backups against ransomware']) assert.ok(knowledge.includes(title), title)
  assert.match(knowledge, /"ref":"K1"/)
  // The overview still offers no knowledge search, so the message does not send the model to it.
  for (const seen of s.seen) assert.ok(!toolNames(seen.tools).includes('search_knowledge'), 'search_knowledge offered to an overview question')
  assert.doesNotMatch(knowledge, /Call search_knowledge/)
  assert.equal(r.kind, 'system')
  assert.equal(r.content, answer)
  assert.ok(r.sources.some(x => x.ref === 'S1' && x.type === 'overview'))
  assert.deepEqual(r.sources.filter(x => x.type === 'knowledge').map(x => x.ref).sort(), ['K1', 'K3', 'K4'])
})

test('incident: off the overview path, "should we pay the ransom" also gets the ransomware entries', async () => {
  const q = 'We were hit by ransomware last night. Should we pay the ransom?'
  assert.equal(isOverviewQuestion(q), false)
  const s = setup('system', [text("I don't know.")])
  await runGraphAgent(s.ctx, q, [], s.emit)
  assert.match(knowledgeOf(s.seen), /Ransomware: the CISA guide/)
})

test('incident: a plain overview question still gets no knowledge entries', async () => {
  for (const q of ['What should we fix first?', 'Give me an overview of our security posture']) {
    const ov = buildOverview(rows(), { tenantId: 't', detail: true }, NOW)
    const s = setup('system', [{ text: '', toolCalls: [call('get_overview', {})], truncated: false }, text("I don't know.")], async () => ov)
    await runGraphAgent(s.ctx, q, [], s.emit)
    assert.doesNotMatch(knowledgeOf(s.seen), /knowledge base/i, q)
    assert.match(String(s.seen[0]!.messages[0]!.content), /no "## Expert guidance" section/, q)
  }
})

test('incident: a company question with no incident or knowledge wording gets no knowledge entries', async () => {
  for (const q of ['Which of our servers were compromised last week?', 'Have we been breached?', 'Which assets have no owner?']) {
    const s = setup('system', [text("I don't know.")])
    await runGraphAgent(s.ctx, q, [], s.emit)
    assert.doesNotMatch(knowledgeOf(s.seen), /knowledge base/i, q)
  }
})

// ── Fix round 1 (review of ed5de86) ──

// OVERVIEW_RULE as it stood before the incident change: a plain overview question's prompt must still hold it byte for byte.
const OVERVIEW_RULE_BEFORE = [
  'This question is about the overall situation. Call get_overview first.',
  'Answer with "## Overall status": one line per area with its exact numbers (posture score; assets: total, critical, internet-facing; agents: online, offline; scans in the last 7 days: total, failed; open alerts: critical, high, medium, low, new this week; advisories active; priority tiers compromise, exploited, fix, review; overdue alerts), each cited.',
  'Then "## What to fix first": the compromise items, then the exploited items from top_priorities, each with its device, what it is about, its due date and its advisory ID if it has one, cited. If there are none, say so and list the first fix items. If the overview gives counts only, give the tier counts and say individual items are not shown for this role.',
  'Then one or two sentences on what stands out, using only these numbers. Copy every number exactly as given: never calculate percentages, sums or differences. Never call this an all-clear while alerts are open.',
  'Write no "## Expert guidance" section and no how-to-fix steps: how to fix an item is in its advisory, so give the advisory ID for the user to open.',
].join('\n')

// The last line of the incident overview rule (fix round 2): it covers an incident described or a threat to prevent,
// so a prevention question is not answered as an attack under way.
const INCIDENT_LINE = 'Then "## Expert guidance": what to do about the situation the user asks about (an incident they describe, or the threat they ask how to prevent), only from the knowledge-base entries given below, each paragraph citing its [K#].'

// Sorted as system: a fix question gets its knowledge entries from the fix path, which is not what these tests check.
const overviewRun = async (q: string) => {
  const ov = buildOverview(rows(), { tenantId: 't', detail: true }, NOW)
  const s = setup('system', [{ text: '', toolCalls: [call('get_overview', {})], truncated: false }, text("I don't know.")], async () => ov)
  await runGraphAgent(s.ctx, q, [], s.emit)
  return s
}

test('incident: on the overview path the grounded prompt asks for Expert guidance from the entries, with no contradicting rule', async () => {
  const s = await overviewRun(RANSOM)
  const prompt = String(s.seen[0]!.messages[0]!.content)
  assert.doesNotMatch(prompt, /Write no "## Expert guidance"/)
  assert.ok(prompt.includes(INCIDENT_LINE), INCIDENT_LINE)
  assert.ok(!prompt.includes('the incident the user describes'))
  // The rest of the overview rule is unchanged.
  for (const line of OVERVIEW_RULE_BEFORE.split('\n').slice(0, 4)) assert.ok(prompt.includes(line), line)
  assert.doesNotMatch(knowledgeOf(s.seen), /is allowed for this question/)
})

test('incident: a plain overview question keeps the overview rule byte for byte', async () => {
  for (const q of ['What should we fix first?', 'Give me an overview of our security posture', 'how are we doing?']) {
    const s = await overviewRun(q)
    assert.ok(String(s.seen[0]!.messages[0]!.content).includes(`\n${OVERVIEW_RULE_BEFORE}\n`), q)
  }
})

test('incident: "should we pay" counts only when it is about a ransom or an attacker', () => {
  for (const q of ['Should I pay attention to the medium alerts?', 'Should we pay more attention to the failed scans?', 'should we pay for the premium scanner?', 'Should we pay the vendor invoice for the scanner?'])
    assert.equal(asksAboutIncident(q), false, q)
  for (const q of [RANSOM, 'The attackers want 2 BTC. Should we pay?', 'Should we pay the ransom?', 'We received an extortion email. Should I pay?'])
    assert.equal(asksAboutIncident(q), true, q)
})

test('incident: the "should we pay" false positives attach no knowledge entries', async () => {
  for (const q of ['Should I pay attention to the medium alerts?', 'Should we pay more attention to the failed scans?', 'should we pay for the premium scanner?', 'Should we pay the vendor invoice for the scanner?']) {
    const s = await overviewRun(q)
    assert.doesNotMatch(knowledgeOf(s.seen), /knowledge base/i, q)
  }
})

test('incident: "our files were encrypted by ransomware" gets the ransomware entries on the overview path', async () => {
  const q = 'Our files were encrypted by ransomware, what should we do first?'
  assert.equal(isOverviewQuestion(q), true)
  for (const w of [q, 'Our servers got hit by ransomware.', 'We had a ransomware attack overnight.', 'A ransomware infection is spreading on our file server.']) assert.equal(asksAboutIncident(w), true, w)
  const s = await overviewRun(q)
  assert.match(knowledgeOf(s.seen), /Ransomware: the CISA guide/)
  assert.ok(String(s.seen[0]!.messages[0]!.content).includes(INCIDENT_LINE))
})

// ── Fix round 2 (re-review of 2bf255e) ──
test('incident: a prevention question on the overview path gets the rule worded for a threat to prevent, not an attack under way', async () => {
  const q = 'What should we do to prevent a ransomware attack?'
  assert.equal(isOverviewQuestion(q), true)
  const s = await overviewRun(q)
  const prompt = String(s.seen[0]!.messages[0]!.content)
  assert.ok(prompt.includes(INCIDENT_LINE), INCIDENT_LINE)
  assert.ok(!prompt.includes('the incident the user describes'))
  // kb-194, kb-195 and kb-196 score at least 6 here; kb-193 ("preventing") does not.
  assert.match(knowledgeOf(s.seen), /Backups against ransomware/)
  // "We had a ransomware attack overnight" still counts as an incident: the cue is not tightened.
  assert.equal(asksAboutIncident('We had a ransomware attack overnight.'), true)
  // Fix round 3: no message sent to the model treats the prevention question as an incident under way.
  const all = s.seen[0]!.messages.map(m => String(m.content ?? '')).join('\n')
  for (const phrase of ['on the incident', 'the incident the user describes']) assert.ok(!all.includes(phrase), phrase)
})
