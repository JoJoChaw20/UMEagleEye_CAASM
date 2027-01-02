import test from 'node:test'
import assert from 'node:assert/strict'
import { alertWhat, buildOverview, tierOf, type OverviewRows } from './overview'
import { isOverviewQuestion } from './guard'
import { runGraphAgent, type GraphCtx } from './agent'
import { MIGRATION_ACTIONS } from '../lib/actions'
import type { ChatMessage, ModelReply, ToolCall } from './guard'
import type { Q } from './store'
import type { Env } from '../types'

const NOW = Date.parse('2026-11-18T12:00:00Z')
const rows = (over: Partial<OverviewRows> = {}): OverviewRows => ({
  assets: { total: 40, critical: 6, internet: 3 },
  agents: [{ kind: 'host', lastHeartbeat: new Date(NOW - 60_000) }, { kind: 'host', lastHeartbeat: new Date(NOW - 3 * 86_400_000) }, { kind: 'mobile', lastHeartbeat: new Date(NOW - 10 * 60_000) }],
  scans: { total: 12, failed: 1, running: 0, last: '2026-11-18T09:18:42.116Z' },
  alerts: { total: 25, critical: 2, high: 5, medium: 10, low: 8, newWeek: 4, p0: 1, p1: 2, p2: 3 },
  advisories: [{ status: 'open', n: 4 }, { status: 'in_progress', n: 1 }, { status: 'resolved', n: 9 }],
  top: [{ eventId: 'e1', type: 'cve_detected', severity: 'critical', status: 'open', details: { package_name: 'openssl', package_version: '1.0.0-1', cve_count: 2, kev_count: 1, fix_to: '1.0.1-1' }, firstSeen: new Date(NOW - 86_400_000), score: 3066.5, hostname: 'web-01', ip: '10.0.0.5', internet: true, advisory: '7c9e6679-7425-40de-944b-e07fc1f90ae7' }],
  ...over,
})

test('tierOf reads the tier back from the priority number (lib/alertRank.ts)', () => {
  assert.equal(tierOf(4085), 'Compromise')
  assert.equal(tierOf(3066.5), 'Exploited')
  assert.equal(tierOf(2051), 'Fix')
  assert.equal(tierOf(1050), 'Review')
})

test('alertWhat describes an alert in one line', () => {
  assert.equal(alertWhat('cve_detected', { package_name: 'openssl', package_version: '1.0.0-1', cve_count: 2, kev_count: 1, fix_to: '1.0.1-1' }), 'openssl 1.0.0-1: 2 CVE(s), 1 known exploited, fixed in 1.0.1-1')
  assert.equal(alertWhat('port_opened', { port: 3389, service: 'ms-wbt-server' }), 'port 3389/tcp (ms-wbt-server) open')
  assert.equal(alertWhat('weird_type', {}), 'weird type')
  // the stored keys: indicator_value (iocMatch / sightings) and kb (windowsPatch)
  assert.equal(alertWhat('cti_match', { indicator_type: 'domain', indicator_value: 'bad.example', matched_on: 'dns' }), 'threat-intel match: bad.example (dns)')
  assert.equal(alertWhat('os_patch_missing', { kb: 'KB5070773', exploited: 1 }), 'missing Windows update KB5070773')
  assert.equal(alertWhat('os_patch_missing', { kb: '5132061' }), 'missing Windows update KB5132061')   // as MSRC data stores it
  assert.equal(alertWhat('os_patch_missing', { kb: null }), 'missing Windows updates')
})

test('buildOverview gives every dashboard area and the priorities, with the dashboard posture formula', () => {
  const o = buildOverview(rows(), { tenantId: 't', detail: true }, NOW)
  assert.deepEqual(o.assets, { total: 40, critical: 6, internet_facing: 3 })
  assert.deepEqual(o.agents, { total: 3, online: 2, degraded: 0, offline: 1 })
  assert.equal(o.open_alerts.total, 25)
  assert.equal(o.advisories.active, 5)
  assert.deepEqual(o.priority_tiers, { compromise: 1, exploited: 2, fix: 3, review: 19 })
  assert.equal(typeof o.posture_score, 'number')
  const top = (o as { top_priorities: Array<Record<string, unknown>> }).top_priorities
  assert.equal(top[0]!.tier, 'Exploited')
  assert.equal(top[0]!.priority_score, 66.5)                     // the score within the tier
  assert.equal(top[0]!.device, 'web-01')
  assert.equal(top[0]!.advisory, '7c9e6679')
})

test('buildOverview with counts only never names a device or an alert', () => {
  const o = buildOverview(rows(), { detail: false }, NOW)
  assert.equal('top_priorities' in o, false)
  assert.doesNotMatch(JSON.stringify(o), /web-01|10\.0\.0\.5|openssl/)
  assert.equal(o.scope, 'all companies')
})

test('isOverviewQuestion recognises overall-situation questions', () => {
  for (const q of ['give me overall status of current scanning, is it all good? what should we priortize now', 'Summarise what is going on', "what's going on in my environment?", 'How are we doing?', 'What should I fix first?', 'Give me the big picture', 'what are our priorities this week'])
    assert.equal(isOverviewQuestion(q), true, q)
  for (const q of ['what is on web-01?', 'how do I restrict SSH?', 'explain CVE-2024-3094'])
    assert.equal(isOverviewQuestion(q), false, q)
})

// The agent: an overview question is answered from get_overview as a system answer, even when sorted as fix.
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args: unknown): ToolCall => ({ id: 'o1', type: 'function', function: { name, arguments: JSON.stringify(args) } })

function setup(kind: string, replies: ModelReply[], overview?: GraphCtx['overview'], role: 'tenant' | 'superadmin' = 'tenant') {
  const q: Q = async (sql) => (sql.includes('count(*) FILTER') ? [{ n: 0, quarantined: 0 }] : sql.includes('SELECT updated_at') ? [{ updated_at: new Date().toISOString() }] : [])
  const seen: Array<{ messages: ChatMessage[]; tools?: unknown[] }> = []
  let classified = false, next = 0, reviews = 0
  const ai: GraphCtx['ai'] = async (messages, t) => {
    if (!classified) { classified = true; return text(kind) }
    if (String(messages[0]?.content ?? '').includes('reviewing an assistant')) { reviews++; return text('{"ok": true, "reasons": []}') }
    seen.push({ messages: messages.map(m => ({ ...m })) as ChatMessage[], tools: t })
    return replies[next++] ?? text("I don't know.")
  }
  const env = { KV_CACHE: { get: async () => null, put: async () => {}, delete: async () => {} } } as unknown as Env
  const user = role === 'superadmin' ? { userId: 'u0', role: 'superadmin', tenantId: null, actions: [] } : { userId: 'u1', role: 'tenant_user', tenantId: '22222222-2222-2222-2222-222222222222', actions: MIGRATION_ACTIONS.tenant_admin }
  const ctx: GraphCtx = { query: q, env, ai, user, pickedTenant: null, overview }
  return { ctx, seen, reviews: () => reviews, emit: async () => {} }
}

test('overview: "what should we prioritise" is answered from get_overview, cited, with no fix format and no reviewer', async () => {
  const ov = buildOverview(rows(), { tenantId: 't', detail: true }, NOW)
  const answer = `## Overall status\n- Posture score: ${ov.posture_score} [S1]\n- Open alerts: 2 critical, 5 high [S1]\n- Priority tiers: compromise 1, exploited 2 [S1]\n\n## What to fix first\n1. Exploited: \`web-01\` openssl 1.0.0-1, advisory 7c9e6679 [S1].`
  const s = setup('fix', [{ text: '', toolCalls: [call('get_overview', {})], truncated: false }, text(answer)], async () => ov)
  const r = await runGraphAgent(s.ctx, 'give me overall status of current scanning, is it all good? what should we prioritize now', [], s.emit)
  assert.equal(r.kind, 'system')
  assert.equal(r.content, answer)
  assert.equal(r.sources[0]?.type, 'overview')
  assert.equal(s.reviews(), 0)
  assert.match(String(s.seen[0]!.messages[0]!.content), /Call get_overview first/)
  assert.ok((s.seen[0]!.tools as Array<{ function: { name: string } }>).some(t => t.function.name === 'get_overview'))
})

test('overview: an invented number is still refused', async () => {
  const ov = buildOverview(rows(), { tenantId: 't', detail: true }, NOW)
  const bad = '## Overall status\n- Open alerts: 777 critical [S1]'
  const s = setup('system', [{ text: '', toolCalls: [call('get_overview', {})], truncated: false }, text(bad), text(bad)], async () => ov)
  const r = await runGraphAgent(s.ctx, 'summarise what is going on', [], s.emit)
  assert.match(r.content, /I don't know/)
})

// Eval v6 (21 Nov 2026): "What should I fix first?" searched the knowledge base, wrote an uncited
// "## Expert guidance" section twice and ended as "I don't know". An overview answer lists what to fix
// and points to each advisory; how to fix it is the advisory's job.
const toolNames = (t: unknown[] | undefined) => (t as Array<{ function: { name: string } }> ?? []).map(x => x.function.name)

test('overview: "what should I fix first" is not offered the knowledge search and is told to point to advisories', async () => {
  const ov = buildOverview(rows(), { tenantId: 't', detail: true }, NOW)
  const answer = `## Overall status\n- Posture score: ${ov.posture_score} [S1]\n\n## What to fix first\n1. Exploited: \`web-01\` openssl 1.0.0-1, advisory 7c9e6679 [S1].`
  const s = setup('fix', [{ text: '', toolCalls: [call('get_overview', {})], truncated: false }, text(answer)], async () => ov)
  const r = await runGraphAgent(s.ctx, 'What should I fix first?', [], s.emit)
  assert.equal(r.content, answer)
  for (const seen of s.seen) assert.ok(!toolNames(seen.tools).includes('search_knowledge'), 'search_knowledge offered to an overview question')
  assert.match(String(s.seen[0]!.messages[0]!.content), /no "## Expert guidance" section/)
})

test('overview: a question that is not an overview is still offered the knowledge search', async () => {
  const s = setup('fix', [text("I don't know.")])
  await runGraphAgent(s.ctx, 'how do I restrict SSH on web-01?', [], s.emit)
  assert.ok(toolNames(s.seen[0]!.tools).includes('search_knowledge'))
})

test('overview: not offered when the route did not wire it', async () => {
  const s = setup('system', [text("I don't know.")])
  await runGraphAgent(s.ctx, 'how are we doing?', [], s.emit)
  assert.ok(!(s.seen[0]!.tools as Array<{ function: { name: string } }>).some(t => t.function.name === 'get_overview'))
})

test('top_priorities carry why, the lines priorityReasons gives', () => {
  const top = rows().top[0]!
  const o = buildOverview(rows({ top: [{ ...top, type: 'cti_match', severity: 'critical', details: { match_kind: 'sighting' }, rankInternet: true, criticality: 9, composite: null }] }), { tenantId: 't', detail: true }, NOW)
  assert.deepEqual(o.top_priorities![0]!.why, ['Threat intelligence matched on this device (P1 rule)', 'Device is internet-facing (+15)', 'Asset criticality 9/10'])
  assert.match(o.tiers_explained, /why lists the rules/)
})

test('top_priorities why: a missing criticality counts as 5 and a composite score is read as a number', () => {
  const top = rows().top[0]!
  const o = buildOverview(rows({ top: [{ ...top, type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 0 }, rankInternet: false, criticality: null, composite: '60.00' }] }), { tenantId: 't', detail: true }, NOW)
  const why = o.top_priorities![0]!.why
  assert.ok(why.includes('No fixed version yet (score halved)'), why.join('|'))
  assert.equal(why.some((l) => l.startsWith('Asset criticality')), false)
})
