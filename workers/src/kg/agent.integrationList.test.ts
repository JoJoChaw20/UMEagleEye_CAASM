import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { CHAT_SUBREQUESTS, RESULT_CHARS, resultText, runGraphAgent, type GraphCtx } from './agent'
import { integrationRunner, LIVE_INTEGRATION_SUBREQUESTS, type LookupDeps } from './integrationLookup'
import { integrationListRunner, LIST_MAX, LIVE_LIST_SUBREQUESTS, type ListDeps } from './integrationList'
import type { IntegrationRow } from '../services/integrationSync'
import type { Q, Stmt } from './store'
import type { ToolCall } from './guard'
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

const ROW = { integrationId: 'int-aws', tenantId: T, kind: 'aws', name: 'AWS prod', settings: {}, secret: null, enabled: true } as unknown as IntegrationRow
const sync = (v: unknown) => v as never

test('list_integration: a maximal list and its ref stay under RESULT_CHARS, so the note is never cut', async () => {
  const long = 'x'.repeat(200)
  const records = Array.from({ length: LIST_MAX }, (_, i) => ({
    external_id: `i-${i}-${long}`, name: `${long}-${i}`, status: 'running', status_label: long, os: long, asset_tag: long,
    cloud: { region: long, size: long }, ips: ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5'],
  }))
  const publicIps = Object.fromEntries(records.map(r => [r.external_id, ['203.0.113.1', '203.0.113.2', '203.0.113.3', '203.0.113.4', '203.0.113.5']]))
  const deps: ListDeps = {
    integrations: async () => [ROW],
    list: async () => sync({ ok: true, records: [...records, ...records.slice(0, 3)], publicIps, complete: false, unchecked: ['ap-southeast-1', 'eu-west-1'], reasons: ['2 regions could not be read'] }),
    now: () => Date.UTC(2026, 11, 9),
  }
  const runner = integrationListRunner({} as Env, user, null, deps)
  const { ctx, toolResults } = ctxWith({ integrationList: runner }, [call('list_integration', '{"integration":"aws","filter":"public"}'), text('Some are public [S1].')])
  const r = await runGraphAgent(ctx, QUESTION, [], async () => {})
  assert.equal(r.sources[0]?.key, 'integration-list:aws:public')
  const msg = toolResults.find(t => t.includes('"records"'))
  assert.ok(msg, 'the list reached the model')
  const json = msg!.slice(msg!.indexOf('{"'), msg!.lastIndexOf('}') + 1)
  assert.ok(json.length < RESULT_CHARS, `${json.length}`)
  const parsed = JSON.parse(json) as Record<string, unknown>
  assert.notEqual(parsed.truncated, true, 'not a cut preview')
  assert.equal(parsed.ref, 'S1')
  assert.equal(parsed.complete, false)
  assert.match(String(parsed.note), /^This list is not complete \(2 regions could not be read; .*\)\. Do not say that none exist\.$/)
  assert.ok(parsed.public_means && parsed.unchecked_regions && parsed.scope_note)
  assert.ok((parsed.records as unknown[]).length < LIST_MAX, 'the runner cut the list to fit')
})

const ROUTE_REQUESTS = 4
const toolCall = (name: string, args: unknown, id: string): ToolCall => ({ id, type: 'function', function: { name, arguments: JSON.stringify(args) } })

/** The worst case of subrequests.test.ts, for a Tenant Superadmin who also lists and looks up live. */
async function liveChat(listName = 'list_integration') {
  const counts: Record<string, number> = {}
  const tick = (what: string, n = 1) => { counts[what] = (counts[what] ?? 0) + n }
  const total = () => Object.values(counts).reduce((a, b) => a + b, 0)
  const NODE = { key: 'asset:1', type: 'asset', title: 'web-01', body: 'Device web-01, IP 10.0.0.5.', props: {}, source_ref: null }
  // The backlog, stale performance history and many changed nodes of subrequests.test.ts worstCase: the chat's
  // refresh and drain spend what they may, so only the budget keeps the live tools inside the limit.
  const ids = Array.from({ length: 100 }, (_, i) => `e${String(i).padStart(3, '0')}`)
  const claimed = ids.map(id => ({ table_name: 'events', row_pk: id, tenant_id: T, changed_at: '2026-11-09 00:00:00+00' }))
  const eventRows = ids.slice(2).map((id, i) => ({
    event_id: id, asset_id: `a${i}`, tenant_id: T, event_type: 'cve_detected', severity: 'high', status: 'open', occurrences: 1,
    details: { cve_id: `CVE-2024-${10000 + i}` }, timestamp: '2026-11-09T00:00:00Z', hostname: i === 50 ? 'POISON' : `h${i}`, ip_address: '10.0.0.1',
  }))
  const assetFacts = Array.from({ length: 120 }, (_, i) => ({ key: `asset:${i}`, title: `web-${i}`, props: { internetFacing: true, ports: [3389], criticality: 1 } }))
  const windows = [1, 2, 3, 4].map(h => ({
    start: `2026-11-09T0${h}:00:00.000Z`, end: `2026-11-09T0${h + 1}:00:00.000Z`, requests: 40, errors: 20, errorRate: 0.5, avgMs: 2500, dbShare: 0.3,
    slowRoutes: [{ route: '/api/v1/events', requests: 20, avgMs: 2500, maxMs: 6000, errorRate: 0, slow: true }],
    jobs: [{ name: 'kg_sync', runs: 1, failed: 0, avgMs: 900, maxMs: 900 }], scanRequests: 3, slow: true,
  }))
  let link = 0
  const answer = (sql: string, params: unknown[] = []): Array<Record<string, unknown>> => {
    if (sql.includes('INSERT INTO kg_nodes') && String(params[0]).includes('POISON')) throw new Error('invalid input syntax')
    if (sql.includes('UPDATE kg_outbox o SET claimed_until = now()')) return claimed
    if (sql.includes('FROM events t')) return eventRows.filter(r => (params[0] as string[]).includes(r.event_id))
    if (sql.includes('quarantined')) return [{ n: 40, quarantined: 0 }]
    if (sql.includes("type = 'asset'") && sql.includes('SELECT key, title, props')) return assetFacts
    if (sql.includes('AS my_assets')) return [{ assets: 120, my_assets: 0, critical: 0, advisories: 0 }]
    if (sql.includes('max(updated_at)')) return [{ at: null }]
    if (sql.includes("props ->> 'start' <")) return [{ key: 'perf:window:2026-10-01T00:00:00.000Z' }]
    if (sql.includes("props ->> 'start' >")) return windows.map(props => ({ props }))
    if (sql.includes('AS start')) return windows.map(w => ({ start: w.start }))
    if (sql.includes('FROM kg_outbox') && sql.includes('stuck')) return [{ n: 900, oldest: '2026-11-09T00:00:00Z', stuck: 1 }]
    if (sql.includes("props ->> 'rule' = ANY")) return [{ key: 'problem:platform:gone' }]
    if (sql.includes('ts_rank') || sql.includes('<=>') || sql.includes('n.key = $1')) return [NODE]
    if (sql.includes('FROM kg_edges e JOIN')) { link++; return [{ ...NODE, key: `asset:l${link}`, from_key: 'asset:1', to_key: `asset:l${link}`, relation: 'LINKS' }] }
    return []
  }
  const q = (async (sql: string, params?: unknown[]) => { tick('database'); return answer(sql, params) }) as Q
  q.batch = async (stmts: Stmt[]) => { tick('database'); return stmts.map(x => answer(x.text, x.params)) }
  const kv = { get: async () => { tick('kv'); return null }, put: async () => { tick('kv') }, delete: async () => { tick('kv') } }
  const aiBinding = { run: async (_m: string, input: { text: string[] }) => { tick('ai'); return { data: input.text.map(() => [0.1, 0.2, 0.3]) } } }
  const env = { DATABASE_URL: 'x', KV_CACHE: kv, AI: aiBinding, ADVISORY_QUEUE: { send: async () => { tick('queue') } }, CF_ACCOUNT_ID: 'acct', CF_ANALYTICS_TOKEN: 'tok' } as unknown as Env

  // Real runners, fake deps that spend what the real ones spend at worst: each fetch is one subrequest.
  let listRan = 0, lookupRan = 0
  const listDeps: ListDeps = {
    integrations: async () => { tick('database'); return [ROW] },
    list: async () => { listRan++; tick('fetch', 5); return sync({ ok: true, records: [{ external_id: 'i-0abc', name: 'web-01', status: 'running', ips: ['10.0.0.5'] }], publicIps: { 'i-0abc': ['203.0.113.5'] }, complete: true }) },
    now: () => Date.now(),
  }
  const lookupDeps: LookupDeps = {
    integrations: async () => { tick('database'); return [ROW] },
    hint: async () => { tick('database'); return null },
    find: async () => { lookupRan++; tick('fetch', 6); return sync({ ok: true, records: [{ external_id: 'i-0abc', name: 'web-01', status: 'running' }] }) },
    now: () => Date.now(),
  }
  const listRunner = integrationListRunner(env, user, null, listDeps)
  const lookupRunner = integrationRunner(env, user, null, lookupDeps)

  let classified = false, rounds = 0
  const ai: GraphCtx['ai'] = async (_messages, offered) => {
    tick('model')
    if (!classified) { classified = true; return text('system') }
    if (offered?.length) {
      rounds++
      const calls = rounds === 1 ? [toolCall(listName, { integration: 'aws', filter: 'public' }, 'l1'), toolCall('lookup_integration', { query: 'web-01', integration: 'aws' }, 'k1')] : []
      calls.push(toolCall('search_graph', { query: 'web servers' }, `s${rounds}`), toolCall('follow_links', { key: 'asset:1', depth: 2 }, `f${rounds}`))
      return { text: '', toolCalls: calls, truncated: false }
    }
    return text('web-01 is public [S1].')
  }
  const analytics = [1, 2, 3, 4].map(h => ({ bucket: `2026-11-09 0${h}:00:00`, kind: 'req', name: '/api/v1/events', n: 20, errors: 10, total_ms: 50000, db_ms: 1000, max_ms: 6000 }))
  const realFetch = globalThis.fetch
  globalThis.fetch = (async () => { tick('fetch'); return new Response(JSON.stringify({ data: analytics })) }) as typeof fetch
  const err = console.error, warn = console.warn
  console.error = () => {}; console.warn = () => {}
  try {
    const ctx = { query: q, env, ai, user, pickedTenant: null, integration: lookupRunner, integrationList: listRunner } as unknown as GraphCtx
    const r = await runGraphAgent(ctx, QUESTION, [], async () => {})
    return { r, counts, total: ROUTE_REQUESTS + total(), listRan, lookupRan }
  } finally { console.error = err; console.warn = warn; globalThis.fetch = realFetch }
}

test('a chat using lookup_integration and list_integration stays within 45 subrequests', async t => {
  const w = await liveChat()
  const breakdown = `${w.total} subrequests: ${JSON.stringify({ route: ROUTE_REQUESTS, ...w.counts })}`
  t.diagnostic(breakdown)
  assert.ok(w.total <= CHAT_SUBREQUESTS, breakdown)
  assert.equal(w.r.failed, false)
  assert.equal(w.listRan, 1, 'the list ran once')
  assert.equal(w.lookupRan, 1, 'the lookup ran once')
  assert.ok(w.r.sources.some(x => x.key === 'integration-list:aws:public' && x.type === 'integration'), JSON.stringify(w.r.sources))
})
