// The chat's own SQL on D1: list_problems ordering, advisory lookup by prefix, and the query wrapper the chat meters.
// Postgres originals: `(props ->> 'rank')::numeric DESC NULLS LAST`, `advisory_id::text LIKE $2`, `status::text = ANY($3::text[])`.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { kgQuery, type Q } from './store'
import { runGraphAgent, type GraphCtx } from './agent'
import { IDK, type ChatMessage, type ModelReply, type ToolCall } from './guard'
import { MIGRATION_ACTIONS } from '../lib/actions'

type T = ReturnType<typeof testDb>
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args: unknown, id = 'c1'): ToolCall => ({ id, type: 'function', function: { name, arguments: JSON.stringify(args) } })
const tools = (...calls: ToolCall[]): ModelReply => ({ text: '', toolCalls: calls, truncated: false })

function model(kind: string, replies: ModelReply[]) {
  let classified = false, next = 0
  const ai: GraphCtx['ai'] = async (messages: ChatMessage[]) => {
    if (!classified) { classified = true; return text(kind) }
    if (String(messages[0]?.content ?? '').includes('reviewing an assistant')) return text('{"ok": true, "reasons": []}')
    return replies[next++] ?? text(IDK)
  }
  return ai
}

function run(t: T, o: { role: 'superadmin' | 'tenant_admin'; tenantId: string | null; replies: ModelReply[]; question: string; kind?: string; q?: Q }) {
  const env = testEnv(t)
  const ctx: GraphCtx = {
    query: o.q ?? kgQuery(env), env, ai: model(o.kind ?? 'system', o.replies),
    user: { userId: 'u1', role: o.role === 'superadmin' ? 'superadmin' : 'tenant_user', actions: o.role === 'superadmin' ? [] : MIGRATION_ACTIONS.tenant_admin, tenantId: o.tenantId },
  }
  const events: Array<Record<string, unknown>> = []
  return { env, events, result: runGraphAgent(ctx, o.question, [], async (e) => { events.push(e) }) }
}
const finalOf = (events: Array<Record<string, unknown>>) => events.find(e => 'sources' in e) as { sources: Array<{ key: string }> } | undefined

const problem = (t: T, key: string, rank: unknown, title = key) =>
  t.raw.prepare(`INSERT INTO kg_nodes (key, tenant_id, visibility, role_group, type, title, body, props) VALUES (?, NULL, 'platform', 'analyst', 'problem', ?, 'Problem body', ?)`)
    .run(key, title, JSON.stringify(rank === undefined ? {} : { rank, severity: 'high' }))

test('listProblems orders rank numerically, \'10\' above \'9\', NULL rank last', async () => {
  const t = testDb()
  problem(t, 'problem:nine', '9')
  problem(t, 'problem:ten', '10')
  problem(t, 'problem:none', undefined)
  problem(t, 'problem:num', 9.5)
  problem(t, 'problem:big', 100)
  const { result, events } = run(t, { role: 'superadmin', tenantId: null, question: 'how do I fix the worst platform problems?', replies: [tools(call('list_problems', {})), text('Ranked [S1] [S2] [S3] [S4] [S5].')] })
  await result
  assert.deepEqual(finalOf(events)?.sources.map(s => s.key), ['problem:big', 'problem:ten', 'problem:num', 'problem:nine', 'problem:none'])
  t.close()
})

test('listProblems with a severity filter binds it as ?N after the access parameters', async () => {
  const t = testDb()
  problem(t, 'problem:hi', 5)
  t.raw.prepare(`INSERT INTO kg_nodes (key, tenant_id, visibility, role_group, type, title, body, props) VALUES ('problem:lo', NULL, 'platform', 'analyst', 'problem', 'lo', 'b', '{"rank":50,"severity":"low"}')`).run()
  const { result, events } = run(t, { role: 'superadmin', tenantId: null, question: 'how do I fix the worst platform problems?', replies: [tools(call('list_problems', { severity: 'high' })), text('One [S1].')] })
  await result
  assert.deepEqual(finalOf(events)?.sources.map(s => s.key), ['problem:hi'])
  t.close()
})

const P1 = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const P2 = '7c9e6679-aaaa-40de-944b-e07fc1f90ae7'

async function advisory(t: T, tenant: string, id: string, status = 'open') {
  const assetId = await seedAsset(t.db, { tenantId: tenant, hostname: 'web-01' } as never)
  const eventId = await seedEvent(t.db, { assetId, eventType: 'port_opened' as never, details: { port: 22 } as never, status: 'resolved' as never })
  t.raw.prepare(`INSERT INTO advisories (advisory_id, event_id, summary, recommended_action, status) VALUES (?, ?, 'Patch web-01', 'do it', ?)`).run(id, eventId, status)
}

const propose = (id: string) => tools(call('propose_resolve_advisory', { advisory_id: id }))

test('proposeResolve finds an advisory by its 8-character prefix and refuses an ambiguous prefix', async () => {
  const t = testDb()
  const A = await seedTenant(t.db)
  const B = await seedTenant(t.db)
  await advisory(t, A, P1)
  const a = run(t, { role: 'tenant_admin', tenantId: A, kind: 'fix', question: 'close advisory 7c9e6679', replies: [propose('7c9e6679'), text('Advisory 7c9e6679 can be closed once you press Confirm [S1].')] })
  const r = await a.result
  assert.equal(r.proposal?.advisory_id, P1)
  // A second active advisory with the same prefix: ambiguous, nothing proposed.
  await advisory(t, A, P2)
  const amb = run(t, { role: 'tenant_admin', tenantId: A, kind: 'fix', question: 'close advisory 7c9e6679', replies: [propose('7c9e6679'), text(IDK)] })
  const ra = await amb.result
  assert.equal(ra.proposal, null)
  // A longer prefix tells them apart.
  const ok = run(t, { role: 'tenant_admin', tenantId: A, kind: 'fix', question: 'close advisory 7c9e6679-aaaa', replies: [propose('7c9e6679-aaaa'), text('Advisory 7c9e6679 can be closed once you press Confirm [S1].')] })
  assert.equal((await ok.result).proposal?.advisory_id, P2)
  // Another company never sees it.
  const other = run(t, { role: 'tenant_admin', tenantId: B, kind: 'fix', question: 'close advisory 7c9e6679-aaaa', replies: [propose('7c9e6679-aaaa'), text(IDK)] })
  assert.equal((await other.result).proposal, null)
  t.close()
})

test('proposeResolve does not offer a resolved advisory', async () => {
  const t = testDb()
  const A = await seedTenant(t.db)
  await advisory(t, A, P1, 'resolved')
  const s = run(t, { role: 'tenant_admin', tenantId: A, kind: 'fix', question: 'close advisory 7c9e6679', replies: [propose('7c9e6679'), text(IDK)] })
  assert.equal((await s.result).proposal, null)
  t.close()
})

test('the chat\'s query wrapper forwards decode and batch', async () => {
  const t = testDb()
  const A = await seedTenant(t.db)
  await advisory(t, A, P1)              // the seeds queue outbox rows: the pre-answer drain writes them with q.batch
  const real = kgQuery(testEnv(t))
  const seen = { decodes: 0, batches: 0 }
  const q: Q = async (text, params, decode) => { if (decode) seen.decodes++; return real(text, params, decode) }
  q.batch = async (stmts) => { seen.batches++; return real.batch!(stmts) }
  q.stats = real.stats
  problem(t, 'problem:one', 3)
  t.raw.prepare(`UPDATE kg_nodes SET tenant_id = ?, visibility = 'company' WHERE key = 'problem:one'`).run(A)
  const s = run(t, { role: 'tenant_admin', tenantId: A, q, question: 'what should I fix first?', replies: [tools(call('list_problems', {})), text('One [S1].')] })
  await s.result
  assert.ok(seen.batches > 0, 'the drain reached q.batch through the wrapper')
  assert.ok(seen.decodes > 0, 'a decode reached the raw query through the wrapper')
  t.close()
})
