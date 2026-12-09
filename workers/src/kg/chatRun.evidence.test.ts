import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import type { GraphCtx } from './agent'
import { EVIDENCE_ONLY_BANNER } from './evidenceOnly'
import { Meter } from './llm/meter'
import type { Outcome } from './llm/providers'
import { chatJson, type ChatRun } from './chatRun'

// The evidence-only answer (no model left) and breach nodes: the Platform Superadmin sees counts only on the
// agent path, so the evidence-only path must not print a company's breach records to it either.
const TENANT_A = '11111111-1111-4111-8111-111111111111'
const QUOTA: Outcome = { kind: 'quota', detail: 'HTTP 429 3036 daily free allocation' }
const ANALYST = ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view']

function fakeKv() {
  const store = new Map<string, string>()
  return { get: async (k: string) => store.get(k) ?? null, put: async (k: string, v: string) => { store.set(k, v) }, delete: async (k: string) => { store.delete(k) } } as unknown as KVNamespace
}
const env = () => ({ AI: {}, GROQ_API_KEY: 'g', KV_CACHE: fakeKv() }) as unknown as Env

const BREACH = { key: 'breach:b1', type: 'breach', title: 'Breach: Laptop with patient records stolen', body: 'People affected: 1200.', props: {}, source_ref: 'breach_register:b1' }
const ASSET = { key: 'asset:web-01', type: 'asset', title: 'web-01', body: 'Ubuntu 22.04 web server.', props: {}, source_ref: null }

/** Answers a node search as accessSql would: a breach node only when the query does not hide breach nodes. */
function fakeQ() {
  const seen: string[] = []
  const q = (async (text: string) => {
    seen.push(text)
    if (!/SELECT n\.key, n\.type/.test(text)) return []
    return /\.type <> 'breach'/.test(text) ? [ASSET] : [BREACH, ASSET]
  }) as unknown as GraphCtx['query']
  return { q, seen }
}

async function evidenceAnswer(user: GraphCtx['user'], pickedTenant: string | null) {
  const e = env()
  const { q, seen } = fakeQ()
  const run: ChatRun = {
    ctx: { query: q, env: e, user, pickedTenant } as Omit<GraphCtx, 'ai'>,
    meter: await Meter.load(e.KV_CACHE, e),
    call: (async () => QUOTA) as unknown as ChatRun['call'],
  }
  const r = await chatJson(run, 'What happened with the laptop and web-01?', [])
  assert.ok(r)
  assert.equal(r.body.evidence_only, true)
  assert.ok(String(r.body.content).includes(EVIDENCE_ONLY_BANNER))
  return { content: String(r.body.content), sources: JSON.stringify(r.body.sources), seen }
}

const PLATFORM: GraphCtx['user'] = { userId: 'p1', role: 'superadmin', tenantId: null, actions: [] }

test('evidence-only: the Platform Superadmin with a company picked gets no breach node text', async () => {
  const r = await evidenceAnswer(PLATFORM, TENANT_A)
  assert.ok(!r.content.includes('patient records'), 'no breach title')
  assert.ok(!r.content.includes('1200'), 'no breach body')
  assert.ok(!r.sources.includes('breach:b1'), 'no breach source')
  assert.ok(r.seen.some(t => /\.type <> 'breach'/.test(t)), 'the search hides breach nodes')
})

test('evidence-only: a tenant analyst who holds breach.view still gets breach evidence', async () => {
  const r = await evidenceAnswer({ userId: 'u1', role: 'tenant_user', tenantId: TENANT_A, actions: [...ANALYST, 'breach.view'] }, null)
  assert.ok(r.content.includes('Breach: Laptop with patient records stolen'))
  assert.ok(r.content.includes('People affected: 1200.'))
  assert.ok(r.sources.includes('breach:b1'))
})

test('evidence-only: the Platform Superadmin still gets the other evidence of the picked company', async () => {
  const r = await evidenceAnswer(PLATFORM, TENANT_A)
  assert.ok(r.content.includes('web-01'))
  assert.ok(r.content.includes('Ubuntu 22.04 web server.'))
  assert.ok(r.sources.includes('asset:web-01'))
  const search = r.seen.filter(t => /SELECT n\.key, n\.type/.test(t))
  assert.ok(search.length > 0)
})
