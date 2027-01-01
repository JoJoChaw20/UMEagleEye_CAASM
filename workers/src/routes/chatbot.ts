import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { chatJson, chatStream, modelList, nameSession } from '../kg/chatRun'
import { pickModel } from '../kg/llm/catalog'
import { Meter } from '../kg/llm/meter'
import { kgQuery } from '../kg/store'
import { loadAdvisoryContext } from '../kg/advisoryContext'
import { coverageRunner, intelRunner, overviewRunner } from '../kg/intelRunner'
import { contractRunner } from '../kg/contract'
import { playbookResultsRunner } from '../playbooks/stats'
import { chatGapNoter, recordFeedback } from '../knowledge/gaps'
import { researchRunner } from '../knowledge/research'
import { learnedEntries } from '../knowledge/learned'
import { frameworksRunner, sectionsRunner } from '../kg/sections'
import { integrationRunnerFor } from '../kg/integrationLookup'
import { integrationListRunnerFor } from '../kg/integrationList'
import { SUPERADMIN_ADVISORY_REFUSAL } from '../kg/guard'
import { getDb } from '../db/client'
import { eq } from 'drizzle-orm'
import { users } from '../db/schema.d1'
import { langOf } from '../lib/language'
import { confirmAdvisory } from '../kg/confirm'
import { signalKgSyncSafe } from '../kg/sync'

const app = new Hono<{ Bindings: Env }>()

const CHAT_PER_MINUTE = 12

/** True when the user has used up this minute's AI questions. Fails open if KV is down. */
async function overChatLimit(env: Env, userId: string): Promise<boolean> {
  const key = `rl:chat:${userId}:${Math.floor(Date.now() / 60_000)}`
  try {
    const used = Number((await env.KV_CACHE.get(key)) ?? 0)
    if (used >= CHAT_PER_MINUTE) return true
    await env.KV_CACHE.put(key, String(used + 1), { expirationTtl: 120 })
  } catch { /* a cache problem never blocks the chat */ }
  return false
}

// ── POST /categorize — a free model names an advisory session; the summary names it when none answers ──
app.post(
  '/categorize',
  authMiddleware,
  requireAction('chatbot.use'),
  zValidator('json', z.object({
    summary:           z.string().max(600),
    recommendedAction: z.string().max(1000),
  })),
  async (c) => {
    const { summary, recommendedAction } = c.req.valid('json')
    return c.json(await nameSession(c.env, summary, recommendedAction))
  },
)

// ── GET /models — the chatbot's model picker: free models only, with today's availability ──
// ── POST /feedback — thumbs up or down on an answer (Plan B, knowledge/gaps.ts): no question or answer text ──
const feedbackSchema = z.object({
  answer_key: z.string().min(1).max(40),
  rating: z.enum(['up', 'down']),
  tools: z.array(z.string().max(40)).max(20).default([]),
  sources: z.array(z.object({ type: z.string().max(30), key: z.string().max(80) }).strict()).max(20).default([]),
}).strict()
app.post('/feedback', authMiddleware, requireAction('chatbot.use'), zValidator('json', feedbackSchema), async (c) => {
  const user = c.get('user')
  await recordFeedback(getDb(c.env), { userId: user.userId, tenantId: user.tenantId ?? null }, c.req.valid('json'))
  return c.body(null, 204)
})

app.get('/models', authMiddleware, requireAction('chatbot.use'), async (c) => {
  return c.json({ models: modelList(c.env, await Meter.load(c.env.KV_CACHE, c.env)) })
})

/** A one-message event stream: the chatbot's way of refusing in stream mode. */
function sseError(text: string): Response {
  return new Response(`data: ${JSON.stringify({ error: text })}\n\ndata: [DONE]\n\n`, {
    headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' },
  })
}

// ── Route ─────────────────────────────────────────────────────────
// Every question goes through the graph agent. There are no typed commands: `fix <id>` is an
// ordinary question, and only the Confirm flow can close an advisory.
app.post(
  '/',
  authMiddleware,
  requireAction('chatbot.use'),
  zValidator('json', z.object({
    message: z.string().min(1).max(1000),
    history: z.array(z.object({
      role: z.enum(['user', 'assistant']),
      content: z.string().max(8000),
    })).max(10).optional(),
    tenant_id: z.string().optional(),
    stream: z.boolean().optional(),
    advisory_id: z.string().uuid().optional(),
    // the picker's choice; an unknown or not-allowed id gets the default free model
    model: z.string().max(80).optional(),
  })),
  async (c) => {
    const { message, history = [], tenant_id, stream: wantStream = false, advisory_id, model } = c.req.valid('json')
    const user = c.get('user')

    // The Platform Superadmin never debugs an advisory: refused in fixed words, with no model call.
    if (advisory_id && user.role === 'superadmin') {
      return wantStream ? sseError(SUPERADMIN_ADVISORY_REFUSAL) : c.json({ type: 'text', content: SUPERADMIN_ADVISORY_REFUSAL }, 403)
    }

    if (!pickModel(c.env, model)) {
      const text = 'AI assistant is not configured on this instance.'
      return wantStream ? sseError(text) : c.json({ type: 'text', content: text })
    }
    // Each question can cost several model calls: a per-user limit per minute.
    if (await overChatLimit(c.env, user.userId)) {
      const text = 'You have asked a lot of questions in the last minute. Wait a moment, then try again.'
      return wantStream ? sseError(text) : c.json({ type: 'text', content: text }, 429)
    }

    try {
      const chatUser = { userId: user.userId, role: user.role, tenantId: user.tenantId, actions: user.actions }
      // Plan B: whose device names are scrubbed from noted questions and official lookups (knowledge/gaps.ts)
      const gapTenant = user.role === 'superadmin' ? tenant_id ?? null : user.tenantId ?? null
      const gaps = chatGapNoter(getDb(c.env), gapTenant, (p) => c.executionCtx.waitUntil(p))
      // A chat opened from an advisory: only its own tenant, and only for whoever may generate advisories.
      // Anything else is "not found", so the answer does not reveal that the advisory exists.
      const advisoryContext = advisory_id ? await loadAdvisoryContext(getDb(c.env), chatUser, advisory_id) : null
      if (advisory_id && !advisoryContext) return c.json({ detail: 'Advisory not found' }, 404)
      // The company comes from the signed-in user; accessFor honours tenant_id for a superadmin only.
      // the answer comes in the caller's language (users.language, lib/language.ts)
      const [me] = await getDb(c.env).select({ language: users.language }).from(users).where(eq(users.userId, user.userId)).limit(1)
      const ctx = { query: kgQuery(c.env), env: c.env, user: chatUser, pickedTenant: tenant_id ?? null, advisoryContext, intel: intelRunner(c.env, chatUser, tenant_id), overview: overviewRunner(c.env, chatUser, tenant_id), coverage: coverageRunner(c.env, chatUser, tenant_id), sections: sectionsRunner(c.env, chatUser, tenant_id), frameworks: frameworksRunner(c.env, chatUser, tenant_id), integration: integrationRunnerFor(c.env, chatUser, tenant_id), integrationList: integrationListRunnerFor(c.env, chatUser, tenant_id), contract: contractRunner(c.env, chatUser), playbookStats: playbookResultsRunner(c.env, chatUser), noteGap: (q: string) => gaps.note(q), research: researchRunner(c.env, getDb(c.env), gapTenant, gaps), learned: () => learnedEntries(getDb(c.env)), lang: langOf(me?.language) }
      // The model call goes through the free models (kg/llm/router.ts); none left gives the evidence-only answer.
      const run = { ctx, meter: await Meter.load(c.env.KV_CACHE, c.env), model, waitUntil: (p: Promise<unknown>) => c.executionCtx.waitUntil(p) }
      if (wantStream) return chatStream(run, message, history)!
      const { body, status } = (await chatJson(run, message, history))!
      return c.json(body, status)
    } catch (err) {
      console.error('[chatbot]', err instanceof Error ? err.message : err)
      return c.json({ type: 'text', content: 'Something went wrong. Please try again.' }, 500)
    }
  },
)

// ── POST /confirm — the only way an advisory is closed from the chat ──
// The signal middleware in index.ts skips /chatbot paths, so the graph sync is signalled here.
app.post(
  '/confirm',
  authMiddleware,
  requireAction('advisory.close_via_chat'),
  zValidator('json', z.object({ token: z.string().min(1).max(128) })),
  async (c) => {
    const { token } = c.req.valid('json')
    const user = c.get('user')
    const kv = c.env.KV_CACHE
    const result = await confirmAdvisory({
      kv: { get: (k) => kv.get(k), delete: (k) => kv.delete(k) },
      q: kgQuery(c.env),
      user: { userId: user.userId, role: user.role, tenantId: user.tenantId, actions: user.actions },
      token,
    })
    if (!result.ok) return c.json({ error: result.error }, result.status)
    c.executionCtx.waitUntil(signalKgSyncSafe(c.env))
    return c.json({ ok: true, advisory_id: result.advisoryId, summary: result.summary })
  },
)

export default app
