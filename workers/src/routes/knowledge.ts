// The Knowledge review page (Plan B, docs/superpowers/specs/2027-01-01-learning-knowledge-design.md): the platform
// superadmin sees what the chatbot could not answer, the thumbs up and down, drafts written from official pages, and
// whether newer MITRE ATT&CK or CWE releases are out; a draft reaches the chatbot only when approved here.
import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { sql } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requirePlatformSuperadmin } from '../middleware/auth'
import { getDb } from '../db/client'
import { isoShift, rows } from '../db/d1Sql'
import { audit } from '../services/audit'
import { GAP_DAYS } from '../knowledge/gaps'
import { callDraftModel, draftFromGaps, withDraftLock } from '../knowledge/drafts'
import { approveDraft, rejectDraft } from '../knowledge/learned'
import { checkReleases, readReleases } from '../knowledge/releases'

const router = new Hono<{ Bindings: Env }>()
router.use('*', authMiddleware, requirePlatformSuperadmin)

const num = (v: unknown) => Number(v) || 0

router.get('/review', async (c) => {
  const db = getDb(c.env)
  const [drafts, gaps, totals, refs, releases] = await Promise.all([
    rows<Record<string, unknown>>(db, sql`SELECT draft_id, phrase, title, tags, guidance, source_url, source_name, created_at
      FROM kb_drafts WHERE status = 'open' ORDER BY created_at DESC LIMIT 50`),
    rows<{ phrase: string; count: number; last_seen: string; source_url: string | null; source_name: string | null }>(db, sql`
      SELECT phrase, count, last_seen, source_url, source_name FROM kb_gaps
      WHERE last_seen >= ${isoShift(`-${GAP_DAYS} days`)} ORDER BY count DESC, last_seen DESC LIMIT 20`),
    rows<{ up: number; down: number }>(db, sql`SELECT COALESCE(SUM(rating = 'up'), 0) AS up, COALESCE(SUM(rating = 'down'), 0) AS down FROM kb_feedback`),
    rows<{ type: string; key: string; up: number; down: number }>(db, sql`
      SELECT json_extract(j.value, '$.type') AS type, json_extract(j.value, '$.key') AS key,
        SUM(f.rating = 'up') AS up, SUM(f.rating = 'down') AS down
      FROM kb_feedback f, json_each(f.sources) j
      WHERE json_extract(j.value, '$.type') = 'knowledge'
      GROUP BY 1, 2 ORDER BY COUNT(*) DESC, 2 LIMIT 10`),
    readReleases(c.env.KV_CACHE),
  ])
  return c.json({
    drafts: drafts.map((d) => ({ ...d, tags: typeof d.tags === 'string' ? JSON.parse(d.tags) : d.tags })),
    gaps: gaps.map((g) => ({ ...g, count: num(g.count) })),
    feedback: { totals: { up: num(totals[0]?.up), down: num(totals[0]?.down) }, refs: refs.map((r) => ({ ...r, up: num(r.up), down: num(r.down) })) },
    releases,
  })
})

// Spends paid AI (at most two model calls for each of 5 gaps): pressed by the platform superadmin, or Mondays at 6 AM.
router.post('/drafts/generate', async (c) => {
  const db = getDb(c.env)
  const r = await withDraftLock(c.env.KV_CACHE, () => draftFromGaps(db, { fetch, model: callDraftModel(c.env) }))
  if (!r) return c.json({ detail: 'Drafting is already running. Try again in a few minutes.' }, 409)
  await audit(db, c, { userId: c.get('user').userId, tenantId: null, actionType: 'kb_drafts_generated', newState: { drafted: r.drafted, skipped: r.skipped.length } })
  return c.json(r)
})

const Tag = z.string().trim().min(1).max(40)
const approveSchema = z.object({ title: z.string().trim().min(1).max(120).optional(), tags: z.array(Tag).min(1).max(10).optional(), guidance: z.string().trim().min(1).max(2000).optional() }).strict()
router.post('/drafts/:id/approve', zValidator('json', approveSchema), async (c) => {
  const db = getDb(c.env)
  const user = c.get('user')
  const r = await approveDraft(db, c.req.param('id'), user.userId, c.req.valid('json'))
  if (!r.ok) return c.json({ detail: r.detail }, r.status)
  await audit(db, c, { userId: user.userId, tenantId: null, actionType: 'kb_draft_approved', newState: { draft_id: c.req.param('id'), entry: `kl-${r.entry_id}` } })
  return c.json({ entry_id: `kl-${r.entry_id}` })
})

router.post('/drafts/:id/reject', zValidator('json', z.object({ reason: z.string().trim().min(3).max(300) }).strict()), async (c) => {
  const db = getDb(c.env)
  const user = c.get('user')
  const r = await rejectDraft(db, c.req.param('id'), user.userId, c.req.valid('json').reason)
  if (!r.ok) return c.json({ detail: r.detail }, r.status)
  await audit(db, c, { userId: user.userId, tenantId: null, actionType: 'kb_draft_rejected', newState: { draft_id: c.req.param('id') } })
  return c.json({ ok: true })
})

router.post('/releases/check', async (c) => c.json(await checkReleases(fetch, c.env.KV_CACHE)))

export default router
