// The Knowledge review page (Plan B, docs/superpowers/specs/2027-01-01-learning-knowledge-design.md): the platform
// superadmin sees what the knowledge base learned by itself from official pages (and can remove an entry), what the
// chatbot could not answer, the thumbs up and down, and whether newer MITRE ATT&CK or CWE releases are out.
import { Hono } from 'hono'
import { sql } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requirePlatformSuperadmin } from '../middleware/auth'
import { getDb } from '../db/client'
import { isoShift, rows } from '../db/d1Sql'
import { audit } from '../services/audit'
import { GAP_DAYS } from '../knowledge/gaps'
import { callLearnModel, learnFromGaps, withLearnLock } from '../knowledge/autoLearn'
import { removeLearned } from '../knowledge/learned'
import { checkReleases, readReleases } from '../knowledge/releases'

const router = new Hono<{ Bindings: Env }>()
router.use('*', authMiddleware, requirePlatformSuperadmin)

const num = (v: unknown) => Number(v) || 0

router.get('/review', async (c) => {
  const db = getDb(c.env)
  const [learned, gaps, totals, refs, releases] = await Promise.all([
    rows<Record<string, unknown>>(db, sql`SELECT l.entry_id, l.title, l.tags, l.guidance, l.source_url, l.source_name, l.created_at, d.phrase
      FROM kb_learned l LEFT JOIN kb_drafts d ON d.draft_id = l.draft_id ORDER BY l.entry_id DESC LIMIT 50`),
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
    learned: learned.map((e) => ({ ...e, id: `kl-${e.entry_id}`, tags: typeof e.tags === 'string' ? JSON.parse(e.tags) : e.tags })),
    gaps: gaps.map((g) => ({ ...g, count: num(g.count) })),
    feedback: { totals: { up: num(totals[0]?.up), down: num(totals[0]?.down) }, refs: refs.map((r) => ({ ...r, up: num(r.up), down: num(r.down) })) },
    releases,
  })
})

// At most one model call for each of 5 gaps (only to name a page for a gap without a link): pressed by the platform
// superadmin, or Mondays at 6 AM.
router.post('/learn', async (c) => {
  const db = getDb(c.env)
  const r = await withLearnLock(c.env.KV_CACHE, () => learnFromGaps(db, { fetch, model: callLearnModel(c.env) }))
  if (!r) return c.json({ detail: 'Learning is already running. Try again in a few minutes.' }, 409)
  await audit(db, c, { userId: c.get('user').userId, tenantId: null, actionType: 'kb_learned_from_gaps', newState: { learned: r.learned, skipped: r.skipped.length } })
  return c.json(r)
})

router.delete('/learned/:id', async (c) => {
  const id = Number(c.req.param('id'))
  if (!Number.isInteger(id) || id < 1) return c.json({ detail: 'Entry not found' }, 404)
  const db = getDb(c.env)
  const user = c.get('user')
  const r = await removeLearned(db, id, user.userId)
  if (!r.ok) return c.json({ detail: r.detail }, r.status)
  await audit(db, c, { userId: user.userId, tenantId: null, actionType: 'kb_learned_removed', newState: { entry: `kl-${id}` } })
  return c.json({ ok: true })
})

router.post('/releases/check', async (c) => c.json(await checkReleases(fetch, c.env.KV_CACHE)))

export default router
