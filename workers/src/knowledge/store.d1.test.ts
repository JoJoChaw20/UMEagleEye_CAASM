// Plan B's tables (drizzle-d1/0009): what the chatbot could not answer, ratings, drafts and the approved entries.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant, seedUser } from '../db/testing/seed'
import { kbDrafts, kbFeedback, kbGaps, kbLearned } from '../db/schema.d1'

test('the four knowledge tables hold a row each; a rating is one per person and answer', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'u' })
    const admin = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
    await t.db.insert(kbGaps).values({ phrase: 'rdp network level authentication', count: 1 })
    await t.db.insert(kbFeedback).values({ userId, tenantId, answerKey: '1700', rating: 'up', tools: ['search_knowledge'], sources: [{ type: 'knowledge', key: 'kb-001' }] })
    await t.db.insert(kbFeedback).values({ userId, tenantId, answerKey: '1700', rating: 'down', tools: [], sources: [] })
      .onConflictDoUpdate({ target: [kbFeedback.userId, kbFeedback.answerKey], set: { rating: 'down' } })
    const [d] = await t.db.insert(kbDrafts).values({ phrase: 'rdp network level authentication', title: 'Require NLA for RDP', tags: ['rdp'], guidance: 'Turn on NLA.',
      sourceUrl: 'https://learn.microsoft.com/x', sourceName: 'Microsoft Learn' }).returning()
    await t.db.insert(kbLearned).values({ draftId: d!.draftId, title: 'Require NLA for RDP', tags: ['rdp'], guidance: 'Turn on NLA.',
      sourceUrl: 'https://learn.microsoft.com/x', sourceName: 'Microsoft Learn', reviewed: '2027-01-01', reviewedBy: admin })
    const fb = await t.db.select().from(kbFeedback).where(eq(kbFeedback.userId, userId))
    assert.equal(fb.length, 1)
    assert.equal(fb[0]!.rating, 'down')
    assert.equal(d!.status, 'open')
    assert.equal((await t.db.select().from(kbGaps))[0]!.count, 1)
    assert.equal((await t.db.select().from(kbLearned)).length, 1)
    await assert.rejects(t.db.insert(kbFeedback).values({ userId, answerKey: '2', rating: 'meh' as never, tools: [], sources: [] }))
  } finally { t.close() }
})
