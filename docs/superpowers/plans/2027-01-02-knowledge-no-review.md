# Knowledge learns and corrects itself, with no review page — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove the Knowledge review page and its API, and let wrongly learned entries remove themselves: by 3 different users' thumbs-down, or when their official page is gone, moved off the official list or no longer has the saved words.

**Architecture:** A new `knowledge/selfCorrect.ts` holds the two removal rules (`removeDownvoted`, `recheckSources`) and the weekly job that runs them before learning (`weeklyKnowledgeRun`). The Monday cron step calls that job instead of `learnFromGaps` alone. Removals go through `removeLearned` (now with no user and a reason) and write one audit row each. The recheck reuses autoLearn's fetch path, with `readPage` exported and returning a typed outcome. Frontend: the page, nav item and route go. The two thumbs helpers move to a chat util.

**Tech Stack:** Cloudflare Workers, D1 (drizzle + raw SQL helpers in `workers/src/db/d1Sql.ts`), drizzle-kit migrations, React (Vite), node:test.

**Spec:** `docs/superpowers/specs/2027-01-02-knowledge-no-review-design.md` (follows `docs/superpowers/specs/2027-01-01-learning-knowledge-design.md`, "Change, 2 January 2027").

## Global Constraints

- D1 lint (`workers/src/db/d1Lint.test.ts`) bans `inArray|notInArray|like|asc|desc(` in drizzle code. Use `inJson`, `rawStatement`, `NOW_ISO`, `isoShift`, `rows`, `newId` from `workers/src/db/d1Sql.ts`. `ORDER BY` inside raw `sql` is fine. Max 100 bound params per statement.
- In Workers, never call `deps.fetch(...)` as a method. Write `const doFetch = deps.fetch; doFetch(...)`, or pass `deps.fetch` as a plain value. The test fakes throw `Illegal invocation` otherwise.
- Backend selected tests, from anywhere: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" <files relative to workers/>`. Written below as `RUN <files>`. D1 tests are `*.d1.test.ts`.
- tsc: `cd workers && npx tsc --noEmit -p .`. Only the 2 known `src/db/d1copy/systemArgs.ts` errors are allowed.
- Frontend: `cd frontend && node --test src/utils/*.test.js` and `cd frontend && npx vite build`.
- The migration is applied on staging by the executor at deploy time: `npx wrangler d1 migrations apply umeagleeye-staging --env staging --remote`. No task applies it.
- Local commits only. No push, no deploy. Never stage `docs/plans/` or `docs/presentation/`.
- Automatic removals write the audit log with `user_id` NULL and `tenant_id` NULL. Action `kb_learned_auto_removed`, reason `feedback` or `source_changed`.
- The rule numbers, verbatim from the spec: at least **3** different users, downs **outnumber** ups; up to **5** entries a run; not checked in **90** days; the existing **90**-day block after a removal stays (`REMOVED_DAYS`).
- Learning itself does not change: official domains only, word-for-word text, length caps, unsafe-text check, `entryProblems`, hop-by-hop redirect check, 400 KB cap. The monthly ATT&CK/CWE release check stays on the cron.
- `workers/src/data/productHelp.json`: keep one entry per line. Edit the ph-026 line in place. Never rewrite the file with `JSON.stringify`.
- User-facing wording stays plain and jargon-free.

## Review Focus

1. **One answer citing the same learned entry twice** (duplicate refs in `kb_feedback.sources`) counts once, for downs and for ups. Pinned in Task 1.
2. **A re-learned entry must not inherit old downs.** `kb_learned.entry_id` is AUTOINCREMENT, so a re-learned entry gets a new `kl-N`. Pinned in Task 1.
3. **A stored link whose host is no longer on `ALLOWED_SOURCE_HOSTS`** is removed as `source_changed`, with no request sent. Pinned in Task 2.
4. **Statuses the spec does not name.** 429 is treated like 5xx: kept, not marked checked. 403/401, a non-text page and too many on-list redirects: kept and marked checked, so a page that keeps refusing does not take a slot every week. Pinned in Task 2.
5. **An old `/knowledge` bookmark** goes to `/`, not to a blank page inside the layout. Pinned in Task 4.

---

### Task 1: Thumbs-down removal

**Files:**
- Modify: `workers/src/knowledge/learned.ts` (header, `removeLearned`)
- Create: `workers/src/knowledge/selfCorrect.ts`
- Create: `workers/src/knowledge/selfCorrect.d1.test.ts`
- Modify: `workers/src/knowledge/autoLearn.d1.test.ts:123-140` (new `removeLearned` signature; header line 2)

**Interfaces:**
- Consumes: `audit(db, null, AuditEntry)` from `workers/src/services/audit.ts`; `clearLearnedCache`, `learnedEntries` from `learned.ts`.
- Produces:
  - `learned.ts`: `export type RemovalReason = 'feedback' | 'source_changed'`; `export const REMOVAL_TEXT: Record<RemovalReason, string>`; `export async function removeLearned(db: DB, entryId: number, why: RemovalReason, detail?: string): Promise<Removal>` (the `userId` parameter goes).
  - `selfCorrect.ts`: `export const FEEDBACK_MIN_USERS = 3`; `export async function removeDownvoted(db: DB): Promise<number[]>`. It returns the removed `entry_id`s in ascending order.

- [ ] **Step 1: Write the failing tests** in `selfCorrect.d1.test.ts`

Test helpers, reused in Task 2 and Task 3:
- `entry(t, id: number | null, o?: { url?: string; guidance?: string; createdAt?: string; checkedAt?: string | null; phrase?: string })`. It inserts one `kb_drafts` row (status `approved`, phrase `o.phrase ?? \`entry ${id} phrase\``) and one `kb_learned` row with that `entry_id`, using raw SQL like `workers/src/routes/knowledge.d1.test.ts:24-27`. That file is deleted in Task 3, so copy the SQL now. Defaults: title `Zzqx flurbo ${id}`, tags `["zzqx","flurbo"]`, source `https://cwe.mitre.org/data/definitions/${id}.html`, `createdAt` now. With `id` null, AUTOINCREMENT picks the id. It returns the `entry_id`.
- `rate(t, userId, answerKey, rating: 'up' | 'down', keys: string[], type = 'knowledge')`. It inserts one `kb_feedback` row with `sources` = `keys.map(key => ({ type, key }))`.
- Users come from `seedUser(t.db, { tenantId, role: 'tenant_user', username })`.

```ts
test('downs from 3 different users remove a learned entry when they outnumber its ups', async () => {
  // entry 7; users A,B,C rate 'down' citing kl-7; D,E rate 'up' citing kl-7
  assert.deepEqual(await removeDownvoted(t.db), [7])
  assert.equal((await t.db.select().from(kbLearned)).length, 0)
  const [d] = await t.db.select().from(kbDrafts)
  assert.equal(d!.status, 'rejected'); assert.equal(d!.decidedBy, null); assert.equal(d!.reason, REMOVAL_TEXT.feedback)
  const log = t.raw.prepare("SELECT user_id, tenant_id, new_state FROM audit_logs WHERE action_type = 'kb_learned_auto_removed'").all() as any[]
  assert.equal(log.length, 1); assert.equal(log[0].user_id, null); assert.equal(log[0].tenant_id, null)
  assert.deepEqual({ entry: JSON.parse(log[0].new_state).entry, reason: JSON.parse(log[0].new_state).reason }, { entry: 'kl-7', reason: 'feedback' })
  assert.equal(searchKnowledge('zzqx flurbo', [], 4, await learnedEntries(t.db)).length, 0)
})
test('3 downs from one user do not remove it', ...)            // A rates a1,a2,a3 down citing kl-7 → []
test('downs that do not outnumber ups do not remove it', ...)  // A,B,C down; D,E,F up → []
test('an answer citing the entry twice counts once; curated, product and other-type refs are ignored', ...)
  // A,B,C down citing ['kl-7']; D up citing ['kl-7','kl-7']; E up citing ['kl-7'] → [7]  (ups = 2, not 3)
  // A,B,C down citing ['kb-001','ph-026'], and A,B,C down with type 'official', key 'kl-8' on entry 8 → 8 is kept
test('a re-learned entry gets a new id, so old downs never remove it', ...)
  // entry 7 rated down by A,B,C → removed; then entry(t, null) → returns 8 (not 7), and removeDownvoted → []
```

In `autoLearn.d1.test.ts`, change `removeLearned(t.db, row!.entryId, null)` to `removeLearned(t.db, row!.entryId, 'feedback')`, and the 999 call the same way. The expected `{ ok: false, status: 404, detail: 'Entry not found' }` stays.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `RUN src/knowledge/selfCorrect.d1.test.ts src/knowledge/autoLearn.d1.test.ts`
Expected: FAIL, because `./selfCorrect` cannot be resolved and `REMOVAL_TEXT` is not exported.

- [ ] **Step 3: Implement `removeLearned(db, entryId, why, detail?)` in `learned.ts`**

The batch is unchanged except `reason = REMOVAL_TEXT[why]` and `decided_by = NULL`. After the batch and `clearLearnedCache()`, call `audit(db, null, { userId: null, tenantId: null, actionType: 'kb_learned_auto_removed', targetEntity: \`kl-${entryId}\`, newState: { entry: \`kl-${entryId}\`, reason: why, ...(detail ? { detail } : {}) } })`.
`REMOVAL_TEXT`: `feedback` → `'Removed automatically: rated down by 3 or more users'`; `source_changed` → `'Removed automatically: the official page changed or is gone'`.
Reword the header and the doc comment: no review page; entries remove themselves (`knowledge/selfCorrect.ts`).

- [ ] **Step 4: Implement `removeDownvoted(db): Promise<number[]>` in `selfCorrect.ts`**

File header: what the two rules are and which spec they implement. The SELECT below is needed. `DISTINCT` over `(feedback_id, key)` makes a duplicate ref count once:

```sql
SELECT l.entry_id FROM kb_learned l JOIN (
  SELECT k.key, COUNT(DISTINCT CASE WHEN k.rating = 'down' THEN k.user_id END) AS down_users,
         SUM(k.rating = 'down') AS downs, SUM(k.rating = 'up') AS ups
  FROM (SELECT DISTINCT f.feedback_id, f.user_id, f.rating, json_extract(j.value, '$.key') AS key
        FROM kb_feedback f, json_each(f.sources) j
        WHERE json_extract(j.value, '$.type') = 'knowledge') k
  GROUP BY k.key) r ON r.key = 'kl-' || l.entry_id
WHERE r.down_users >= ${FEEDBACK_MIN_USERS} AND r.downs > r.ups
ORDER BY l.entry_id
```
Then call `removeLearned(db, id, 'feedback')` for each id, one at a time.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `RUN src/knowledge/selfCorrect.d1.test.ts src/knowledge/autoLearn.d1.test.ts src/db/d1Lint.test.ts`
Expected: PASS. `routes/knowledge.ts` still calls `removeLearned(db, id, user.userId)`, so tsc fails until Task 3. That is expected. Do not run tsc here.

- [ ] **Step 6: Commit**

```bash
git add workers/src/knowledge/learned.ts workers/src/knowledge/selfCorrect.ts workers/src/knowledge/selfCorrect.d1.test.ts workers/src/knowledge/autoLearn.d1.test.ts
git commit -m "feat(knowledge): a learned entry rated down by 3 different users removes itself"
```

---

### Task 2: Source recheck (migration 0011)

**Files:**
- Modify: `workers/src/db/schema.d1.ts:812-824` (`kbLearned.checkedAt`)
- Create (generated): `workers/drizzle-d1/0011_kb_learned_checked.sql`, `workers/drizzle-d1/meta/0011_snapshot.json`; Modify (generated): `workers/drizzle-d1/meta/_journal.json`
- Modify: `workers/src/knowledge/autoLearn.ts:106-165` (`allowedUrl`, `readPage` exported; `learnOne` adapts)
- Modify: `workers/src/knowledge/selfCorrect.ts`
- Test: `workers/src/knowledge/selfCorrect.d1.test.ts`

**Interfaces:**
- Consumes: `removeLearned(db, id, 'source_changed', detail)` from Task 1; `pageParts` from `autoLearn.ts`.
- Produces:
  - `schema.d1.ts`: `checkedAt: isoTimestamp('checked_at')`, nullable, on `kbLearned`.
  - `autoLearn.ts`: `export function allowedUrl(raw: unknown): URL | null`; `export type PageRead = { ok: true; html: string; url: URL } | { ok: false; why: string; outcome: 'gone' | 'off_list' | 'retry' | 'other' }`; `export async function readPage(start: URL, doFetch: typeof fetch): Promise<PageRead>`.
  - `selfCorrect.ts`: `export const RECHECK_LIMIT = 5`; `export const RECHECK_DAYS = 90`; `export function textStillThere(excerpt: string, passages: string[]): boolean` (PURE); `export interface Recheck { checked: number; removed: number[]; retry: number }`; `export async function recheckSources(db: DB, deps: Pick<LearnDeps, 'fetch'>, limit = RECHECK_LIMIT): Promise<Recheck>`.

- [ ] **Step 1: Add the column and generate migration 0011**

Add `/** when the source recheck last found the page unchanged (knowledge/selfCorrect.ts); NULL: never, counts from created_at */ checkedAt: isoTimestamp('checked_at'),` to `kbLearned`.
Run: `cd c:/FYP/UMEagleEye_CAASM-1/workers && npx drizzle-kit generate --config drizzle.d1.config.ts --name kb_learned_checked`
Expected: `drizzle-d1/0011_kb_learned_checked.sql` holds exactly ``ALTER TABLE `kb_learned` ADD `checked_at` text;``. If it holds anything else, stop: schema and snapshot were out of step before this change. Investigate before going on.

- [ ] **Step 2: Write the failing tests** (append to `selfCorrect.d1.test.ts`)

Fake fetch: the same shape as `deps()` in `autoLearn.d1.test.ts:24-39`, so a method call throws `Illegal invocation`. It records `fetched`. A page value of `'throw'` rejects with `new TypeError('network down')`. `OLD = '2026-09-01T00:00:00.000Z'`.

```ts
test('textStillThere: every saved passage, with " …" cuts removed, is still on the page after the whitespace clean-up', () => {
  assert.equal(textStillThere(`${A}\n\n${B}`, [X, A, B]), true)
  assert.equal(textStillThere(A, [A.replace(/ /g, '  \n ')]), true)
  assert.equal(textStillThere(`${LONG.slice(0, 120)} …`, [LONG]), true)        // a cut excerpt is a prefix of its passage
  assert.equal(textStillThere(`${A}\n\n${B}`, [A]), false)                    // one passage gone
  assert.equal(textStillThere(A, [A.replace('ticket', 'token')]), false)      // a word changed
})
test('recheck removes an entry whose page is gone (404, 410), moved off the official sites, or no longer has the saved words', ...)
  // 4 OLD entries; pages: 404, 410, 302 → https://example.com/x, 200 with other text
  // → r.removed sorted = all 4; kb_learned empty; every draft reason = REMOVAL_TEXT.source_changed
  // → 4 audit rows 'kb_learned_auto_removed', reason 'source_changed', user_id null
  // → fetched does not include 'https://example.com/x'
test('recheck keeps an entry on 5xx, 429 and a network error without marking it checked; unchanged text is kept and marked checked', ...)
  // pages: 503, 429, 'throw', 200 with the same passages → r = { checked: 1, removed: [], retry: 3 }
  // checked_at: null, null, null, ISO; a second run fetches only the 3 retry URLs
test('recheck takes at most 5 entries a run, oldest first, and only those not checked for 90 days', ...)
  // 6 OLD entries with created_at a day apart + 1 with checked_at 10 days ago, all pages unchanged
  // run 1: fetched = the 5 oldest, in order; run 2: fetched = the 6th only; the recent one is never fetched
test('an entry whose stored link is no longer an allowed source is removed without a request', ...)
  // entry url 'https://example.com/old' → removed [id], fetched = []
test('403, a page that is not text and too many redirects: kept and marked checked', ...)
  // 403; 200 with content-type application/pdf; 3 on-list 301 hops → removed [], checked 3, all checked_at ISO
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `RUN src/knowledge/selfCorrect.d1.test.ts`
Expected: FAIL, because `textStillThere` and `recheckSources` are not exported.

- [ ] **Step 4: Export `allowedUrl` and `readPage(start, doFetch)` in `autoLearn.ts`**

Keep every existing `why` text as it is. The autoLearn tests match `/404/`, `/allowed sources/`, `/not an allowed source/`.
Set `outcome` this way:
- off-list redirect → `'off_list'`
- hop limit → `'other'`
- 404 or 410 → `'gone'`
- 5xx or 429 → `'retry'`
- any other non-200 → `'other'`
- non-text content type → `'other'`
- thrown error or timeout → `'retry'`

In `learnOne`: `const page = await readPage(url, deps.fetch); if (!page.ok) return page.why`. Move the "called on its own" comment into `readPage`, above its `doFetch(...)` call.
Update the header and the `withLearnLock` doc: no review page, no "Learn from gaps now". Wrong entries remove themselves (`knowledge/selfCorrect.ts`).

- [ ] **Step 5: Implement `textStillThere` and `recheckSources` in `selfCorrect.ts`**

`textStillThere` does 3 things:
- Split the excerpt on `\n\n` and strip a trailing ` …` from each part.
- Clean up each part and each passage with `.replace(/\s+/g, ' ').trim()`.
- Return true only if every part is a substring of some cleaned passage.

`recheckSources` selects entries with raw SQL: `SELECT entry_id, guidance, source_url FROM kb_learned WHERE COALESCE(checked_at, created_at) < ${isoShift(\`-${RECHECK_DAYS} days\`)} ORDER BY COALESCE(checked_at, created_at), entry_id LIMIT ${limit clamped 1..RECHECK_LIMIT}`.
For each entry, in a `try`:
- `allowedUrl` is null → `removeLearned(db, id, 'source_changed', 'the source is no longer an allowed source')`.
- `readPage` gives `gone` or `off_list` → remove, with `page.why` as the detail.
- `retry` → `retry++`. Do not write `checked_at`.
- `other` → set `checked_at = NOW_ISO`, `checked++`.
- `ok` and `textStillThere(guidance, pageParts(html).passages)` → set `checked_at`, `checked++`. Otherwise remove with detail `'the page no longer has the saved words'`.
- Every removal also does `checked++` and pushes the id to `removed`.
- A thrown error → `retry++` and `console.error`. It never stops the other entries.

- [ ] **Step 6: Run the tests to verify they pass**

Run: `RUN src/knowledge/selfCorrect.d1.test.ts src/knowledge/autoLearn.d1.test.ts src/db/d1Lint.test.ts`
Expected: PASS, with every autoLearn test unchanged.

- [ ] **Step 7: Commit**

```bash
git add workers/src/db/schema.d1.ts workers/drizzle-d1/0011_kb_learned_checked.sql workers/drizzle-d1/meta/0011_snapshot.json workers/drizzle-d1/meta/_journal.json workers/src/knowledge/autoLearn.ts workers/src/knowledge/selfCorrect.ts workers/src/knowledge/selfCorrect.d1.test.ts
git commit -m "feat(knowledge): learned entries are rechecked against their official page and removed when it changed"
```

---

### Task 3: Weekly job, cron, review API removed, ph-026

**Files:**
- Modify: `workers/src/knowledge/selfCorrect.ts` (`weeklyKnowledgeRun`)
- Modify: `workers/src/cron/triggers.ts:13,45-53` (kb-learn step)
- Delete: `workers/src/routes/knowledge.ts`, `workers/src/routes/knowledge.d1.test.ts`
- Modify: `workers/src/index.ts:31,139` (import and mount removed)
- Modify: `workers/src/knowledge/gaps.ts:1-6`, `workers/src/knowledge/releases.ts:1-5` (header comments only; `readReleases` stays, `releases.test.ts` uses it)
- Modify: `workers/src/data/productHelp.json:27` (ph-026)
- Test: `workers/src/knowledge/selfCorrect.d1.test.ts`, `workers/src/kg/productHelp.test.ts`, `workers/src/routes/chatbotFeedback.d1.test.ts`

**Interfaces:**
- Consumes: `removeDownvoted` (Task 1), `recheckSources`, `Recheck` (Task 2), `learnFromGaps`, `LearnDeps`, `LearnRun`, `REMOVED_DAYS` from `autoLearn.ts`.
- Produces: `export interface WeeklyRun { downvoted: number[]; recheck: Recheck; learn: LearnRun }`; `export async function weeklyKnowledgeRun(db: DB, deps: LearnDeps): Promise<WeeklyRun>`. The order is fixed: `removeDownvoted`, then `recheckSources(db, deps)`, then `learnFromGaps(db, deps)`.

- [ ] **Step 1: Write the failing tests**

`selfCorrect.d1.test.ts`:
```ts
test('the weekly run removes down-rated entries first, then rechecks old ones, then learns', async () => {
  // entry 1 OLD, rated down by 3 users (its page would 404); entry 2 OLD, page 404;
  // one gap with a link to PAGE (copy PAGE, DESC, DETECT and gap() from autoLearn.d1.test.ts:12-22)
  const r = await weeklyKnowledgeRun(t.db, d)
  assert.deepEqual(r.downvoted, [1]); assert.deepEqual(r.recheck.removed, [2]); assert.equal(r.learn.learned, 1)
  assert.ok(!fetched.includes(URL_OF_ENTRY_1), 'a removed entry is not rechecked')
})
```
`productHelp.test.ts`:
```ts
test('the knowledge entry states the self-correction rules (knowledge/selfCorrect.ts) and names no review page', async () => {
  const { FEEDBACK_MIN_USERS, RECHECK_LIMIT, RECHECK_DAYS } = await import('../knowledge/selfCorrect')
  const { REMOVED_DAYS } = await import('../knowledge/autoLearn')
  const e = PRODUCT_HELP.find(x => x.id === 'ph-026')!
  has(e.guidance, `${FEEDBACK_MIN_USERS} different users`); has(e.guidance, `${RECHECK_LIMIT} entries`)
  has(e.guidance, `${RECHECK_DAYS} days`); has(e.guidance, `${REMOVED_DAYS} days`)
  assert.doesNotMatch(`${e.guidance} ${e.where}`, /review page|Knowledge review/i)
  assert.equal(searchProductHelp('how does the chatbot remove wrong knowledge')[0]?.id, 'ph-026')
})
```
`chatbotFeedback.d1.test.ts`:
```ts
test('the Knowledge review API is gone for everyone, the platform superadmin included', ...)
  // superadmin headers: GET /api/v1/knowledge/review → 404; DELETE /api/v1/knowledge/learned/1 → 404; POST /api/v1/knowledge/learn → 404
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `RUN src/knowledge/selfCorrect.d1.test.ts src/kg/productHelp.test.ts src/routes/chatbotFeedback.d1.test.ts`
Expected: FAIL. `weeklyKnowledgeRun` is not exported, ph-026 still names the Knowledge review page, and `/knowledge/review` returns 200.

- [ ] **Step 3: Implement `weeklyKnowledgeRun` and wire the cron**

In `triggers.ts`, the `kb-learn` step becomes `withLearnLock(env.KV_CACHE, () => weeklyKnowledgeRun(db, { fetch, model: callLearnModel(env) }))`. Its summary: `` `${r.downvoted.length} removed by ratings, ${r.recheck.removed.length} removed as the page changed (${r.recheck.checked} checked, ${r.recheck.retry} to retry), ${r.learn.learned} learned, ${r.learn.skipped.length} gap(s) skipped` ``. The `'Learning already running: skipped'` text stays. Fix the `knowledgeSteps` comment to match. Drop the now-unused `learnFromGaps` import.

- [ ] **Step 4: Remove the review API**

Delete `routes/knowledge.ts` and `routes/knowledge.d1.test.ts`. Remove `import knowledgeRoutes` (index.ts:31) and `api.route('/knowledge', knowledgeRoutes)` (index.ts:139). Reword the `gaps.ts` and `releases.ts` headers. Gaps and ratings feed learning and self-correction. The release answer is kept in KV; no page shows it now.

- [ ] **Step 5: Reword ph-026** in place on its one line. Keep `id` and `title`. Tags: `["knowledge","knowledge-base","learning","feedback","thumbs","official-sources","auto-learn","self-correcting"]`. `where`: `"Chatbot answers (thumbs up or down)"`. `guidance` (859 characters, under `GUIDANCE_MAX`):

> When the knowledge base has nothing on a question, the chatbot looks it up in official sources only (NVD, MITRE ATT&CK, MITRE CWE, CISA KEV) and says the answer is from official data. Only general words are sent out, never host names, addresses or people. Every Monday UMEagleEye learns by itself: for the most asked questions it saves the official page's own paragraphs, word for word with the link, and the chatbot uses them at once. No person reviews them: they correct themselves. An entry is removed when 3 different users rated answers citing it down and its downs outnumber its ups, or when its page is gone, moves off the official sites or no longer has the saved words (each Monday up to 5 entries not checked for 90 days are checked again). Its question can be learned again after 90 days. The thumbs record only the rating, tools and sources cited.

If the search assertion in Step 1 picks another entry, add words to ph-026's tags. Do not change the test's question.

- [ ] **Step 6: Run the tests, tsc and the lint to verify they pass**

Run: `RUN src/knowledge/selfCorrect.d1.test.ts src/knowledge/autoLearn.d1.test.ts src/knowledge/releases.test.ts src/kg/productHelp.test.ts src/routes/chatbotFeedback.d1.test.ts src/cron/triggers.d1.test.ts src/db/d1Lint.test.ts`
Expected: PASS.
Run: `cd c:/FYP/UMEagleEye_CAASM-1/workers && npx tsc --noEmit -p .`
Expected: only the 2 known `systemArgs.ts` errors.
Run: `grep -rn "Knowledge review\|routes/knowledge\|removeLearned(.*userId" c:/FYP/UMEagleEye_CAASM-1/workers/src`
Expected: no output.

- [ ] **Step 7: Commit**

```bash
git add -A workers/src/knowledge workers/src/cron/triggers.ts workers/src/index.ts workers/src/routes/knowledge.ts workers/src/routes/knowledge.d1.test.ts workers/src/routes/chatbotFeedback.d1.test.ts workers/src/data/productHelp.json workers/src/kg/productHelp.test.ts
git commit -m "feat(knowledge): the weekly run removes wrong entries before learning; the Knowledge review API goes"
```

---

### Task 4: Frontend: page, nav item and route removed

**Files:**
- Rename: `frontend/src/utils/knowledgeReview.js` → `frontend/src/utils/chatFeedback.js`; `frontend/src/utils/knowledgeReview.test.js` → `frontend/src/utils/chatFeedback.test.js` (`git mv`)
- Modify: `frontend/src/components/chat/ChatWidget.jsx:14` (import path)
- Delete: `frontend/src/pages/KnowledgeReviewPage.jsx`
- Modify: `frontend/src/components/layout/navConfig.js:63-64` (the comment and the `/knowledge` item; drop `BookOpen` from the import only if nothing else uses it — line 36 does, so it stays)
- Modify: `frontend/src/App.jsx:22,152`

**Interfaces:**
- Consumes: nothing from the backend tasks.
- Produces: `frontend/src/utils/chatFeedback.js` exports `feedbackBody(msg, rating)` and `canRate(msg, streaming)`, unchanged.

- [ ] **Step 1: Move the helpers and update the test import**

`git mv` both files. In `chatFeedback.test.js`, change the import to `'./chatFeedback.js'` and the header to `// Thumbs on a chatbot answer (chatFeedback.js).`. In `chatFeedback.js`, change the header to `// Thumbs on a chatbot answer. PURE.`.
Run: `cd c:/FYP/UMEagleEye_CAASM-1/frontend && node --test src/utils/chatFeedback.test.js`
Expected: PASS (2 tests).

- [ ] **Step 2: Remove the page and point old links home**

- ChatWidget.jsx:14: import from `'../../utils/chatFeedback'`.
- Delete `KnowledgeReviewPage.jsx`.
- App.jsx: drop the import on line 22. Replace line 152 with `{/* The Knowledge review page is gone (knowledge corrects itself): an old link or bookmark goes home */}` and `<Route path="knowledge" element={<Navigate to="/" replace />} />`.
- navConfig.js: remove the Plan B comment and the `/knowledge` item.

- [ ] **Step 3: Verify**

Run: `grep -rn "KnowledgeReview\|knowledgeReview\|'/knowledge'\|Knowledge review" c:/FYP/UMEagleEye_CAASM-1/frontend/src`
Expected: no output.
Run: `cd c:/FYP/UMEagleEye_CAASM-1/frontend && node --test src/utils/*.test.js && npx vite build`
Expected: all tests pass and the build succeeds. Unset any shell `VITE_*` overrides before building.

- [ ] **Step 4: Commit**

```bash
git add -A frontend/src/utils/knowledgeReview.js frontend/src/utils/knowledgeReview.test.js frontend/src/utils/chatFeedback.js frontend/src/utils/chatFeedback.test.js frontend/src/components/chat/ChatWidget.jsx frontend/src/pages/KnowledgeReviewPage.jsx frontend/src/components/layout/navConfig.js frontend/src/App.jsx
git commit -m "feat(knowledge): the Knowledge review page goes; thumbs helpers move to utils/chatFeedback"
```

---

### Final check (after Task 4)

- [ ] Run: `cd c:/FYP/UMEagleEye_CAASM-1/workers && npm test`. Expected: the full suite is green.
- [ ] Run: `cd c:/FYP/UMEagleEye_CAASM-1/workers && npx tsc --noEmit -p .`. Expected: only the 2 known errors.
- [ ] Deploy note for the executor (not a task step): apply migration 0011 on staging before the Worker that reads `checked_at`. Run `npx wrangler d1 migrations apply umeagleeye-staging --env staging --remote`.

## Self-review

- **Spec coverage:**
  - Page, menu item and API routes removed: Tasks 3 and 4.
  - Existing automatic rules unchanged: Task 2 keeps `learnOne` and its tests as they are.
  - Thumbs-down rule (3 users, downs > ups): Task 1.
  - Source recheck (5 a run, 90 days, 404/410, off-list redirect, text missing, 5xx/network kept without `checked_at`): Task 2.
  - Re-learning after the 90-day block: unchanged `REMOVED_DAYS` path; draft marked `rejected` in Task 1.
  - Audit `kb_learned_auto_removed` with reason and no user: Task 1, asserted in Tasks 1 and 2.
  - Migration 0011 `checked_at`: Task 2.
  - Down check before learning, in the same weekly job: Task 3.
  - `clearLearnedCache` after a removal: inside `removeLearned`.
  - `feedbackBody`/`canRate` moved to a chat util: Task 4.
  - ph-026 reworded: Task 3.
  - Spec test list: Tasks 1 and 2 cover every item.
- **Types:**
  - `removeLearned(db, id, why, detail?)` is used the same way in Tasks 1 and 2.
  - `Recheck` and `LearnRun` are used in `WeeklyRun` and in the cron summary.
  - `readPage(start, doFetch)` is passed `deps.fetch` as a value.
- **Proportion:** bodies are given only for the rating SQL and the outcome mapping, because the tests do not fix them. The rest is signatures and assertions.
