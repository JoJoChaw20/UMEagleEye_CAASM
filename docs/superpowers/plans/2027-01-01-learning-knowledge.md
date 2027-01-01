# Plan B: learning knowledge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The chatbot records what it could not answer, researches official sources at once, and grows its knowledge base through AI drafts that the platform superadmin approves.

**Architecture:** Four D1 tables (gaps, feedback, drafts, learned entries). Two chat runners: `noteGap` and `research`, the second backed by NVD keyword search plus bundled KEV/ATT&CK/CWE data. A drafter that grounds each draft on a fetched allowed-host page. A review page. `search_knowledge` merges learned entries (cached 5 minutes).

**Tech Stack:** Cloudflare Workers, D1, KV, OpenRouter (OPENROUTER_MODEL = Sonnet 5.5), React.

**Spec:** `docs/superpowers/specs/2027-01-01-learning-knowledge-design.md`

## Global Constraints

- Staging first; no commit or push until the user says so; no prod deploy.
- No question or answer text stored; only general search words (IP addresses, e-mail addresses, UUIDs and the tenant's own host names removed) and ratings.
- Nothing outside goes out but general words and CVE ids. Drafts cite only `ALLOWED_SOURCE_HOSTS` pages they were grounded on.
- Nothing the AI writes is searchable until the platform superadmin approves it.
- AI budget: at most 5 gaps drafted per run, at most 2 calls each. The research tool makes no AI call. At most 1 NVD call per question, cached 1 day in KV.
- D1 lint rules (no `inArray|like|asc|desc(`), `tsc` clean except the 2 known systemArgs errors, full `npm test` green.
- Plain, jargon-free user-facing wording.

## Review Focus

1. A gap phrase containing a tenant host name or an IP address must not be stored with it.
2. A draft whose page fetch fails, whose host is not allowed, or whose text does not mention the key words is dropped, never stored as open.
3. A rejected phrase is not drafted again for 90 days; an approved one never again.
4. Tenant users cannot reach the review routes; the platform superadmin cannot see which tenant gave a rating.
5. NVD down or rate-limited: the research tool answers with the local data and says NVD was unavailable, no throw.

---

### Task 1: Tables

**Files:** `workers/src/db/schema.d1.ts`, `workers/drizzle-d1/0009_learning_knowledge.sql` (drizzle-kit generate), test `workers/src/knowledge/store.d1.test.ts`

**Produces:** tables `kb_gaps (phrase text PK, count int, first_seen, last_seen, source_url text null, source_name text null)`, `kb_feedback (feedback_id PK, user_id FK cascade, tenant_id FK cascade null, answer_key text, rating text check up|down, tools json, sources json, created_at; unique(user_id, answer_key))`, `kb_drafts (draft_id PK, phrase, title, tags json, guidance, source_url, source_name, status check open|approved|rejected, reason, created_at, decided_by FK set null, decided_at)`, `kb_learned (entry_id PK, draft_id, title, tags json, guidance, source_url, source_name, reviewed text, reviewed_by FK set null, created_at)`.

- [ ] Test: insert and read one row in each; a second feedback for the same user and answer updates (upsert).
- [ ] FAIL, implement schema + generate 0009, PASS.

### Task 2: Gaps and feedback

**Files:** create `workers/src/knowledge/gaps.ts`; modify `workers/src/kg/agent.ts` (GraphCtx `noteGap?: (query: string) => void`; `search_knowledge` calls it when nothing matched), `workers/src/routes/chatbot.ts` (runner + `POST /chatbot/feedback`); test `workers/src/knowledge/gaps.d1.test.ts`, `workers/src/routes/chatbotFeedback.d1.test.ts`

**Produces:** `cleanPhrase(query: string, hostnames: string[]): string | null` (lower-case words, drops IPv4/IPv6, e-mail, UUID, host names, tokens over 40 chars; null if under 2 words left; max 12 words); `noteGap(db, tenantId, query, source?)` (upsert count; purge rows last_seen over 90 days); `recordFeedback(db, user, { answer_key, rating, tools, sources })`.

- [ ] Tests: `cleanPhrase` removes `10.0.0.5`, `web-01` (a tenant host name), `a@b.com`, UUIDs; keeps "rdp network level authentication"; counting and purge; feedback upsert; route refuses a bad rating (400) and needs `chatbot.use`.
- [ ] FAIL, implement, PASS.

### Task 3: Research from official sources

**Files:** create `workers/src/knowledge/research.ts`; modify `workers/src/kg/agent.ts` (tool `research_official`, needs `'research'`), `workers/src/routes/chatbot.ts` (runner); test `workers/src/knowledge/research.test.ts`, `workers/src/kg/agent.research.test.ts`

**Produces:** `researchOfficial(query, deps: { fetch, kv, isKev(ids), epss?(ids) }): Promise<{ cves: {id, summary, cvss, kev, url}[], techniques: {id, name, url}[], weaknesses: {id, name, url}[], nvd: 'ok' | 'unavailable', label: 'From official data, not yet reviewed' }>`:
- NVD `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=<words>&resultsPerPage=5&noRejected`, words from `cleanPhrase`, KV cache `kb_research:<words>` 86400 s, 8 s timeout.
- ATT&CK technique names (`src/data/attack.json` `techniques`) and CWE names (`src/data/cwe.json` `names`) matched by word overlap, top 3 each, with attack.mitre.org / cwe.mitre.org URLs.
- KEV flag from `cti_indicators` (source CISA KEV) for the NVD ids.
- The runner also records the phrase as a gap with the first result's URL as `source_url`.

- [ ] Tests: NVD reply parsed (fake fetch) and cached; NVD 503 → `nvd: 'unavailable'` with local matches; "process injection" finds T1055; "cross site scripting" finds CWE-79; the tool is offered only when wired and its ref is cited.
- [ ] FAIL, implement, PASS.

### Task 4: Drafts and the drafter

**Files:** create `workers/src/knowledge/drafts.ts`; test `workers/src/knowledge/drafts.d1.test.ts`

**Produces:** `draftFromGaps(db, env, deps: { fetch, model(messages): Promise<string> }, limit = 5): Promise<{ drafted: number; skipped: { phrase, why }[] }>`:
- picks top gaps by count (last 90 days) with no draft `open`/`approved`, and no `rejected` draft in 90 days;
- source URL: the gap's `source_url`, else one model call returning `{"url": "..."}`;
- fetch the page (host in `ALLOWED_SOURCE_HOSTS`, HTTP 200, text extracted from HTML, the phrase's words at least half present), else skip;
- one model call with the page text returns JSON `{title, tags[], guidance}`; guidance trimmed to `GUIDANCE_MAX`; `entryProblems()` must pass; stored as `open`.
- `callDraftModel(env)` uses OpenRouter with `OPENROUTER_MODEL`, temperature 0.2, 45 s timeout.

- [ ] Tests (fake fetch + fake model): a drafted entry is stored open with the fetched URL; a disallowed host, a 404, a page without the words, and bad model JSON are each skipped with a reason; approved or recently rejected phrases are not drafted; limit honoured.
- [ ] FAIL, implement, PASS.

### Task 5: Review, learned entries, release check

**Files:** create `workers/src/routes/knowledge.ts` (mounted at `/knowledge`), `workers/src/knowledge/learned.ts`, `workers/src/knowledge/releases.ts`; modify `workers/src/index.ts`, `workers/src/kg/agent.ts` (`search_knowledge` merges learned entries), `workers/src/cron/nightly.ts` (on the 1st: release check; weekly on Mondays: drafter); test `workers/src/routes/knowledge.d1.test.ts`, `workers/src/knowledge/releases.test.ts`

**Produces:**
- Routes (all `requirePlatformSuperadmin`): `GET /knowledge/review` (open drafts, top 20 gaps, feedback counts up/down overall and for the top 10 most-rated knowledge refs, upstream versions), `POST /knowledge/drafts/generate`, `POST /knowledge/drafts/:id/approve {title?, tags?, guidance?}`, `POST /knowledge/drafts/:id/reject {reason}`, `POST /knowledge/releases/check`.
- `learnedEntries(db)`: `KbEntry[]` with ids `kl-<n>`, cached 5 minutes per isolate, cleared on approve; `searchKnowledge` is given them as extra entries.
- `checkReleases(fetch, kv)`: ATT&CK version from `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json` (highest collection version), CWE from `https://cwe.mitre.org/data/downloads.html` ("CWE List Version x.y"); compare with bundled `attack.json`/`cwe.json` versions; store `{attack, cwe, bundled, checked_at}` in KV `kb_releases`.

- [ ] Tests: tenant users get 403; approve moves the draft into `kb_learned` and `search_knowledge` finds it; reject needs a reason; edit on approve is validated by `entryProblems`; release parsing from sample index/HTML; newer version flagged.
- [ ] FAIL, implement, PASS.

### Task 6: Frontend

**Files:** modify `frontend/src/components/chat/ChatWidget.jsx` (thumbs under an answer), `frontend/src/App.jsx`, `frontend/src/components/layout/navConfig.js`; create `frontend/src/pages/KnowledgeReviewPage.jsx`, `frontend/src/utils/knowledgeReview.js` (+ test)

**Produces:** `feedbackBody(msg, rating)` → `{ answer_key: String(msg.ts), rating, tools: names, sources: [{type, key}] }`; review page for the platform superadmin (drafts with source link, edit fields, approve/reject; top gaps; feedback counts; ATT&CK/CWE version line with "Check for new releases"; "Draft from gaps now").

- [ ] util tests; FAIL, implement, PASS; `npx vite build` OK.

### Task 7: Product help and staging

- [ ] ph-026 "How the chatbot learns" (gaps kept 90 days as words only, ratings only, official sources, a person approves every entry) + test.
- [ ] Full worker suite, tsc, frontend tests.
- [ ] Apply 0009 to staging, deploy worker and frontend.
- [ ] Live check: ask a question the KB lacks (e.g. "What is MITRE technique process hollowing and how do I detect it?"), confirm `research_official` used and the gap recorded; run "Draft from gaps now" (≤2 AI calls per gap), approve one draft, ask again and see it cited; thumbs recorded. Clean up test rows.
