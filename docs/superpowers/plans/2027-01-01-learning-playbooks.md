# Plan A: learning playbooks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Verification playbooks start by themselves when a scan closes an alert, failed fixes and problems that come back are raised and announced, each playbook gets a score, and the chatbot knows the tenant's fix history.

**Architecture:** One idempotent per-tenant sweep, `learnFromScans`, run from a `playbook_learn` message on the playbook queue. The kg_sync job sends one per tenant it touched; the 6-hourly cron sends one per active tenant. Runs become knowledge-graph nodes through outbox triggers. Stats are computed at read time.

**Tech Stack:** Cloudflare Workers, D1 (drizzle + raw SQL helpers in `db/d1Sql`), Queues, React (Vite), node:test.

**Spec:** `docs/superpowers/specs/2027-01-01-learning-playbooks-design.md`

## Global Constraints

- Staging first. No commit or push until the user says so. No prod deploy.
- D1 lint: no `inArray|notInArray|like|asc|desc(`; use `inJson`, `jsonList`, `descPg`/`ascPg`, `rawStatement` in batches.
- Every statement scoped by `tenant_id`. The platform superadmin sees counts only (no tenant names).
- Nothing closes an advisory without a person's approval (the approval step is unchanged).
- `MAX_ACTIVE_RUNS_PER_TENANT` (10) is respected by automatic starts.
- `alertRank.ts` and `priority.ts` must agree (alertRank.test.ts checks both).
- `npx tsc --noEmit -p .` clean except the 2 known `src/db/d1copy/systemArgs.ts` errors. Full `npm test` green.
- Plain, jargon-free user-facing wording (the owner asked for it).

## Review Focus

1. An advisory whose run was rejected or cancelled must not be auto-started again and again (one automatic start per advisory, ever).
2. A tenant at the cap of 10 active runs: the sweep starts nothing more and does not error.
3. A deactivated (suspended) or deleted tenant: the sweep does nothing for it.
4. A "came back" is marked once per run, not on every sweep (notice not repeated).
5. Tenant isolation: tenant A's sweep, stats, graph nodes and chat answers never include tenant B's runs.

---

### Task 1: Database: run columns and graph triggers

**Files:**
- Modify: `workers/src/db/schema.d1.ts` (playbookRunsD1)
- Create: `workers/drizzle-d1/0008_learning_playbooks.sql`, update `drizzle-d1/meta/_journal.json` (+ snapshot via drizzle-kit)
- Test: `workers/src/playbooks/learn.d1.test.ts` (created in Task 3; Task 1 is verified by `testDb()` building and the trigger test below)

**Interfaces:**
- Produces: columns `auto_started integer NOT NULL DEFAULT 0`, `resurfaced_at text`, `learned_at text` on `playbook_runs`; triggers `kg_playbook_runs_ins/upd/del` writing `kg_outbox ('playbook_runs', run_id, now, tenant_id)` in the postload format.

- [ ] Step 1: Write test `playbook run changes reach the graph outbox` in `workers/src/playbooks/learn.d1.test.ts`: insert a run with testDb, assert a `kg_outbox` row `table_name='playbook_runs'`, `row_pk=run_id`, `tenant_id` set.
- [ ] Step 2: Run it. Expected: FAIL (no column / no trigger).
- [ ] Step 3: Add the columns to the schema, generate 0008 with `npx drizzle-kit generate --config drizzle.d1.config.ts --name learning_playbooks`, append the three triggers (copy the `kg_advisories_*` trigger shape from `scripts/d1/postload.sql`, tenant from `NEW.tenant_id`/`OLD.tenant_id`).
- [ ] Step 4: Run it. Expected: PASS.

### Task 2: A failed fix ranks higher

**Files:**
- Modify: `workers/src/lib/alertRank.ts` (`rankScore`), `workers/src/lib/priority.ts` (`rankScoreExpr`)
- Test: `workers/src/lib/alertRank.test.ts`

**Interfaces:**
- Produces: `details.fix_failed === true` adds `FIX_FAILED_BUMP = 15` inside the `min(100, …)`; exported `FIX_FAILED_BUMP`.

- [ ] Step 1: Tests: `a failed fix adds 15 within its tier` (medium exposure alert 50-ish → +15; tier unchanged; capped at 100) and the SQL/pure agreement case with `fix_failed: true`.
- [ ] Step 2: Run. Expected: FAIL.
- [ ] Step 3: Implement in both files.
- [ ] Step 4: Run alertRank tests. Expected: PASS.

### Task 3: The learning sweep and automatic start

**Files:**
- Modify: `workers/src/playbooks/engine.ts` (`startRun` gains `opts?: { auto?: boolean }`; `Caller.userId` may be null for auto)
- Create: `workers/src/playbooks/learn.ts`
- Test: `workers/src/playbooks/learn.d1.test.ts`

**Interfaces:**
- Consumes: Task 1 columns, Task 2 `fix_failed`.
- Produces: `learnFromScans(db: DB, queue: QueueLike, tenantId: string, now?: Date): Promise<{ started: number; failed: number; cameBack: number }>`; `AUTO_CONTEXT = 'Started automatically: the last scan no longer found the problem.'`; `CAME_BACK_DAYS = 90`.

Sweep rules (one pass, idempotent):
- Tenant must be active and not deleted, else return zeros.
- Auto-start: advisories of the tenant with status in `ACTIVE_ADVISORY_STATUSES`, alert status `resolved`, `playbookForAlertType(event_type)` not null, and no `playbook_runs` row ever for that advisory; order by `priorityExpr` desc; stop at the cap. `startRun(db, queue, { userId: null, role: 'system', tenantId }, { advisory_id, context: AUTO_CONTEXT }, { auto: true })` sets `started_by NULL`, `auto_started 1`, audit `playbook_run_auto_started` with `user_id NULL`.
- Failed fix: runs with `outcome='still_detected'` and `learned_at IS NULL` → set the alert's `details.fix_failed=true`, `details.fix_failed_at`, `details.fix_failed_reason='still_detected'`; one tenant-wide `tenant_notices` row (`kind='fix_check'`, expires 14 days); set `learned_at`.
- Came back: runs with `outcome='closed'`, `completed_at` within 90 days, `resurfaced_at IS NULL`, and `sameProblemOpen(o, run's event)` true → set `resurfaced_at`, the alert flag with reason `'came_back'`, one notice.
- Finished runs with any other outcome get `learned_at` too.

- [ ] Step 1: Tests (testDb + seed helpers, a fake queue recording sends):
  - `starts the verification playbook when a scan closed the alert` (run row auto_started=1, started_by NULL, context AUTO_CONTEXT, one queue send, audit row user_id NULL)
  - `never starts twice for the same advisory` (second sweep: started 0; also after a rejected run)
  - `respects the cap of 10` (10 active runs seeded: started 0)
  - `skips a suspended tenant`
  - `a still-detected run flags the alert once and leaves one notice` (two sweeps: 1 notice, fix_failed true)
  - `a closed problem found again within 90 days is marked came back once`
  - `never touches another tenant`
- [ ] Step 2: Run. Expected: FAIL (module missing).
- [ ] Step 3: Implement `learn.ts` and the `startRun` option.
- [ ] Step 4: Run learn + existing engine tests (`src/playbooks/*.test.ts`). Expected: PASS.

### Task 4: When the sweep runs

**Files:**
- Modify: `workers/src/queues/playbooks.ts` (accept `{ type: 'playbook_learn', tenantId: uuid }`; a finished run with any outcome signals kg sync)
- Modify: `workers/src/kg/sync.ts` (`runKgSync` sends one `playbook_learn` per touched tenant, when `env.PLAYBOOK_QUEUE` exists; a send failure is logged, not thrown)
- Modify: `workers/src/cron/triggers.ts` (6-hourly step `playbook-learn`: one message per active tenant)
- Test: `workers/src/queues/playbooks.test.ts` (or existing), `workers/src/kg/sync.more.test.ts`

**Interfaces:**
- Produces: `parseLearnMessage(body): { type: 'playbook_learn'; tenantId: string } | null`.

- [ ] Step 1: Tests: learn message parsed and dispatched to `learnFromScans`; malformed dropped; `runKgSync` sends one learn message per touched tenant.
- [ ] Step 2: Run. Expected: FAIL.
- [ ] Step 3: Implement.
- [ ] Step 4: Run. Expected: PASS.

### Task 5: Playbook scores

**Files:**
- Create: `workers/src/playbooks/stats.ts`
- Modify: `workers/src/routes/playbooks.ts` (`GET /stats?days=30|90`, `requireAction('advisory.view')`)
- Test: `workers/src/playbooks/stats.d1.test.ts`

**Interfaces:**
- Produces: `playbookStats(db, scope: { tenantId: string | null }, days: 30 | 90): Promise<PlaybookStat[]>` where `PlaybookStat = { playbook_id, playbook_name, runs, closed, still_detected, came_back, auto_started, median_days_to_close: number | null }`. `tenantId null` = all tenants (platform superadmin), counts only.

- [ ] Step 1: Tests: counts per playbook over the window; median days; tenant scope; all-tenant totals carry no tenant field.
- [ ] Step 2: Run. FAIL. Step 3: implement (median in JS over the closed runs' durations). Step 4: PASS.

### Task 6: Fix history in the knowledge graph

**Files:**
- Modify: `workers/src/kg/sync.ts` (SOURCES `playbook_runs`, prefix `fix_check`, pk `run_id`), `workers/src/kg/extract.ts` (`extractFixCheck`), `workers/scripts/d1/kgSourcesPg.ts` (parity entry)
- Test: `workers/src/kg/sync.d1.test.ts` / `extract` tests

**Interfaces:**
- Produces: node `fix_check:<run_id>` type `fix_check`, text like "Fix check (Verify package CVE fix) on host-x for a high cve_detected: closed on 2026-12-20, started automatically; the problem came back on 2027-01-05." Edges `CHECKS` → `advisory:<id>`, `ON_ASSET` → `asset:<id>`. Tenant-scoped.

- [ ] Step 1: Test: draining an outbox row for a run produces the node with those words and edges; another tenant cannot see it (existing access rules).
- [ ] Step 2: FAIL. Step 3: implement. Step 4: PASS (plus kgSourcesPg parity test).

### Task 7: Chatbot tool and product help

**Files:**
- Modify: `workers/src/kg/agent.ts` (tool `get_playbook_results`, needs `'playbookStats'`), `workers/src/routes/chatbot.ts` (runner), `workers/src/data/productHelp.json` (ph-025, one-line format), `workers/src/kg/productHelp.test.ts`
- Test: `workers/src/kg/agent.contract.test.ts` or a new `agent.playbooks.test.ts`

**Interfaces:**
- Consumes: `playbookStats`.
- Produces: tool description "How well the fix checks (verification playbooks) worked: runs, fixed first time, still there, came back, days to close, last 30 or 90 days."; ph-025 "Fix checks that start by themselves, failed fixes and problems that come back".

- [ ] Step 1: Tests: tool offered only with the runner; platform superadmin result has no tenant names; ph-025 found by "fix came back" search.
- [ ] Step 2: FAIL. Step 3: implement. Step 4: PASS.

### Task 8: Advisories page

**Files:**
- Modify: `frontend/src/pages/AdvisoriesPage.jsx` (card "How the fix checks are doing"), `frontend/src/components/common/PlaybookPanel.jsx` (labels), `frontend/src/utils/playbookView.js` (+ test)

**Interfaces:**
- Consumes: `GET /playbooks/stats`, run fields `auto_started`, `resurfaced_at`.
- Produces: `runBadges(run): string[]` → `['Started automatically', 'Fix didn't work', 'Came back']` as applicable; `statsRows(stats)` formatting.

- [ ] Step 1: util tests for `runBadges` and `statsRows`. Step 2: FAIL. Step 3: implement util + UI. Step 4: PASS, `npx vite build` OK.

### Task 9: Staging deploy and live check

- [ ] Apply `0008` to `umeagleeye-staging` (`npx wrangler d1 migrations apply umeagleeye-staging --env staging --remote`).
- [ ] Deploy worker and frontend to staging.
- [ ] Live check on a KGTEST tenant: seed via the API or D1 an active advisory whose alert is resolved, trigger a write, confirm a run with `auto_started=1` appears, `GET /playbooks/stats` answers, the chatbot answers "How are our fix checks doing?" with the tool. Clean up the test rows.
