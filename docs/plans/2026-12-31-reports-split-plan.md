# Reports split (Executive, Weekly, Monthly) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Three distinct report PDFs (Executive briefing, Weekly summary, Monthly report), each built only from its own data, every figure equal to the page it names.

**Architecture:** `/reports/data` builds a per-type payload from new report services that reuse the pages' own SQL expressions (`tierExpr`, `dueAtExpr`, `ownerExpr`, `postureOf`, `postureHistory`, `computeWeeks`, `slaPerformance`). The jsPDF layout splits into a drawing kit plus one builder per type; the browser (Generate) and the report queue (scheduled) keep sharing it.

**Tech Stack:** Cloudflare Workers, Hono, Drizzle on D1 (SQLite), node:test, React, jsPDF.

**Spec:** `docs/plans/2026-12-31-reports-split-design.md` (approved 31 Dec 2026). Read it with this plan.

## Global Constraints

- Build and validate on staging first (`npm run deploy:staging` in workers and frontend); prod only after the user approves.
- Every figure equals the page it names; period figures use the page's SQL with the period's bounds (design §13.3).
- Terms the system uses stay (P1 to P4, SLA, KEV, SBOM, posture score, threat intel, MyCERT, internet-facing), each with a short plain explanation on its first mention in a report (design §8.2). EPSS and CVSS stay out of the main text.
- No "·" or "|" joining words anywhere in report text; sentences or bullet points (design §8.1).
- People: the alert handler's username only (owner rule `ownerExpr`), or "unassigned". No `assets.owner`, no email, anywhere in the reports (design §13.7).
- Guide targets, labelled "guide", fixed: posture 80, critical threats 0, fixes past SLA 0, SLA attainment 95% (design §13.6).
- Periods: Executive now vs 30 days earlier; Weekly the last finished Monday to Sunday week, Malaysia time; Monthly the last finished calendar month, Malaysia time (design §5). State figures as of generation, labelled "now" (design §13.1).
- English and Bahasa Melayu for every new string (`frontend/src/utils/reportText.js`, parity test `workers/src/lib/reportText.test.ts`).
- Executive briefing at most 2 A4 pages; Weekly 3 to 4; Monthly 4 to 6 (on the seeded world).
- The scheduled reports keep their file names and schedule (`cron/nightly.ts`, `lib/monthlyReport.ts`); the queue path (`queues/consumer.ts` `buildReportPdf`) keeps working.
- Test commands: selected files `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" <files>`; full suite `npm test` in workers (about 7 min, run in the background); typecheck `npx tsc --noEmit -p .` (only the pre-existing `src/db/d1copy/systemArgs.ts` errors allowed); frontend `npx vite build`.
- Commit after each task, locally; push only when the user asks.

## Review Focus

1. An organisation with no devices or no open alerts: each report builds, says nothing is open in a sentence, the Executive stays at most 2 pages (Task 12 test `empty organisation`).
2. Very long names (80-character hostnames or package names, long Malay sentences): text wraps inside its column, no page overflow, Executive still at most 2 pages in Malay (Task 12 test `long names and Malay`).
3. The superadmin's all-organisations Weekly: no week-vs-week table, a sentence saying weekly history is kept per organisation (Task 9 test `all organisations weekly`).
4. Periods across a year end: a Monthly made on 1 January covers December of the year before; ISO week 1 spanning two years (Task 1 tests).
5. A manual report after the period ended (Weekly on Thursday, Monthly on the 15th): period figures still cover the closed period; state figures say "now" (Task 9 test `manual monthly mid-month`).

---

### Task 1: Report periods

**Files:**
- Create: `workers/src/lib/reportPeriod.ts`
- Test: `workers/src/lib/reportPeriod.test.ts`

**Interfaces:**
- Produces: `type ReportType = 'executive' | 'weekly' | 'monthly'`; `interface ReportPeriod { type: ReportType; start: string; end: string; prevStart: string; prevEnd: string; days: number; isoWeek: string | null; month: string | null }` (ISO strings, `end` exclusive; `month` as `'YYYY-MM'`); `reportPeriod(type: ReportType, now: Date): ReportPeriod`; `isReportType(v: unknown): v is ReportType`.
- Consumes: `weekStartOf`, `weekBounds`, `isoWeek` from `workers/src/lib/weekly.ts`.

- [ ] **Step 1: Write the failing tests**

```ts
test('weekly: the last finished Monday to Sunday week, Malaysia time', () => {
  const p = reportPeriod('weekly', new Date('2026-12-31T04:00:00Z'))   // Thursday 12:00 MYT
  assert.deepEqual([p.start, p.end, p.isoWeek], ['2026-12-20T16:00:00.000Z', '2026-12-27T16:00:00.000Z', '2026-W52'])
  assert.deepEqual([p.prevStart, p.prevEnd], ['2026-12-13T16:00:00.000Z', '2026-12-20T16:00:00.000Z'])
})
test('weekly run at Monday 00:00 MYT covers the week that just ended', () => {
  const p = reportPeriod('weekly', new Date('2026-12-27T16:00:00Z'))
  assert.equal(p.end, '2026-12-27T16:00:00.000Z')
})
test('monthly on 1 January covers December of the year before', () => {
  const p = reportPeriod('monthly', new Date('2026-12-31T16:30:00Z'))   // 1 Jan 2027 00:30 MYT
  assert.deepEqual([p.month, p.start, p.end, p.days], ['2026-12', '2026-11-30T16:00:00.000Z', '2026-12-31T16:00:00.000Z', 31])
  assert.equal(p.prevStart, '2026-10-31T16:00:00.000Z')
})
test('monthly mid-month covers the last finished month', () => {
  assert.equal(reportPeriod('monthly', new Date('2026-12-15T04:00:00Z')).month, '2026-11')
})
test('executive: the last 30 days against the 30 before', () => {
  const now = new Date('2026-12-31T04:00:00Z'), p = reportPeriod('executive', now)
  assert.deepEqual([p.end, p.days, p.isoWeek, p.month], [now.toISOString(), 30, null, null])
  assert.equal(p.prevEnd, p.start)
})
test('ISO week 1 that spans two years', () => {
  assert.equal(reportPeriod('weekly', new Date('2027-01-06T04:00:00Z')).isoWeek, '2027-W01')
})
```

- [ ] **Step 2: Run them, expect FAIL** (module not found): `run-some.mjs ... src/lib/reportPeriod.test.ts`
- [ ] **Step 3: Implement `reportPeriod` and `isReportType`** in `workers/src/lib/reportPeriod.ts`. Weekly: `weekStartOf(now)` minus 7 days, bounds from `weekBounds`. Monthly: Malaysia offset +8 h as in `lib/monthlyReport.ts`; start is the 1st 00:00 MYT of the month before `now`'s MYT month. Check `isoWeek`'s output format against the tests and adjust the expected strings only if `lib/weekly.ts` uses a different, already-established format.
- [ ] **Step 4: Run them, expect PASS**
- [ ] **Step 5: Commit** `feat(reports): report periods (last finished week and month, Malaysia time)`

### Task 2: Report rules (verdict, decisions, age bands, targets, trends)

**Files:**
- Create: `workers/src/lib/reportRules.ts`
- Test: `workers/src/lib/reportRules.test.ts`

**Interfaces:**
- Produces:
  - `type Level = 'critical' | 'elevated' | 'stable'`; `verdictLevel(f: { p1: number; p2: number; mostUrgent: number; fixesPastSla: number }): Level`
  - `type DecisionCode = 'assign_threats' | 'urgent_change' | 'late_fixes' | 'agent_rollout' | 'review_devices' | 'compliance'`; `interface Decision { code: DecisionCode; n: number; weeks?: number | null }`; `decisions(f: { unassignedThreats: number; mostUrgentInternet: number; fixesPastSla: number; fixedPerWeek: number; notChecked: number; newDevices: number; complianceAttention: number }): Decision[]` (in that order, only those with n > 0; `late_fixes` only when `fixesPastSla >= 10`)
  - `const AGE_BANDS = ['d0_30', 'd31_90', 'd90p'] as const`; `ageBand(daysLate: number): typeof AGE_BANDS[number]`
  - `const GUIDE_TARGETS = { posture: 80, critical_threats: 0, fixes_past_sla: 0, sla_attainment_pct: 95 } as const`
  - `backlogClearWeeks(pastSla: number, fixedPerWeek: number): number | null` (null when nothing is fixed)
  - `pct(n: number, d: number): number | null` (rounded; null when d is 0)
  - `trendOf(now: number | null, then: number | null, better: 'up' | 'down'): { delta: number | null; trend: 'better' | 'worse' | 'same' | null }`

- [ ] **Step 1: Write the failing tests**

```ts
test('verdict: critical with any P1 or a most-urgent P2; elevated with a P2 or late fixes; stable otherwise', () => {
  assert.equal(verdictLevel({ p1: 1, p2: 0, mostUrgent: 1, fixesPastSla: 0 }), 'critical')
  assert.equal(verdictLevel({ p1: 0, p2: 2, mostUrgent: 1, fixesPastSla: 0 }), 'critical')
  assert.equal(verdictLevel({ p1: 0, p2: 2, mostUrgent: 0, fixesPastSla: 0 }), 'elevated')
  assert.equal(verdictLevel({ p1: 0, p2: 0, mostUrgent: 0, fixesPastSla: 3 }), 'elevated')
  assert.equal(verdictLevel({ p1: 0, p2: 0, mostUrgent: 0, fixesPastSla: 0 }), 'stable')
})
test('decisions: only those that apply, in order; late fixes from 10 with the weeks to clear', () => {
  const d = decisions({ unassignedThreats: 2, mostUrgentInternet: 1, fixesPastSla: 82, fixedPerWeek: 20, notChecked: 14, newDevices: 0, complianceAttention: 3 })
  assert.deepEqual(d.map(x => x.code), ['assign_threats', 'urgent_change', 'late_fixes', 'agent_rollout', 'compliance'])
  assert.equal(d[2]!.weeks, 5)
  assert.deepEqual(decisions({ unassignedThreats: 0, mostUrgentInternet: 0, fixesPastSla: 9, fixedPerWeek: 0, notChecked: 0, newDevices: 0, complianceAttention: 0 }), [])
})
test('age bands: up to 30, 31 to 90, over 90 days late', () => {
  assert.deepEqual([0, 30, 31, 90, 91].map(ageBand), ['d0_30', 'd0_30', 'd31_90', 'd31_90', 'd90p'])
})
test('trend: which way is better', () => {
  assert.deepEqual(trendOf(49, 46, 'up'), { delta: 3, trend: 'better' })
  assert.deepEqual(trendOf(82, 73, 'down'), { delta: 9, trend: 'worse' })
  assert.deepEqual(trendOf(5, null, 'down'), { delta: null, trend: null })
})
test('backlog weeks and percentages', () => {
  assert.equal(backlogClearWeeks(82, 20), 5)
  assert.equal(backlogClearWeeks(82, 0), null)
  assert.deepEqual([pct(71, 100), pct(1, 0)], [71, null])
})
```

- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** the signatures above in `workers/src/lib/reportRules.ts` (pure; `backlogClearWeeks` rounds up).
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `feat(reports): verdict, decisions, age bands and guide targets`

### Task 3: SLA performance for any window

**Files:**
- Modify: `workers/src/services/slaPerformance.ts` (around line 111)
- Test: `workers/src/services/slaPerformance.d1.test.ts` (add to the existing file if it exists, else create)

**Interfaces:**
- Produces: `slaPerformanceBetween(db: DB, tenantId: string | undefined, start: string, end: string): Promise<SlaPerformance>`; `slaPerformance(db, tenantId, days)` becomes a call to it with `[now − days, now)` and returns exactly what it returned before.

- [ ] **Step 1: Write the failing test** `slaPerformanceBetween over the last 30 days equals slaPerformance(30)`: seed alerts across 60 days (reuse the existing SLA performance seed helpers), assert `deepEqual(await slaPerformanceBetween(db, t, iso(now-30d), iso(now)), await slaPerformance(db, t, 30))` with `period`/`days` fields excluded if they differ only in label.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** by moving the window's start/end into parameters; keep the route `/events/sla-performance` unchanged.
- [ ] **Step 4: Run the new test and `src/routes/events.sla.d1.test.ts`, expect PASS**
- [ ] **Step 5: Commit** `refactor(sla): SLA performance for any window; the page's 30 and 90 days unchanged`

### Task 4: Week figures follow the fixes/reviews split and posture v2

**Files:**
- Modify: `workers/src/lib/weekly.ts` (`WeekMetrics`, `COMPARED` at line 85, `valueOf`)
- Modify: `workers/src/services/weekly.ts` (`computeWeeks`)
- Test: `workers/src/services/weekly.d1.test.ts`, `workers/src/lib/weekly.test.ts` (if present)

**Interfaces:**
- Produces: `WeekMetrics.overdue_fix_end?: number` (open, past due and `tierExpr <= 3` when the week ended); `COMPARED` replaces the `overdue_end` row with `{ key: 'overdue_fix_end', label: 'Fixes past SLA (P1-P3)', better: 'down' }` and `{ key: 'overdue_review_end', label: 'Reviews past SLA (P4)', better: 'down' }`; `valueOf(m, 'overdue_review_end')` = `overdue_end − overdue_fix_end`, null when `overdue_fix_end` is absent (older stored weeks).
- Note: `/posture/weekly` (`routes/posture.ts:152`) shows the same rows; that page gains the split, which is the design's §6 correction.

- [ ] **Step 1: Write the failing tests**: (a) `computeWeeks counts fixes past SLA apart from reviews`: one P3 and one P4 alert past due at week end, assert `overdue_end === 2 && overdue_fix_end === 1`; (b) `compareWeeks splits SLA breached into fixes and reviews; an old record shows null`: rows with keys `overdue_fix_end` and `overdue_review_end`, an old record without `overdue_fix_end` gives `now: null` for both.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement**: add the `tierExpr <= 3` filter count beside `overdue_end` in `computeWeeks`' SQL; update `COMPARED` and `valueOf`.
- [ ] **Step 4: Run `src/services/weekly.d1.test.ts src/routes/posture.d1.test.ts`, expect PASS** (update the posture weekly test's expected rows to the split).
- [ ] **Step 5: Commit** `feat(weekly): fixes past SLA apart from reviews in the week figures`

### Task 5: Report state (the "now" figures)

**Files:**
- Create: `workers/src/services/reportState.ts`
- Test: `workers/src/services/reportState.d1.test.ts`

**Interfaces:**
- Consumes: `tierExpr`, `dueAtExpr` (`lib/priority.ts`), `unownedCondition` (`lib/eventStatus.ts`), `isOpenEvent`, `NOW_ISO`, `postureOf` (`services/postureScore.ts`).
- Produces: `interface ReportState { open_total: number; by_tier: Record<'1'|'2'|'3'|'4', number>; by_tier_unassigned: Record<'1'|'2'|'3'|'4', number>; critical_threats: number; most_urgent: number; fixes_past_sla: number; fixes_past_sla_unassigned: number; reviews_past_sla: number; due_7d: number; posture: PostureParts }`; `reportState(db: DB, tenantId: string | undefined): Promise<ReportState>` (one aggregate query plus `postureOf`).

- [ ] **Step 1: Write the failing test** `report state equals the Alerts stats and the Dashboard`: in a seeded world (reuse `events.d1.test.ts` seeding helpers), call `reportState` and the routes `GET /events/stats/summary` and `GET /dashboard/summary` for the same tenant; assert `by_tier`, `by_tier_unassigned`, `fixes_past_sla === sla_breaches_fix`, `fixes_past_sla_unassigned === sla_breaches_fix_unassigned`, `reviews_past_sla === sla_breaches_review`, `critical_threats === overview.urgent_issues`, `most_urgent === (await GET /posture/current).act_now`, `posture.score === posture/current overall_score`.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** with the same filter expressions the routes use (copy the filter conditions, not the route code).
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `feat(reports): report state, the same figures as the Alerts page and Dashboard`

### Task 6: Report lists (act now, top risks, late by owner, due soon, hotspots)

**Files:**
- Create: `workers/src/services/reportLists.ts`
- Create: `workers/src/lib/reportActions.ts` (move `actionText` and the "why" logic out of `services/reportStory.ts`, unchanged in output)
- Test: `workers/src/services/reportLists.d1.test.ts`

**Interfaces:**
- Consumes: `priorityExpr`, `tierExpr`, `dueAtExpr`, `dueStatusExpr`, `ownerExpr`, `storyText(lang)`, `dueLabel` (move with `actionText`).
- Produces:
  - `interface ReportRow { action: string; asset: string; tier: 1|2|3|4; why: string[]; due: string; due_status: string | null; days_late: number | null; handler: string | null }` (`handler` is the owner rule's user's **username**, joined from `users`; never `assets.owner`, never email)
  - `actNowList(db, tenantId, lang, limit = 15): Promise<ReportRow[]>` (tier ≤ 2, Alerts priority order; package alerts grouped as today)
  - `topRisks(db, tenantId, lang, n = 3): Promise<ReportRow[]>` (priority order)
  - `pastSlaByOwner(db, tenantId): Promise<Array<{ handler: string | null; late: number; p1: number; p2: number; p3: number; oldest_days: number }>>` (fixes only, tier ≤ 3; the unassigned row first, then by `late` descending)
  - `longestLate(db, tenantId, lang, n = 10): Promise<ReportRow[]>` (fixes only, longest late first)
  - `dueSoon(db, tenantId, lang, n = 10): Promise<{ count: number; items: ReportRow[] }>` (the Alerts "SLA due in 7 days" view's rule)
  - `hotspots(db, tenantId, n): Promise<Array<{ asset: string; internet_facing: boolean; critical_threats: number; fixes: number; handlers: number; unassigned: number }>>`

- [ ] **Step 1: Write the failing tests**: (a) `act now equals the Alerts P1 and P2 lists, in the same order`: compare `actNowList` assets/order with `GET /events?status=open&tier_max=2&sort=priority`; (b) `late by owner adds up to the fixes past SLA, unassigned first`: sum of `late` equals `reportState.fixes_past_sla`, first row `handler === null`; (c) `handlers are usernames, never the device owner or an email`: seed an asset with `owner: 'Device Owner Name'` and an assignee with an email; assert no row contains `'Device Owner Name'` or `'@'`; (d) `due soon count equals the Alerts due-in-7-days view`: equals `GET /events?status=open&due=7d` total.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement**; `reportStory.ts` imports the moved helpers so its output does not change until Task 9 removes it.
- [ ] **Step 4: Run the new tests and `src/services/reportData.d1.test.ts`, expect PASS**
- [ ] **Step 5: Commit** `feat(reports): act-now, late-by-owner, due-soon and hotspot lists with handler usernames`

### Task 7: Period facts (the closed week or month)

**Files:**
- Create: `workers/src/services/reportPeriodFacts.ts`
- Test: `workers/src/services/reportPeriodFacts.d1.test.ts`

**Interfaces:**
- Consumes: `slaPerformanceBetween` (Task 3), `ageBand`, `pct` (Task 2), `dueAtExpr`, `tierExpr`, `KEV_ALERT`, `DIRECT_INTEL`.
- Produces: `interface PeriodFacts { opened: number; resolved: number; closed_other: number; resolved_on_time: number; on_time_pct: number | null; fell_due: number; met_by_due: number; attainment_pct: number | null; median_fix_hours: number | null; by_priority: Array<{ tier: 1|2|3|4; fell_due: number; met: number; attainment_pct: number | null; median_fix_hours: number | null; late_now: Record<'d0_30'|'d31_90'|'d90p', number> }>; changes: { new_devices: number; new_ports: number; identity_changes: number; new_exploited: number; new_intel: number; mycert_touching: number }; packages: { opened: number; closed: number } }`; `periodFacts(db: DB, tenantId: string | undefined, start: string, end: string): Promise<PeriodFacts>`.
- Rule (design §7.3): `fell_due` = alerts whose due date is in `[start, end)`; `met_by_due` = those resolved on or before their due date; still-open late ones stay in `fell_due`.

- [ ] **Step 1: Write the failing tests**: (a) `attainment counts what fell due, still-open late alerts included`: 3 alerts due in the window (one fixed in time, one fixed late, one still open) give `fell_due 3, met_by_due 1, attainment_pct 33`; (b) `late now by age band`: open fixes 10, 45 and 120 days late give one in each band for their tier; (c) `changes count only the window`: a new device inside and one outside the window give `new_devices 1`; (d) `median time to fix equals the SLA performance window`: equals `slaPerformanceBetween` for the same bounds.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** with one aggregate query for the counts plus `slaPerformanceBetween` for medians.
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `feat(reports): period facts with SLA attainment and late age bands`

### Task 8: SBOM and threat-intel summaries

**Files:**
- Create: `workers/src/services/reportDomains.ts`
- Modify: `workers/src/routes/cti.ts` (move the feed-health builder at line 281 into `reportDomains.ts` as `feedHealth`, the route calls it)
- Test: `workers/src/services/reportDomains.d1.test.ts`

**Interfaces:**
- Produces: `sbomSummary(db, tenantId): Promise<{ exploited: number; overdue: number; vulnerable: number; top_upgrades: Array<{ package: string; fix_to: string | null; computers: number }>; coverage: { checked: number; computers: number } }>`; `threatIntelSummary(db, tenantId): Promise<{ open: number; overdue: number; unassigned: number; feeds: Array<{ source: string; ok: boolean; last_ok_at: string | null }> }>`; `feedHealth(db): Promise<…same feeds array…>`.

- [ ] **Step 1: Write the failing tests**: (a) `SBOM summary equals the SBOM page sums`: `exploited`, `overdue`, `vulnerable` equal the sums of `packages.exploited`, `packages.overdue`, `packages.open` over `GET /sboms/computers`; (b) `threat-intel summary equals /cti/stats`: `open/overdue/unassigned` equal `matches.open/overdue/unassigned`, `feeds` equal `feeds`.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** with the same filters as `routes/sbom.ts` `/computers` work counts and `routes/cti.ts` `/stats` matches.
- [ ] **Step 4: Run the new tests and `src/routes/cti.d1.test.ts src/routes/sbom.d1.test.ts`, expect PASS**
- [ ] **Step 5: Commit** `feat(reports): SBOM and threat-intel summaries, the same as their pages`

### Task 9: Per-type report data

**Files:**
- Modify: `workers/src/services/reportData.ts` (rewrite `buildReportData`)
- Delete: `workers/src/services/reportStory.ts` (its helpers live in `lib/reportActions.ts` since Task 6)
- Modify: `workers/scripts/report-pdf-demo.ts` (log line uses the new fields)
- Test: `workers/src/services/reportData.d1.test.ts` (replace the fixed-seed test; keep the large-tenant D1 limits test)

**Interfaces:**
- Consumes: Tasks 1, 2, 5, 6, 7, 8; `postureHistory`, `computeWeeks`/`weeklyView`, `coverageFindings`, `baselineSummary`, `frameworkMeasures`, `evaluateFramework`.
- Produces: `buildReportData(db, tenantId, reportType: ReportType, kv, lang, now = new Date()): Promise<ReportData>` where
  - common: `report_type, language, generated_at, organisation: string | null, period: ReportPeriod, state: ReportState, verdict: { level: Level }, guide: typeof GUIDE_TARGETS`
  - `executive?: { top_risks: ReportRow[]; decisions: Decision[]; posture_then: number | null; posture_history: Array<{ at: string; score: number }>; opened_30d: number; fixed_30d: number; on_time_pct: number | null; on_time_then: number | null; compliance: Array<{ framework: 'rmit'|'pdpa'|'iso'; attention: number; titles: string[] }> }`
  - `weekly?: { tiles: Record<'p1'|'p2'|'fixes_past_sla'|'new'|'resolved'|'on_time_pct', { now: number | null; then: number | null }>; act_now: ReportRow[]; late_by_owner: …; longest_late: ReportRow[]; due_soon: …; changes: PeriodFacts['changes'] & { opened: number; closed: number }; week_vs_week: Change[] | null; sbom: …; threat_intel: …; reviews_by_kind: Record<string, number> }`
  - `monthly?: { scorecard: Array<{ key: 'posture'|'critical_threats'|'fixes_past_sla'|'sla_attainment'|'on_time'|'median_fix'; now: number | null; then: number | null; guide: number | null }>; trends: { posture_daily: …; weeks: Array<{ week_start: string; opened: number; resolved: number; open_by_tier: … }> }; by_priority: PeriodFacts['by_priority']; hotspots: …; coverage: …; vulnerabilities: …; threat_intel: …; frameworks: { rmit; pdpa; iso }; longest_late: ReportRow[] }`
- Removed from the payload: `event_by_type`, the 72-hour advisory count, `top_assets`, global `cti_summary`, `story`.
- All-organisations Weekly: `week_vs_week: null` (recorded weeks are per organisation).

- [ ] **Step 1: Write the failing tests**: (a) `each type carries only its own part` (`executive` has no `weekly`/`monthly`, and so on); (b) `state figures equal the pages` (reuse Task 5 assertions through the payload); (c) `week vs week uses fixes past SLA and the v2 score`; (d) `all organisations weekly` has `week_vs_week === null`; (e) `manual monthly mid-month` (now = 15 Dec) has `period.month === '2026-11'` and `state` as of now; (f) the large-tenant D1 limits test passes for all three types.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement**; each type runs only the services it needs (`Promise.all`), keeping within the D1 limits test.
- [ ] **Step 4: Run `src/services/reportData.d1.test.ts src/routes/reports.d1.test.ts src/queues/*.test.ts`, expect PASS**; typecheck.
- [ ] **Step 5: Commit** `feat(reports): per-type report data; dead fields removed`

### Task 10: Report routes (organisation choice and listing)

**Files:**
- Modify: `workers/src/routes/reports.ts` (`/data` line 19, `/upload` line 81, `/list` line 121)
- Test: `workers/src/routes/reports.d1.test.ts`

**Interfaces:**
- `/data?type&lang&tenant_id`: superadmin may pass `tenant_id` (empty means all organisations); others always their own; an unknown `type` is refused with 400 (`isReportType`).
- `/upload` form field `tenant_id` (superadmin only) stores the report under that organisation (`r2Key reports/<tenant>/…`, `meta.tenant_id`); without it a superadmin's report is stored under `global` with `tenant_id: null`.
- `/list`: superadmin sees `global` entries too; others never do.

- [ ] **Step 1: Write the failing tests**: (a) superadmin `/data?tenant_id=T` returns T's organisation; (b) superadmin upload with `tenant_id=T` is listed to T's admin; (c) superadmin upload without `tenant_id` is listed to the superadmin only; (d) `/data?type=daily` is 400.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `fix(reports): the superadmin's organisation choice makes and stores that organisation's report`

### Task 11: Report text (English and Malay)

**Files:**
- Modify: `frontend/src/utils/reportText.js`
- Modify: `workers/src/lib/reportText.test.ts`

**Interfaces:**
- Produces in `REPORT_TEXT.en` and `.ms`: `typeNames`, `header.{executive,weekly,monthly}(org, periodText)`, `periodText.{executive,weekly,monthly}(period)`, `situation.{critical,elevated,stable}`, `sentence(state)` (the verdict sentence), `term.<key>` (first-mention explanation per term: `p1, p2, p3, p4, criticalThreats, mostUrgent, sla, slaAttainment, mttr, posture, exposure, onTime, coverage, kev, mycert, threatIntel, internetFacing, sbom, vulnerablePackage, agent, baseline, advisory, rmit, pdpa, iso`), `decision.<DecisionCode>(d)`, `section.*` (titles and one-line lead-ins for every section in design §9), `tile.*`, `col.*`, `guide`, `now`, `unassigned`, `noneOpen` sentences.
- A helper `firstMention(t)` returns a function `term(key)` that yields `"KEV (flaws known to be used by attackers)"` the first time and `"KEV"` after, per report.

- [ ] **Step 1: Write the failing tests**: (a) existing parity tests cover the new keys; (b) `no dot or bar joins words in any report text`: walk every string and every function output (called with sample args) in both languages, assert none contains `'·'` or `' | '`; (c) `first mention explains a term once`: `term('kev')` twice gives the explained form then the bare term.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** (Malay per `docs/i18n/glossary-ms.md`; terms kept as they are).
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `feat(reports): report words for three reports, terms explained on first mention`

### Task 12: Three PDF layouts

**Files:**
- Create: `frontend/src/utils/reportPdfKit.js` (drawing primitives moved from `reportPdf.js`: page frame, header band, situation box, tiles with arrow, table, bullet points, section title with lead-in, line chart, paired bars, footer)
- Create: `frontend/src/utils/reportExecutive.js`, `frontend/src/utils/reportWeekly.js`, `frontend/src/utils/reportMonthly.js`
- Modify: `frontend/src/utils/reportPdf.js` (becomes `buildPdf(data, reportType, lang)` dispatching to the three)
- Test: `workers/src/services/reportPdf.test.ts` (node:test; imports `../../../frontend/src/utils/reportPdf.js` as `queues/consumer.ts` does)

**Interfaces:**
- Consumes: the payload of Task 9, `REPORT_TEXT` of Task 11.
- Produces: `buildPdf(data, reportType, lang): jsPDF` (signature unchanged, so `consumer.ts` and `ReportsPage.jsx` keep working); `createKit(doc, t)` returning the primitives; each builder `build<Type>(kit, data, t)`.
- Layouts: exactly the sections and order of design §9.1, §9.2, §9.3, in the system's terms with first-mention explanations.

- [ ] **Step 1: Write the failing tests** with fixture payloads built in the test file: (a) `each type builds in English and Malay` (no throw, `getNumberOfPages() >= 1`); (b) `executive is at most 2 pages` on a full fixture; (c) `empty organisation`: all lists empty, each type builds, Executive 1 page; (d) `long names and Malay`: 80-character hostnames and package names, Malay, Executive still at most 2 pages; (e) `no device owner or email in the PDF text`: fixture rows carry only usernames, assert the PDF's text output contains neither `'@'` nor a seeded device owner name.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** the kit and the three builders.
- [ ] **Step 4: Run the new test, `src/queues/*.test.ts`, `src/kg/systemGraph.test.ts`, expect PASS**; `npx vite build` in frontend passes.
- [ ] **Step 5: Commit** `feat(reports): three PDF layouts (Executive, Weekly, Monthly)`

### Task 13: Reports page

**Files:**
- Modify: `frontend/src/pages/ReportsPage.jsx`

**Interfaces:**
- The type picker shows under it one sentence per type: who it is for and the period it covers (from Task 11 `typeNames` plus a `typeHelp` key added there).
- Generate sends `tenant_id` (superadmin's picker) to `/reports/data` and in the upload form (Task 10).

- [ ] **Step 1:** Implement the picker sentence and the `tenant_id` pass-through.
- [ ] **Step 2:** Lint (`npx eslint --no-config-lookup -c "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/eslint.config.mjs" src/pages/ReportsPage.jsx src/utils/report*.js`) and `npx vite build`: both clean (the pre-existing `react-hooks/exhaustive-deps` rule-not-found message allowed).
- [ ] **Step 3: Commit** `feat(reports): the Reports page explains each type and makes the chosen organisation's report`

### Task 14: Staging validation

**Files:**
- Create: `C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/report-check.mjs` (not committed)

- [ ] **Step 1:** Full suite in the background (`npm test`), expect all pass; typecheck.
- [ ] **Step 2:** `git fetch` (nothing new on origin/main), deploy staging worker (`npm run deploy:staging`) and frontend (`unset VITE_API_URL VITE_API_BASE_URL VITE_ENV; npm run deploy:staging`).
- [ ] **Step 3:** Run `report-check.mjs` (pattern of `final-check.mjs`): for lh network, jo network and KGTEST-Alpha, each type's `/reports/data` state figures equal `/events/stats/summary`, `/dashboard/summary`, `/posture/current`, `/sboms/computers` sums and `/cti/stats`; act-now count equals the P1 + P2 list; late-by-owner sums equal fixes past SLA. Expect every line OK.
- [ ] **Step 4:** Build each type's PDF for one organisation (EN and BM) with the staging data, open them page by page (Read tool on the PDF), check: sections in design order, no "·", terms explained once, usernames only, Executive at most 2 pages.
- [ ] **Step 5:** Report to the user with the PDFs' paths; wait for approval before any push or prod deploy.
