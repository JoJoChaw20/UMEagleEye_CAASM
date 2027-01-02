# Knowledge Grows With the Data Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every alert and advisory node in the knowledge graph carries its priority (P1-P4, tier, score, due date, reasons), the chat can count, search and explain by priority, and the knowledge base learns the CVE, CWE and ATT&CK ids found in the data within about 10 minutes, with no model call.

**Architecture:** The sync computes priority facts with the pure functions of `lib/alertRank.ts` (the same rules `lib/priority.ts` holds as SQL) and stores them on event and advisory nodes. D1 triggers re-queue open events and advisories when an SLA policy, an asset's exposure or criticality, or an alert changes. The drain's finish batch notes the public ids it saw as `kb_gaps` rows with `source = 'data'`, and one debounced queue message (`kb_learn_data`) learns them from their official pages under the existing learn lock.

**Tech Stack:** TypeScript, Cloudflare Workers, D1 (SQLite), Queues, KV, drizzle-orm 0.36, node:test.

**Spec:** `docs/superpowers/specs/2027-01-02-knowledge-grows-with-data-design.md`

## Global Constraints

- One source of truth: priority comes only from the pure functions in `lib/alertRank.ts` (`tierOf`, `rankScore`, `slaKeyOf`, `dueOf`, `slaPolicy`, plus the new `priorityReasons`). A test asserts extract's tier, score and due equal the SQL `tierExpr`, `rankScoreExpr` and `dueAtExpr` of `lib/priority.ts` for every case `lib/priority.d1.test.ts` already covers.
- The priority inputs are the ones `lib/priority.ts` uses: `assets.is_internet_facing` (not `internet_facing_override`), `COALESCE(assets.criticality_score, 5)`, `COALESCE(events.reopened_at, events.first_seen)` as the clock start, and `tenants.sla_policy`.
- Only public ids (CVE-, CWE-, T-numbers) and official URLs leave the Worker: no host names, IPs or tenant names in `kb_gaps`, in a fetched URL or in a learned entry. Tested in Task 5 and Task 6.
- In Workers, never call `deps.fetch` as a method. Write `const doFetch = deps.fetch` and call `doFetch(...)`.
- D1 lint (`src/db/d1Lint.test.ts`) bans `inArray|notInArray|like|asc|desc(`. Use `inJson` / `json_each` and `descPg`. At most 100 bound parameters a statement. Pass id lists as one JSON parameter.
- No paid model calls in tests. Data gaps always carry their `source_url`, so learning them makes no model call. The data-gap learner gets a `model` that throws.
- Official URLs (exact forms):
  - CVE: `https://nvd.nist.gov/vuln/detail/<id>`
  - CWE: `https://cwe.mitre.org/data/definitions/<n>.html`
  - Technique: `https://attack.mitre.org/techniques/<T####>/` or `https://attack.mitre.org/techniques/<T####>/<###>/`
- Debounce: KV key `kb_learn_data_signal`, TTL 600 s. Queue message `{ type: 'kb_learn_data' }` with `delaySeconds: 600`. Up to 5 data gaps per message (`LEARN_LIMIT`), P1 then P2 then the rest.
- Existing learning rules stay: allowed official hosts, verbatim text, `GUIDANCE_MAX` 900, `unsafeMatches`, `entryProblems`, redirect checks, `REST_DAYS` 28, `REMOVED_DAYS` 90. The weekly run keeps handling question gaps only.
- No change to sync timing (`SIGNAL_TTL` 120, `AGENT_SIGNAL_TTL` 1800) or to the chat's drain budget (`CHAT_DRAIN_REQUESTS` 8). The gap note rides in the drain's existing finish batch, so it costs no extra subrequest.
- Migration number: `0012`. Another plan adds `0011` (`kb_learned.checked_at`). Task 3 starts only when `0011` is on `main`. If it is not there, stop and report.
- Tests: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" <files>`. D1 tests are `*.d1.test.ts`. Type check: `npx tsc --noEmit -p .` in `workers/`: only the 2 known `systemArgs` errors are allowed.
- Commits: never add `docs/plans/` or `docs/presentation/`. End each commit message with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Out of scope, for the owner: applying migration 0012 to staging and prod D1, and deploying.

## Review Focus

1. **An asset with no criticality, a tenant with no SLA policy or a policy with bad values.** Expect the defaults (criticality 5, `SLA_DEFAULTS`), the same as the Alerts page. Test in Task 2.
2. **A closed alert or an inactive advisory.** Expect `priority`, `tier`, `priorityScore` and `why`, with `due: null` (no deadline for closed work). Test in Task 2.
3. **One drain with many package alerts (25 CVEs each, 500 rows).** Expect one gap statement with one JSON parameter, at most `MAX_DATA_IDS` (200) ids, and no D1 parameter error. Test in Task 5.
4. **NVD or MITRE down, rate-limited (403/429) or redirecting off-site.** Expect the gap skipped with `tried_at` set, so it rests 28 days. No follow-up message when nothing was learned. Test in Task 6.
5. **An SLA change in one tenant.** Expect only that tenant's open events and active advisories re-queued. Other tenants and closed alerts stay out of the outbox. Test in Task 3.

---

### Task 1: `priorityReasons` in lib/alertRank.ts

**Files:**
- Modify: `workers/src/lib/alertRank.ts` (after `rankScore`, ~line 164)
- Test: `workers/src/lib/alertRank.test.ts`

**Interfaces:**
- Produces:
  - `export interface TierReason { text: string; tier: Tier }`
  - `export function tierReason(a: Pick<RankInput, 'type' | 'severity' | 'details'>): TierReason`
  - `export function priorityReasons(a: RankInput): string[]`: `tierReason(a).text` first, then one line per score rule that fired, in the order of the table below.

Tier lines (the branch order of `tierOf`; `tier` must equal `tierOf(a)`):

| Rule | text | tier |
|---|---|---|
| cti_match, R12, exploited | `An advisory names this program's installed version and says it is exploited (P2 rule)` | 2 |
| cti_match, R12 | `An advisory names this program's installed version (P3 rule)` | 3 |
| cti_match, watchlist | `A watched program is on this device (P4 rule)` | 4 |
| cti_match, critical/high | `Threat intelligence matched on this device (P1 rule)` | 1 |
| cti_match, other | `Threat intelligence match rated below high (P4 rule)` | 4 |
| KEV (`kev` or `kev_count`) | `CVE is on CISA's Known Exploited list (P2 rule)` | 2 |
| malware, scope version | `An advisory calls this package release malicious (P2 rule)` | 2 |
| os_patch_missing, exploited > 0 | `A missing update fixes an exploited vulnerability (P2 rule)` | 2 |
| cve_detected, AI unlikely | `AI triage: unlikely exploitable on this host (lowered to P4)` | 4 |
| cve_detected, name-only malware | `A malware record matches this package's name only (lowered to P4)` | 4 |
| FIX_TYPES | `A vulnerability or exposure to fix (P3 rule)` | 3 |
| port_opened, risky | `Risky port <port> open (P3 rule)` | 3 |
| else | `A change to review (P4 rule)` | 4 |

Score lines (after the tier line):

| When | text |
|---|---|
| `internetFacing` and the type is not in `SEVERITY_HAS_EXPOSURE` | `Device is internet-facing (+15)` |
| `internetFacing` and the type is in `SEVERITY_HAS_EXPOSURE` | `Device is internet-facing (already in its severity)` |
| `criticality >= 8` | `Asset criticality <n>/10` |
| `details.fix_failed === true` | `A fix check failed before (+15)` |
| package halved (the `noFix` branch of `baseScore`) | `No fixed version yet (score halved)` |
| `aiLikelyFloor(d) > 0` | `AI triage: likely exploitable on this host (score at least <85 or 70>)` |

- [ ] **Step 1: Write the failing tests**

```ts
test('tierReason agrees with tierOf for every tier rule', () => {
  const cases: RankInput[] = [
    alert({ type: 'cti_match', severity: 'critical', details: { match_kind: 'sighting' } }),
    alert({ type: 'cti_match', severity: 'medium', details: { match_kind: 'ioc' } }),
    alert({ type: 'cti_match', severity: 'high', details: { match_kind: 'watchlist' } }),
    alert({ type: 'cti_match', severity: 'high', details: { rule: 'R12', exploited: true } }),
    alert({ type: 'cti_match', severity: 'high', details: { rule: 'R12', exploited: false } }),
    alert({ details: { kev: true } }), alert({ type: 'vulnerable_service', details: { kev_count: 1 } }),
    alert({ details: { malware: true, malware_scope: 'version' } }), alert({ details: { malware: true, malware_scope: 'name' } }),
    alert({ type: 'os_patch_missing', details: { exploited: 2 } }), alert({ type: 'os_patch_missing', details: { exploited: 0 } }),
    alert({ details: { ai_triage: { exploitability: 'unlikely_on_this_host' } } }),
    alert({ type: 'exposure' }), alert({ type: 'security_baseline' }),
    alert({ type: 'port_opened', details: { port: 3389 } }), alert({ type: 'port_opened', details: { port: 8080 } }),
    alert({ type: 'new_device' }), alert({ type: 'config_change', severity: 'critical' }),
  ]
  for (const a of cases) {
    const r = tierReason(a)
    assert.equal(r.tier, tierOf(a), JSON.stringify(a))
    const p = /\((P\d) rule\)$|\(lowered to (P\d)\)$/.exec(r.text)
    assert.equal(p?.[1] ?? p?.[2], `P${tierOf(a)}`, r.text)
    assert.equal(priorityReasons(a)[0], r.text)
  }
})

test('priorityReasons: the spec examples, one line per score rule that fired', () => {
  assert.deepEqual(priorityReasons(alert({ type: 'cti_match', severity: 'critical', details: { match_kind: 'sighting' }, internetFacing: true, criticality: 9 })),
    ['Threat intelligence matched on this device (P1 rule)', 'Device is internet-facing (+15)', 'Asset criticality 9/10'])
  assert.equal(priorityReasons(alert({ details: { kev: true } }))[0], "CVE is on CISA's Known Exploited list (P2 rule)")
  assert.equal(priorityReasons(alert({ details: { ai_triage: { exploitability: 'unlikely_on_this_host' } } }))[0], 'AI triage: unlikely exploitable on this host (lowered to P4)')
  assert.ok(priorityReasons(alert({ type: 'exposure', details: { fix_failed: true } })).includes('A fix check failed before (+15)'))
  assert.equal(priorityReasons(alert({ type: 'port_opened', details: { port: 3389 } }))[0], 'Risky port 3389 open (P3 rule)')
  assert.ok(priorityReasons(alert({ type: 'exposure', internetFacing: true })).includes('Device is internet-facing (already in its severity)'))
  assert.ok(priorityReasons(alert({ compositeRiskScore: 60, details: { shape: 'package', fixable_count: 0 } })).includes('No fixed version yet (score halved)'))
  assert.equal(priorityReasons(alert({ criticality: 7 })).some((l) => l.startsWith('Asset criticality')), false)
})
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" src/lib/alertRank.test.ts`
Expected: FAIL, `tierReason is not a function`.

- [ ] **Step 3: Implement `tierReason` and `priorityReasons` in `workers/src/lib/alertRank.ts`**

`tierReason` follows the branch order of `tierOf` line by line, so the two cannot drift. Reuse the file's private helpers (`isKev`, `isMalware`, `isNameMalware`, `aiUnlikely`, `aiLikelyFloor`, `SEVERITY_HAS_EXPOSURE`). Copy the texts from the tables exactly.

- [ ] **Step 4: Run the tests and check they pass**

Same command. Expected: PASS, all tests in the file.

- [ ] **Step 5: Commit**

```bash
git add workers/src/lib/alertRank.ts workers/src/lib/alertRank.test.ts
git commit -m "feat(priority): priorityReasons gives the rules that set an alert's priority"
```

---

### Task 2: Priority facts, CWE and technique ids on event and advisory nodes

**Files:**
- Create: `workers/src/kg/priorityFacts.ts`
- Modify: `workers/src/kg/extract.ts` (`extractEvent` ~267, `extractAdvisory` ~357)
- Modify: `workers/src/kg/sync.ts` (SOURCES `events` ~94-104, `advisories` ~105-111)
- Modify: `workers/src/db/testing/seed.ts` (`seedEverySource`), only if a new column is NULL in its seed
- Test: `workers/src/kg/extract.test.ts`, `workers/src/kg/sync.d1.test.ts`, `workers/src/lib/priority.d1.test.ts`

**Interfaces:**
- Consumes: `priorityReasons`, `tierOf`, `rankScore`, `slaKeyOf`, `slaPolicy`, `dueOf`, `PRIORITY_LABEL`, `TIER_LABEL` (Task 1 and alertRank.ts); `techniqueIds`, `techniquesFor` (`lib/attack.ts`); `exposureAttackOf` (`lib/exposureAttack.ts`).
- Produces:
  - `export interface PriorityFacts { priority: 'P1' | 'P2' | 'P3' | 'P4'; tier: 'Compromise' | 'Exploited' | 'Fix' | 'Review'; priorityScore: number; due: string | null; why: string[] }`
  - `export function priorityFacts(r: Row, open: boolean): PriorityFacts`. `r` needs `event_type`, `severity`, `details`, `composite_risk_score` (decimal string or null), `internet_facing` (boolean), `criticality_score` (number), `clock_start` (Date), `sla_policy` (object). `due` is `dueOf(clock_start, slaPolicy(sla_policy)[slaKeyOf(...)]).dueAt.toISOString()` when `open`, else `null`.
  - `export function priorityLine(f: PriorityFacts): string`: `Priority P1 (Compromise), score 87.5 of 100, due 2027-01-03T00:00:00.000Z. Why: <why joined by "; ">.` (`due` part left out when null).
  - Event node props gain `priority`, `tier`, `priorityScore`, `due`, `why`, `cwes: string[]` (from `details.cwe_ids`, `/^CWE-\d+$/`, at most 20) and `techniques: string[]` (at most 10). Body gains `priorityLine`, then `Weaknesses: CWE-79, CWE-89.` and `ATT&CK techniques: T1190.` when present.
  - Event techniques are the union of `techniqueIds` over `details.attack_techniques`, `details.attack_technique` and `details.technique_id`; `techniquesFor(i.attack_software, i.attack_techniques)` for each indicator; and the ids of `exposureAttackOf(event_type, details, internet_facing)`.
  - Advisory node props gain `priority`, `tier`, `priorityScore`, `due`, `why` from its alert. `open` is "advisory status in `ACTIVE_ADVISORY`". Body gains `priorityLine`.
  - New columns in the `events` source SQL (events alias `t`, assets `a`):
    `a.is_internet_facing AS internet_facing`, `COALESCE(a.criticality_score, 5) AS criticality_score`, `COALESCE(t.reopened_at, t.first_seen) AS clock_start`, `COALESCE((SELECT tn.sla_policy FROM tenants tn WHERE tn.tenant_id = a.tenant_id), '{}') AS sla_policy`. The indicators `json_object` gains `'attack_software', c.attack_software, 'attack_techniques', json(c.attack_techniques)`.
  - The same four columns in the `advisories` source SQL, read through `e`, plus `e.details`, `e.composite_risk_score`.
  - Decode additions: `internet_facing: 'bool'`, `criticality_score: 'int'`, `clock_start: 'date'`, `sla_policy: 'json'`. For advisories also `details: 'jsonb'`, `composite_risk_score: ['decimal', 2]`.

- [ ] **Step 1: Write the failing tests**

In `extract.test.ts` (row fixture `ev(over)` with the columns above, `clock_start: new Date('2026-12-01T00:00:00Z')`, `sla_policy: {}`):

```ts
test('an alert node carries its priority, score, due date and reasons, as the Alerts page ranks it', () => {
  const n = extractEvent(ev({ event_type: 'cti_match', severity: 'critical', status: 'open', details: { match_kind: 'sighting' }, internet_facing: true, criticality_score: 9 })).nodes[0]!
  assert.deepEqual([n.props.priority, n.props.tier, n.props.due], ['P1', 'Compromise', '2026-12-02T00:00:00.000Z'])
  assert.equal(n.props.priorityScore, rankScore({ type: 'cti_match', severity: 'critical', details: { match_kind: 'sighting' }, compositeRiskScore: null, internetFacing: true, criticality: 9 }))
  assert.deepEqual(n.props.why, ['Threat intelligence matched on this device (P1 rule)', 'Device is internet-facing (+15)', 'Asset criticality 9/10'])
  assert.match(n.body, /Priority P1 \(Compromise\), score [\d.]+ of 100, due 2026-12-02T00:00:00.000Z\. Why: Threat intelligence matched/)
})
test('the tenant SLA policy sets the due date', () => {
  const n = extractEvent(ev({ event_type: 'exposure', severity: 'critical', status: 'open', sla_policy: { critical: 48 } })).nodes[0]!
  assert.equal(n.props.due, '2026-12-03T00:00:00.000Z')
})
test('bad SLA values and a missing criticality fall back to the defaults', () => {
  const n = extractEvent(ev({ event_type: 'exposure', severity: 'critical', status: 'open', sla_policy: { critical: 0, bogus: 5 }, criticality_score: 5 })).nodes[0]!
  assert.equal(n.props.due, new Date(Date.parse('2026-12-01T00:00:00Z') + SLA_DEFAULTS.critical * 3_600_000).toISOString())
})
test('a closed alert keeps its priority but has no due date', () => {
  const n = extractEvent(ev({ status: 'resolved', details: { kev: true } })).nodes[0]!
  assert.deepEqual([n.props.priority, n.props.due], ['P2', null])
})
test('an alert node lists its CWE and ATT&CK technique ids', () => {
  const n = extractEvent(ev({ details: { cwe_ids: ['CWE-79', 'NVD-CWE-Other', 'x'], attack_techniques: ['T1190', 'T9999'] },
    indicators: [{ indicator_id: 'i', indicator_type: 'ip', value: '1.2.3.4', source: 'otx', attack_software: null, attack_techniques: ['T1071'] }] })).nodes[0]!
  assert.deepEqual(n.props.cwes, ['CWE-79'])
  assert.deepEqual([...(n.props.techniques as string[])].sort(), ['T1071', 'T1190'])
})
test('an advisory node carries its alert\'s priority; an inactive advisory has no due date', () => {
  const a = extractAdvisory(adv({ status: 'open', event_type: 'cve_detected', severity: 'high', details: { kev: true } })).nodes[0]!
  assert.deepEqual([a.props.priority, a.props.tier], ['P2', 'Exploited'])
  assert.ok(a.props.due)
  assert.equal(extractAdvisory(adv({ status: 'resolved', details: { kev: true } })).nodes[0]!.props.due, null)
})
```

In `priority.d1.test.ts`, one new test over the existing `CASES`, both tenants (default and custom policy), criticality and exposure:

```ts
test('the graph\'s alert facts equal the SQL tier, score and due for every case', async () => {
  // for each seeded event: read it with SOURCES.events (kgQuery) and extractEvent, and with
  // db.select({ tier: tierExpr, rank: rankScoreExpr, due: dueAtExpr }) joined on assets
  assert.equal(node.props.priority, `P${Number(r.tier)}`, label)
  assert.equal(node.props.priorityScore, Number(r.rank), label)
  assert.equal(node.props.due, r.due, label)
})
```

In `sync.d1.test.ts`, update the indicator key assertion to `['attack_software', 'attack_techniques', 'indicator_id', 'indicator_type', 'malware_family', 'source', 'value']` and add `assert.equal(typeof ev.internet_facing, 'boolean'); assert.ok(ev.clock_start instanceof Date); assert.equal(typeof ev.sla_policy, 'object')`. Add the same three checks for the advisory row.

- [ ] **Step 2: Run the tests and check they fail**

Run: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" src/kg/extract.test.ts src/kg/sync.d1.test.ts src/lib/priority.d1.test.ts`
Expected: FAIL on the missing props and columns.

- [ ] **Step 3: Implement `priorityFacts` and `priorityLine` in `workers/src/kg/priorityFacts.ts`; call them from `extractEvent` and `extractAdvisory`; add the columns to the two SOURCES queries**

`composite_risk_score` goes to `Number(...)` or `null`. `priorityScore` is `rankScore(...)` as is (already rounded to tenths). Keep `extract.ts` pure: no database, no `Date.now()`.

- [ ] **Step 4: Run the tests and check they pass**

Same command, plus `src/kg/extract.coverage.test.ts src/kg/sync.test.ts src/kg/sync.more.test.ts src/kg/sync.jsonb.test.ts src/db/d1Lint.test.ts`. Expected: PASS. If `sync.d1.test.ts` reports a new column as NULL in the seed, set it in `seedEverySource` (for example a `composite_risk_score` on the advisory's alert). Never wrap a nullable score in `COALESCE`.

- [ ] **Step 5: Commit**

```bash
git add workers/src/kg/priorityFacts.ts workers/src/kg/extract.ts workers/src/kg/sync.ts workers/src/kg/extract.test.ts workers/src/kg/sync.d1.test.ts workers/src/lib/priority.d1.test.ts workers/src/db/testing/seed.ts
git commit -m "feat(kg): alert and advisory nodes carry priority, due date and why; CWE and technique ids"
```

---

### Task 3: Migration 0012: data gaps columns and re-queue triggers

**Files:**
- Modify: `workers/src/db/schema.d1.ts` (`kbGaps` ~758)
- Create: `workers/drizzle-d1/0012_knowledge_grows_with_data.sql` (+ `meta/0012_snapshot.json`, `meta/_journal.json` from drizzle-kit)
- Test: `workers/src/kg/priorityRequeue.d1.test.ts`

**Interfaces:**
- Produces:
  - `kb_gaps.source text NOT NULL DEFAULT 'question'` (`'question'` or `'data'`); `kb_gaps.tier integer` (nullable, 1-4, the most urgent tier the id was seen in). Drizzle: `source: text('source').notNull().default('question')`, `tier: integer('tier')`.
  - Trigger `kg_sla_requeue`: `AFTER UPDATE OF sla_policy ON tenants WHEN OLD.sla_policy IS NOT NEW.sla_policy`. It queues that tenant's events with status `open` or `in_progress`, and the advisories of those events with status `open`, `acknowledged` or `in_progress`.
  - Trigger `kg_asset_priority_requeue`: `AFTER UPDATE OF is_internet_facing, criticality_score ON assets` when either value changed. It queues that asset's open events and their active advisories.
  - Trigger `kg_event_advisories_requeue`: `AFTER UPDATE OF status, severity, details, composite_risk_score, reopened_at ON events` when any of them changed. It queues the advisories of `NEW.event_id`.
  - Every insert uses `INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT ... WHERE ...` with the same upsert as `src/db/d1copy/postload.ts` `UPSERT`: `ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL`.

- [ ] **Step 1: Write the failing tests**

```ts
test('an SLA policy change queues that tenant\'s open alerts and active advisories, nothing else', async () => {
  // tenant A: open event eA1 (+ open advisory), resolved event eA2 (+ resolved advisory); tenant B: open event eB1
  // DELETE FROM kg_outbox, then UPDATE tenants SET sla_policy = '{"critical":48}' WHERE tenant_id = A
  assert.deepEqual(outbox(t), [['advisories', advA1], ['events', eA1]])
})
test('the same SLA policy written again queues nothing', async () => { /* UPDATE with an equal value */ assert.deepEqual(outbox(t), []) })
test('an asset becoming internet-facing or changing criticality queues its open alerts; a scan time change does not', async () => {
  // UPDATE assets SET last_scanned = ... -> only ['assets', id] rows (existing triggers), no events row
  // UPDATE assets SET is_internet_facing = 1 -> ['events', e1] present
})
test('an alert change queues its advisories', async () => {
  // UPDATE events SET details = json('{"kev":true}') -> ['advisories', adv] present
})
test('kb_gaps has source (default question) and tier', async () => {
  // INSERT a gap without source -> source 'question', tier NULL
})
```

(`outbox(t)` reads `SELECT table_name, row_pk FROM kg_outbox ORDER BY 1, 2` and leaves out `assets` and `asset_identification` rows.)

- [ ] **Step 2: Run the tests and check they fail**

Run: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" src/kg/priorityRequeue.d1.test.ts`
Expected: FAIL, `no such column: source`, and no events in the outbox.

- [ ] **Step 3: Add the columns to `schema.d1.ts` and generate the migration**

First confirm `drizzle-d1/0011_*.sql` is present. Then run `npx drizzle-kit generate --config drizzle.d1.config.ts --name knowledge_grows_with_data` in `workers/`. It must produce `0012_knowledge_grows_with_data.sql` with the two `ALTER TABLE kb_gaps ADD` lines. Append the three `CREATE TRIGGER IF NOT EXISTS` statements by hand, each after a `--> statement-breakpoint`. The test DB loads every `drizzle-d1/*.sql` (`src/db/testing/sqliteDb.ts`), so no other setup is needed.

- [ ] **Step 4: Run the tests and check they pass**

Same command, plus `src/kg/sync.d1.test.ts src/knowledge/gaps.d1.test.ts src/knowledge/autoLearn.d1.test.ts`. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add workers/src/db/schema.d1.ts workers/drizzle-d1/0012_knowledge_grows_with_data.sql workers/drizzle-d1/meta/0012_snapshot.json workers/drizzle-d1/meta/_journal.json workers/src/kg/priorityRequeue.d1.test.ts
git commit -m "feat(d1): 0012 data gaps source and tier; SLA, exposure and alert changes re-queue priority facts"
```

---

### Task 4: The chat counts, searches and explains by priority

**Files:**
- Modify: `workers/src/kg/overview.ts` (top select ~103-111, `OverviewRows.top`, `PriorityItem`, `buildOverview`, `tiers_explained`)
- Modify: `workers/src/kg/agent.ts` (`STATISTIC_FIELDS` ~449, `search_graph` and `count_nodes` specs ~535-575, `SearchArgs` ~398, `GROUNDED` ~219, export `groundedPrompt` ~245)
- Modify: `workers/src/kg/retrieve.ts` (`SearchGraphOptions` ~45, `searchGraphDetailed` ~111)
- Test: `workers/src/kg/overview.test.ts`, `workers/src/kg/retrieve.d1.test.ts`, `workers/src/kg/agent.test.ts`

**Interfaces:**
- Consumes: `priorityReasons` (Task 1); event and advisory props `priority`, `tier`, `due`, `why` (Task 2).
- Produces:
  - `PriorityItem.why: string[]`. The top select adds `criticality: assets.criticalityScore`, `composite: events.compositeRiskScore` and `rankInternet: assets.isInternetFacing`. `why` is `priorityReasons({ type, severity, details, compositeRiskScore, internetFacing: Boolean(rankInternet), criticality })`. `OVERVIEW_SUBREQUESTS` stays 6.
  - `tiers_explained` gains the sentence: ` why lists the rules that set each item's priority.`
  - `STATISTIC_FIELDS` gains `'priority'` and `'tier'`.
  - The `count_nodes` `where` description gains, for event and advisory: `priority (P1, P2, P3 or P4), tier (Compromise, Exploited, Fix, Review)`.
  - `search_graph` gains an optional `priority` parameter (`enum ['P1','P2','P3','P4']`). `SearchArgs` gains `priority: z.enum(['P1','P2','P3','P4']).optional()`. `SearchGraphOptions.priority?: 'P1' | 'P2' | 'P3' | 'P4'` adds `AND json_extract(n.props, '$.priority') = ?<n>` to the keyword query and to the semantic re-check query.
  - `export const PRIORITY_RULE = 'For why an alert or advisory has its priority, or what to do first, use its priority, tier, due and why facts (from its record or from top_priorities) and tiers_explained, and cite the record. An item is overdue when its due date is before today\'s date.'` It is appended to `GROUNDED`.
  - `export function groundedPrompt(...)`, exported unchanged for the test.

- [ ] **Step 1: Write the failing tests**

```ts
// overview.test.ts
test('top_priorities carry why, the lines priorityReasons gives', () => {
  const o = buildOverview({ ...rows, top: [{ ...topRow, type: 'cti_match', severity: 'critical', details: { match_kind: 'sighting' }, rankInternet: true, criticality: 9, composite: null }] }, { tenantId: 't', detail: true })
  assert.deepEqual(o.top_priorities![0]!.why, ['Threat intelligence matched on this device (P1 rule)', 'Device is internet-facing (+15)', 'Asset criticality 9/10'])
  assert.match(o.tiers_explained, /why lists the rules/)
})
// retrieve.d1.test.ts (kg_nodes seeded with event props priority P1/P2, open true)
test('count_nodes counts open events by priority', async () => {
  const r = await countNodes(q, access, { type: 'event', where: { open: true, priority: 'P1' } })
  assert.equal((r as CountResult).total, 2)
})
test('search_graph with priority P1 returns only P1 events', async () => {
  const r = await searchGraph(q, env, access, 'alert', { types: ['event'], priority: 'P1', mode: 'keyword' })
  assert.ok(r.length > 0 && r.every((n) => n.props.priority === 'P1'))
})
// agent.test.ts
test('the Platform Superadmin may count by priority and tier', () => {
  assert.equal(statisticRefusal({ priority: 'P1' }, 'tier'), null)
})
test('the grounded prompt says to explain a priority from why and tiers_explained', () => {
  assert.ok(groundedPrompt('fix', access, false, false).includes(PRIORITY_RULE))
})
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" src/kg/overview.test.ts src/kg/retrieve.d1.test.ts src/kg/agent.test.ts`
Expected: FAIL, `why` undefined, `priority` not applied, `PRIORITY_RULE` not exported.

- [ ] **Step 3: Implement the changes listed in Interfaces**

The overview's `why` uses `assets.isInternetFacing`, like `priorityExpr`. The `internet_facing` the item shows stays the `COALESCE` with the override.

- [ ] **Step 4: Run the tests and check they pass**

Same command, plus every `src/kg/agent.*.test.ts` and `src/kg/chatRun*.test.ts` (prompt-length and tool-schema tests). Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add workers/src/kg/overview.ts workers/src/kg/agent.ts workers/src/kg/retrieve.ts workers/src/kg/overview.test.ts workers/src/kg/retrieve.d1.test.ts workers/src/kg/agent.test.ts
git commit -m "feat(chat): count, search and explain alerts by priority; top priorities say why"
```

---

### Task 5: The sync notes data gaps and signals learning

**Files:**
- Create: `workers/src/knowledge/dataGaps.ts`
- Modify: `workers/src/kg/sync.ts` (`DrainResult` ~189, `drainOutbox` finish batch ~374-393, `runKgSync` ~433)
- Modify: `workers/src/knowledge/research.ts` (export `techniqueUrl` ~85)
- Modify: `workers/src/routes/knowledge.ts` (gap list ~27: add `WHERE source = 'question'`), only if the file still lists gaps after the no-review plan
- Test: `workers/src/knowledge/dataGaps.test.ts`, `workers/src/knowledge/dataGaps.d1.test.ts`

**Interfaces:**
- Consumes: event node props `cves`, `cwes`, `techniques`, `priority` (Task 2); `kb_gaps.source`, `kb_gaps.tier` (Task 3); `KNOWLEDGE` (`kg/knowledge.ts`); `Stmt` (`kg/store.ts`).
- Produces (in `dataGaps.ts`):
  - `export type DataIdKind = 'cve' | 'cwe' | 'technique'`
  - `export interface DataIdRef { id: string; kind: DataIdKind; tier: Tier; url: string; name: 'NVD' | 'MITRE CWE' | 'MITRE ATT&CK' }`
  - `export const MAX_DATA_IDS = 200`, `export const KB_LEARN_DATA_KEY = 'kb_learn_data_signal'`, `export const KB_LEARN_DATA_DELAY = 600`
  - `export function officialUrl(id: string): { kind: DataIdKind; url: string; name: DataIdRef['name'] } | null`. It checks strictly (`/^CVE-\d{4}-\d{4,}$/`, `/^CWE-\d{1,5}$/`, `/^T\d{4}(\.\d{3})?$/`). Anything else gives null.
  - `export function curatedCovers(id: string, entries: readonly KbEntry[] = KNOWLEDGE): boolean`: true when an entry's tags include `id.toLowerCase()` or its `source.url` equals `officialUrl(id).url`.
  - `export function dataIdsOf(nodes: KgNode[]): DataIdRef[]`. It reads `type === 'event'` nodes only and their `cves`/`cwes`/`techniques`. Tier comes from `priority` (missing means 4). It keeps the lowest tier per id, drops curated ids, sorts by tier then id, and returns at most `MAX_DATA_IDS`.
  - `export function dataGapStatement(refs: DataIdRef[]): Stmt | null`: one statement, one JSON parameter.
    `INSERT INTO kb_gaps (phrase, count, first_seen, last_seen, source_url, source_name, source, tier) SELECT <id>, 1, now, now, <url>, <name>, 'data', <tier> FROM json_each(?1) j WHERE NOT EXISTS (SELECT 1 FROM kb_drafts d WHERE d.phrase = <id> AND d.status IN ('open','approved')) AND NOT EXISTS (SELECT 1 FROM kb_learned l WHERE l.source_url = <url>) ON CONFLICT (phrase) DO UPDATE SET last_seen = excluded.last_seen, tier = min(COALESCE(kb_gaps.tier, 4), excluded.tier)`. The `source` and `count` of an existing row are never changed, so a question gap stays a question gap.
  - `export async function signalKbLearnData(env: Env): Promise<void>`. When KV holds `KB_LEARN_DATA_KEY`, it returns. Otherwise it puts the key with TTL 600 and sends `{ type: 'kb_learn_data' }` with `{ delaySeconds: 600 }`. `signalKbLearnDataSafe` is the same call with any failure logged, never thrown.
  - `DrainResult.dataIds: number`: how many refs the finish batch noted. `drainOutbox` builds `dataGapStatement(dataIdsOf(deltas' nodes))` and puts it in `finish` before the count `SELECT`, so the chat's tenant drain notes too, with no extra request. `runKgSync` calls `signalKbLearnDataSafe(env)` when `r.dataIds > 0`. The chat drain sends no signal; the next queue sync or the weekly run picks up its gaps.

- [ ] **Step 1: Write the failing tests**

```ts
// dataGaps.test.ts (pure)
test('officialUrl gives the official page for each id kind and nothing else', () => {
  assert.equal(officialUrl('CVE-2024-3094')?.url, 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094')
  assert.equal(officialUrl('CWE-79')?.url, 'https://cwe.mitre.org/data/definitions/79.html')
  assert.equal(officialUrl('T1021.001')?.url, 'https://attack.mitre.org/techniques/T1021/001/')
  assert.equal(officialUrl('T1190')?.url, 'https://attack.mitre.org/techniques/T1190/')
  for (const bad of ['web01.corp.local', '10.1.2.3', 'CVE-2024-3094 x', 'NVD-CWE-Other', 'cwe-79']) assert.equal(officialUrl(bad), null)
})
test('curatedCovers: by tag or by the official link', () => {
  assert.equal(curatedCovers('CWE-79'), true)          // tag cwe-79
  assert.equal(curatedCovers('T1021.001'), true)       // source url
  assert.equal(curatedCovers('CVE-2021-44228'), true)  // tag cve-2021-44228
  assert.equal(curatedCovers('CWE-1333'), false)
})
test('dataIdsOf: event ids only, the most urgent tier per id, P1 first, curated ids left out, capped', () => {
  const r = dataIdsOf([evNode('P3', { cves: ['CVE-2024-3094'] }), evNode('P1', { cves: ['CVE-2024-3094'], cwes: ['CWE-1333', 'CWE-79'] }),
    { ...evNode('P1', { cves: ['CVE-2023-1111'] }), type: 'advisory' }])
  assert.deepEqual(r.map((x) => [x.id, x.tier]), [['CVE-2024-3094', 1], ['CWE-1333', 1]])
  assert.equal(dataIdsOf(Array.from({ length: 500 }, (_, i) => evNode('P3', { cves: [`CVE-2024-${10000 + i}`] }))).length, MAX_DATA_IDS)
})

// dataGaps.d1.test.ts
test('a drain notes the ids of its alerts as data gaps with official links and no company data', async () => {
  // tenant named 'Acme Sdn Bhd', asset hostname 'web01.corp.local', ip '10.1.2.3'; a cve_detected event with
  // top_cves [CVE-2024-3094], cwe_ids [CWE-1333], kev true; drainOutbox(q, env)
  const gaps = raw(t, 'SELECT phrase, source, tier, source_url, source_name FROM kb_gaps ORDER BY phrase')
  assert.deepEqual(gaps.map((g) => [g.phrase, g.source, g.tier]), [['CVE-2024-3094', 'data', 2], ['CWE-1333', 'data', 2]])
  const all = JSON.stringify(raw(t, 'SELECT * FROM kb_gaps'))
  for (const secret of ['web01', '10.1.2.3', 'Acme', tenantId]) assert.ok(!all.includes(secret), secret)
})
test('ids with an approved draft or a learned entry with that link are not noted', async () => { /* seed kb_drafts approved 'CVE-2024-3094', kb_learned source_url CWE-1333 page */ })
test('a question gap with the same phrase keeps source question', async () => { /* noteGap first, then drain */ })
test('a later P4 sighting keeps tier 1', async () => {})
test('a tenant-scoped (chat) drain notes too and sends no queue message', async () => {})
test('500 package alerts in one drain note at most 200 ids in one statement', async () => {
  // guardD1 in the test DB fails any statement over 100 parameters
})
test('runKgSync sends one kb_learn_data message per 600 s window', async () => {
  // queue override recording (body, opts); two runKgSync calls with new ids each
  assert.deepEqual(sent.filter((s) => s.body.type === 'kb_learn_data'), [{ body: { type: 'kb_learn_data' }, opts: { delaySeconds: 600 } }])
})
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" src/knowledge/dataGaps.test.ts src/knowledge/dataGaps.d1.test.ts`
Expected: FAIL, the module `./dataGaps` is not found.

- [ ] **Step 3: Implement `dataGaps.ts` and wire it into `drainOutbox` and `runKgSync`**

In the JSON parameter, each element is `{ id, url, name, tier }`. Read the fields with `json_extract(j.value, '$.id')` and so on. Reuse `techniqueUrl` from `research.ts` inside `officialUrl`.

- [ ] **Step 4: Run the tests and check they pass**

Same command, plus `src/kg/sync.d1.test.ts src/kg/sync.test.ts src/kg/drain.test.ts src/kg/subrequests.test.ts src/knowledge/gaps.d1.test.ts src/db/d1Lint.test.ts`. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add workers/src/knowledge/dataGaps.ts workers/src/knowledge/dataGaps.test.ts workers/src/knowledge/dataGaps.d1.test.ts workers/src/kg/sync.ts workers/src/knowledge/research.ts workers/src/routes/knowledge.ts
git commit -m "feat(knowledge): the sync notes CVE, CWE and ATT&CK ids from alerts as data gaps, P1 first"
```

---

### Task 6: Learning data gaps from their official pages, from the queue

**Files:**
- Modify: `workers/src/knowledge/autoLearn.ts` (`LearnDeps` ~29, `readPage` ~135 export, `learnOne` ~159, `learnFromGaps` ~197)
- Modify: `workers/src/knowledge/dataGaps.ts` (learner and queue handler)
- Modify: `workers/src/queues/consumer.ts` (`Job` union ~71, dispatch ~209)
- Modify: `workers/src/cron/triggers.ts:51` (pass `{ source: 'question' }` explicitly)
- Test: `workers/src/knowledge/dataGaps.test.ts`, `workers/src/knowledge/dataGaps.d1.test.ts`, `workers/src/queues/consumer.d1.test.ts`

**Interfaces:**
- Consumes: `DataIdKind`, `officialUrl`, `KB_LEARN_DATA_DELAY` (Task 5); `kb_gaps.source`, `kb_gaps.tier` (Task 3).
- Produces:
  - `LearnDeps.nvdKey?: string`.
  - `export async function readPage(start: URL, deps: LearnDeps)` (unchanged, now exported).
  - `learnFromGaps(db: DB, deps: LearnDeps, limit = LEARN_LIMIT, opts: { source?: 'question' | 'data' } = {}): Promise<LearnRun>`. The query adds `AND g.source = <opts.source ?? 'question'>`. For `'data'` it orders by `COALESCE(g.tier, 4), g.count DESC, g.last_seen DESC`. The gap row now also carries `source` to `learnOne`, which sends a data gap to `learnDataGap`.
  - `export function officialExcerpt(kind: 'cwe' | 'technique', html: string): string | null`, pure:
    - `cwe`: the text from `<div id="Description">` up to the next `<div id="`, flattened the way `autoLearn.ts` `flat` does, with the leading heading word `Description` removed.
    - `technique`: the `<p>` paragraphs inside `<div class="description-body">`, up to its first `</div>`, joined with `\n\n`.
    - Either way the text is cut to `GUIDANCE_MAX` at a sentence end, marked ` …`. It gives null when empty or under 60 characters.
  - `export function nvdDescription(body: unknown, id: string): string | null`, pure: the `lang === 'en'` `descriptions[].value` of the vulnerability whose `cve.id === id`, cut the same way.
  - `export async function learnDataGap(db: DB, deps: LearnDeps, gap: { phrase: string; source_url: string }): Promise<string | null>`. It returns why it skipped, or null when learned.
    - CVE: fetch `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<id>` with `redirect: 'manual'` and the header `apiKey: deps.nvdKey` when set. Only status 200 counts. The cited source stays the NVD detail page.
    - CWE and technique: `readPage(new URL(gap.source_url), deps)`, then `officialExcerpt`.
    - Then `unsafeMatches`, then `entryProblems` on `{ id: 'kl-1', title, tags: [id.toLowerCase(), kind === 'technique' ? 'attack' : kind], guidance, source: { name, url }, reviewed }`. `title` is `<id>: <name>` (`cweList`/`techniqueName`), or `<id>` for a CVE, clipped to 120.
    - The save uses the same two-statement `kb_drafts` + `kb_learned` batch as `learnOne`. Move that batch into `saveLearned(db, phrase, entry)` and call it from both.
  - `export async function handleKbLearnData(env: Env, db: DB, fetchFn: typeof fetch = fetch): Promise<LearnRun | null>`:
    - It runs `withLearnLock(env.KV_CACHE, () => learnFromGaps(db, { fetch: fetchFn, nvdKey: env.NVD_API_KEY, model: NO_MODEL }, LEARN_LIMIT, { source: 'data' }))`. `NO_MODEL` throws `'data gaps need no model'`.
    - A held lock (null): it sends `{ type: 'kb_learn_data' }` with `delaySeconds: KB_LEARN_DATA_DELAY`.
    - `learned + skipped.length === LEARN_LIMIT` and `learned > 0`: it sends one follow-up with `delaySeconds: 60`.
    - Otherwise it sends nothing.
  - `consumer.ts`: `interface KbLearnDataJob { type: 'kb_learn_data' }` joins the `Job` union, and the branch `else if (job.type === 'kb_learn_data') { await handleKbLearnData(env, db); message.ack() }`. It never sets `wrote` (no graph table changes).

- [ ] **Step 1: Write the failing tests**

Fixtures: short HTML cut from the live pages (markers checked on 2 Jan 2027): CWE-79 `<div id="Description"><div class="heading" id="79_Description">…Description</div><div … class="expandblock"><div class="detail"><div class="indent">…<td>The product does not neutralize…</td>…</div></div></div><div id="Extended_Description">`; T1021.001 `<div class="description-body"><p>Adversaries may use <a href="/techniques/T1078">Valid Accounts</a> to log into a computer using the Remote Desktop Protocol (RDP). The adversary may then perform actions as the logged-on user.</p></div>`; an NVD API body `{ vulnerabilities: [{ cve: { id: 'CVE-2024-3094', descriptions: [{ lang: 'en', value: 'Malicious code was discovered in the upstream tarballs of xz…' }] } }] }`.

```ts
// dataGaps.test.ts
test('officialExcerpt takes the CWE description and the technique description, word for word', () => {
  assert.match(officialExcerpt('cwe', CWE_HTML)!, /^The product does not neutralize/)
  assert.doesNotMatch(officialExcerpt('cwe', CWE_HTML)!, /Extended/)
  assert.equal(officialExcerpt('technique', ATT_HTML), 'Adversaries may use Valid Accounts to log into a computer using the Remote Desktop Protocol (RDP). The adversary may then perform actions as the logged-on user.')
  assert.equal(officialExcerpt('technique', '<html><body>app</body></html>'), null)
})
test('nvdDescription takes the English description of that CVE only', () => {
  assert.match(nvdDescription(NVD_BODY, 'CVE-2024-3094')!, /^Malicious code was discovered/)
  assert.equal(nvdDescription(NVD_BODY, 'CVE-2024-0001'), null)
})

// dataGaps.d1.test.ts (deps from autoLearn.d1.test.ts's pattern: fetch throws when called as a method; model records)
test('data gaps are learned P1 first, at most 5, with no model call; only official URLs are fetched', async () => {
  // 7 data gaps (tiers 3,1,2,...) + 1 question gap; pages for all
  const r = await learnFromGaps(t.db, d, LEARN_LIMIT, { source: 'data' })
  assert.equal(r.learned, 5)
  assert.deepEqual(asked, [])
  assert.ok(fetched.every((u) => /^https:\/\/(services\.nvd\.nist\.gov\/rest\/json\/cves\/2\.0\?cveId=CVE-\d{4}-\d{4,}|cwe\.mitre\.org\/data\/definitions\/\d+\.html|attack\.mitre\.org\/techniques\/T\d{4}(\/\d{3})?\/)$/.test(u)), fetched.join())
  // first fetched ids are the tier-1 ones; the question gap is untouched
})
test('a CVE gap reads the NVD API and cites the NVD detail page', async () => {
  // entry: source_url 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', tags ['cve-2024-3094', 'cve'], guidance = the NVD text
})
test('learnFromGaps without a source learns question gaps only', async () => {})
test('NVD down (503), rate-limited (403) or a redirect off the allowed sites: skipped, rests 28 days', async () => {
  // tried_at set, tries 1; a second run the same day picks none of them
})
test('handleKbLearnData respects the learn lock: a held lock learns nothing and re-sends after 600 s', async () => {
  // KV put LEARN_LOCK first
  assert.deepEqual(sent, [{ body: { type: 'kb_learn_data' }, opts: { delaySeconds: 600 } }])
})
test('handleKbLearnData sends a follow-up after 60 s only when it learned a full batch', async () => {})

// consumer.d1.test.ts
test('a kb_learn_data message is handled and acknowledged, with no graph sync signal', async () => {
  // no data gaps: globalThis.fetch is never called; m.acked === 1; no kg_sync in ADVISORY_QUEUE.sent
})
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" src/knowledge/dataGaps.test.ts src/knowledge/dataGaps.d1.test.ts src/queues/consumer.d1.test.ts`
Expected: FAIL, `officialExcerpt` and `handleKbLearnData` are not exported.

- [ ] **Step 3: Implement the learner, the handler and the consumer branch as listed in Interfaces**

`learnOne` keeps its question path unchanged. In `learnDataGap`, write `const doFetch = deps.fetch` before the NVD call.

- [ ] **Step 4: Run the tests and check they pass**

Same command, plus `src/knowledge/autoLearn.d1.test.ts src/knowledge/research.test.ts src/knowledge/research.d1.test.ts src/db/d1Lint.test.ts`. Then run `npx tsc --noEmit -p .` in `workers/`. Expected: tests PASS, and tsc shows only the 2 known `systemArgs` errors.

- [ ] **Step 5: Commit**

```bash
git add workers/src/knowledge/autoLearn.ts workers/src/knowledge/dataGaps.ts workers/src/knowledge/dataGaps.test.ts workers/src/knowledge/dataGaps.d1.test.ts workers/src/queues/consumer.ts workers/src/queues/consumer.d1.test.ts workers/src/cron/triggers.ts
git commit -m "feat(knowledge): learn data gaps from NVD, CWE and ATT&CK pages within 10 minutes, no model call"
```

---

## Notes where the code differs from the spec

1. `kb_gaps` has no `tenant_id` and no `source` column (`drizzle-d1/0009`, `0010`). Task 3 adds `source` and `tier`. No tenant column is added: a data gap holds no tenant at all.
2. `https://nvd.nist.gov/vuln/detail/<id>` is now a JavaScript app. Its HTML (checked 2 Jan 2027) has no description, so page learning cannot read it. Task 6 reads the NVD API for the text and still cites the detail page. The same problem already affects question gaps that `research.ts` links to an NVD detail page: they always fail with "the page does not cover the words of the question".
3. `learnOne` picks paragraphs by the words of the phrase. For an id ("cve 2024 3094") that picks the wrong text or none. CWE and ATT&CK pages also have no `<main>`. Task 6 adds a per-kind section excerpt.
4. The spec says the tier changes only when the alert's details change. But `priorityScore` and `due` also depend on the asset's `is_internet_facing` and `criticality_score`. Advisory nodes copy their alert's facts, but the advisory trigger watches only the `advisories` table. Task 3 adds triggers for both.
5. After a drain, `kg_outbox` usually holds no rows for open events. So "one UPDATE touching `kg_outbox` rows" would change nothing. Task 3 uses an `INSERT … ON CONFLICT` trigger on `tenants.sla_policy` instead of code in `routes/tenants.ts`, so every writer of the policy is covered.
6. `lib/priority.ts` uses `assets.is_internet_facing` and ignores `internet_facing_override`. The asset node and the overview's `internet_facing` use the override. Priority facts follow `priority.ts` so they match the Alerts page.
7. `search_graph` has no property filter today. Task 4 adds an optional `priority` parameter.
8. Alert rows name CWE ids only in SBOM package alerts (`details.cwe_ids`). ATT&CK ids are in threat-intel details, on the matched indicator rows (`cti_indicators.attack_techniques`), and in the exposure mapping (`lib/exposureAttack.ts`). The sync did not read the indicator's techniques before Task 2.
9. RBAC (2027-01-02-chatbot-rbac-scope-design.md): the priority facts sit on event and advisory nodes, and `top_priorities` is in the overview. The RBAC plan's per-type checks (alert.view, advisory.view) cover them. This plan adds no access code.
