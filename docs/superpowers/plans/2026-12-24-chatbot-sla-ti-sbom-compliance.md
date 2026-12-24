# Chatbot SLA, Threat Intel, SBOM and Compliance Answers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The chat answers SLA performance, MyCERT, licence, feed-freshness and single-alert questions from live data, and "what is / how does UMEagleEye" questions from new guidance and product-help entries.

**Architecture:** Four new `get_section` sections (`sla_performance`, `mycert`, `licences`, `alert_facts`) and a `feeds` field on `threat_feed`, read at question time in `kg/sections.ts`, reusing the pages' service queries. `get_section` reserves the asked section's own subrequest cost. Guidance goes in `data/securityKb.json`; product behaviour in a new `data/productHelp.json`, returned by `search_knowledge` in its own `product` array. No graph sync, migration or trigger change.

**Tech Stack:** TypeScript, Cloudflare Workers (Hono), drizzle-orm/d1, node:test + node:assert/strict.

**Spec:** `docs/superpowers/specs/2026-12-24-chatbot-sla-ti-sbom-compliance-design.md`

## Global Constraints

- No edit to `kg/extract.ts`, `kg/sync.ts`, `kg/retrieve.ts`, `kg/retrieve.reliability.test.ts`; no D1 migration, no outbox trigger, no re-sync.
- No change to what any existing route returns (`GET /cti/mycert`, `GET /events/sla-performance*`, `GET /cti/stats`, SBOM routes).
- Tenant from the signed-in user (`intelTenant`), never from the model. Permissions: `sla_performance` `alert.view`; `mycert` `cti.view`; `licences` `sbom.view`; `alert_facts` `alert.view`; `threat_feed` stays `cti.view`.
- Platform Superadmin with no picked company: `sla_performance`, `licences`, `alert_facts` → `{ error: 'Pick an organisation to see this.' }`; `mycert` → `{ summary }` only.
- Every new query is an aggregate over the company's own rows or has a LIMIT; section results list at most 10 rows (licences 20).
- KB entries: id `kb-NNN` from `kb-233`; guidance ≤ 900 chars (`GUIDANCE_MAX`); lowercase tags; `source.url` https on `ALLOWED_SOURCE_HOSTS`; `reviewed` the build date.
- Product-help entries: id `ph-NNN` from `ph-001`; `{ id, title, tags, guidance, where }`; guidance ≤ 900 chars; text states what the code does today.
- Product-help hits come back as `source: 'UMEagleEye (how this product works)'`, never with an outside URL.
- Never stage: `docs/plans/*`, `docs/presentation/`, `log.txt`, `workers/tmp/`, `tmp/`, `*.stackdump`. Stage by name.
- Test one file (run from `workers/`): `node C:/Users/HP/AppData/Local/Temp/claude/s/175592951032/scratchpad/run-one.mjs C:/FYP/UMEagleEye_CAASM-1/workers <src/...test.ts ...>`. Full: `cd workers && npx tsc --noEmit && npm test`.
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A tenant user asks about another company's alert id in `alert_facts` → "Alert not found", same as an unknown id (no existence leak).
2. A role without the section's permission (e.g. `tenant_user` without `sbom.view` asking about licences) → the role error, no rows.
3. A question that is about fix-time targets ("how fast must we fix critical") still goes to `alert_rules`, not `sla_performance`; "what is copyleft" still goes to `search_knowledge`, not `licences`.
4. `dependencies.licenses` holding objects (`[{license:{id:'MIT'}}]`), plain strings, `null` or `[]` → classified without throwing; null/empty counts as `unknown`.
5. Budget near exhaustion: `get_section sla_performance` when fewer than 10 subrequests remain → "No more lookups fit", while `alert_rules` (cost 3) still runs.

---

### Task 1: Per-section cost, value passing, and `sla_performance`

**Files:**
- Modify: `workers/src/kg/sectionNames.ts:6` (add `'sla_performance'`)
- Modify: `workers/src/kg/sections.ts:27-33,84-158`
- Modify: `workers/src/kg/agent.ts:619-640` (get_section spec), `:797-811` (handleToolCall), `:1003-1016` (routing), `:1516`, `:1596`
- Modify: `workers/src/mcp/knowledge.ts:14-24` (description)
- Test: `workers/src/kg/sections.test.ts`, `workers/src/kg/agent.sections.test.ts`, `workers/src/kg/chatData.d1.test.ts`, `workers/src/mcp/knowledge.enums.test.ts`

**Interfaces:**
- Produces: `SECTION_COSTS: Record<SectionName, number>` and `sectionCost(section: string): number` (unknown name → `SECTION_SUBREQUESTS`) in `kg/sections.ts`; `SECTION_SUBREQUESTS` stays exported (3) as the default. Tool spec field `costOf?: (rawArgs: string) => number` in `kg/agent.ts`, used by `handleToolCall` in place of `cost` when present (both for `fits` and for the live `take` loop). `sectionsRunner` passes `value` to every section's loader (it already trims to 300 chars; platform users still get `undefined`). `asksSlaPerformance(question: string): boolean` exported from `kg/agent.ts`.
- Costs: `alert_rules` 1, `report_history` 1, `integrations` 1, `threat_feed` 4, `public_addresses` 2, `sla_performance` 10 (later tasks add `mycert` 1, `licences` 2, `alert_facts` 2).

- [ ] **Step 1: Write the failing tests**

`sections.test.ts`:
```ts
test('sla_performance: summary plus the first 10 of the asked list, alert.view, 30 days by default', async () => {
  const seen: unknown[] = []
  const loaders = { ...stubLoaders(), sla_performance: async (t: string | undefined, v?: string) => { seen.push([t, v]); return { days: 30 } } }
  const run = sectionsRunner(env, analyst /* tenant_user with alert.view */, null, loaders)
  assert.deepEqual(await run('sla_performance', { value: 'no_response' }), { days: 30 })
  assert.deepEqual(seen, [[T, 'no_response']])
  assert.match(String((await sectionsRunner(env, noAlertView, null, loaders)('sla_performance', {}) as any).error), /cannot see/)
  assert.equal((await sectionsRunner(env, platform, null, loaders)('sla_performance', {}) as any).error, 'Pick an organisation to see this.')
})
test('sectionCost: per section, default for unknown', () => {
  assert.equal(sectionCost('sla_performance'), 10); assert.equal(sectionCost('alert_rules'), 1)
  assert.equal(sectionCost('nope'), SECTION_SUBREQUESTS)
})
```
`agent.sections.test.ts`:
```ts
test('asksSlaPerformance: MTTR / breached / met SLA yes; fix-time targets no', () => {
  for (const q of ['What is our MTTR for P1?', 'Which alerts breached SLA?', 'How many alerts missed the SLA this month?', 'SLA performance last 90 days', 'What % met the response SLA?'])
    assert.ok(asksSlaPerformance(q), q)
  for (const q of ['How fast must we fix critical?', 'What is our SLA for KEV?', 'What is an SLA?']) assert.ok(!asksSlaPerformance(q), q)
})
test('get_section sla_performance: reserves 10, refused when fewer fit, alert_rules still runs', async () => { /* drive runGraphAgent with a ctx whose budget leaves 5: expect the sla_performance result error /No more lookups fit/ and a following alert_rules call ok */ })
```
`chatData.d1.test.ts`: the D1 loader on seeded data returns `{ days: 30, totals, by_priority, weekly, list: { kind: 'breached', total, items } }` with `items.length <= 10`, and counts its own queries `<= sectionCost('sla_performance')`; change the `threat_feed` count assertion at `:393` to `<= sectionCost('threat_feed')`.
`knowledge.enums.test.ts`: `SECTION_NAMES` includes `sla_performance`.

- [ ] **Step 2: Run them, expect FAIL** (`sectionCost` not exported, `sla_performance` not a section, `asksSlaPerformance` missing).

- [ ] **Step 3: Implement**

- `sla_performance(tenantId, value)` loader: `days = /^90d?$/.test(value ?? '') ? 90 : 30`; `kind = SLA_LISTS includes value ? value : 'breached'`; `{ ...(await slaPerformance(db, tenantId, days)), list: { kind, total, items } }` from `slaAlertList(db, tenantId, kind, 1, 10)` (items: event_id, event_type, severity, tier, hostname, due_at, ack_due_at).
- `PERMISSION` gains `sla_performance: 'alert.view'`; the platform "Pick an organisation" guard covers it.
- `get_section` spec: `costOf: raw => sectionCost(safeSectionOf(raw))` where `safeSectionOf` reads `section` from the JSON args or returns ''; `cost` stays `SECTION_SUBREQUESTS` for any caller that reads it. Description adds: `"sla_performance": how we performed against the SLA: MTTA and MTTR per priority P1-P4, % met, and the list of alerts that breached (value "breached"), got no response in time ("no_response") or are at risk ("at_risk"); value "90d" for 90 days.`
- `asksSlaPerformance`: `\bmtt[ar]\b|\bmean time to (acknowledge|respond|resolve|fix)|\b(breach(ed)?|miss(ed)?|met|meet|within)\b.{0,30}\bslas?\b|\bslas?\b.{0,30}\b(performance|breach(es|ed)?|compliance|met|missed)\b|\bno response\b`, and not `asksFixTime`-only wording. When true and `ctx.sections`, the system prompt gets `SLA_PERFORMANCE_RULE` ("Call get_section with section \"sla_performance\" ... alert_rules gives only the targets.") and `kind` becomes `'system'` as at `:1516`.
- MCP description adds the same one line.

- [ ] **Step 4: Run the four test files, expect PASS.**

- [ ] **Step 5: Commit** `feat(chat): sla_performance section and per-section lookup cost`

---

### Task 2: `mycert` section (MyCERT query moved to a service)

**Files:**
- Create: `workers/src/services/mycertAdvisories.ts`
- Modify: `workers/src/routes/cti.ts:600-690` (route calls the service), `workers/src/kg/sectionNames.ts`, `workers/src/kg/sections.ts`, `workers/src/kg/agent.ts` (description, routing), `workers/src/mcp/knowledge.ts`
- Test: `workers/src/routes/cti.d1.test.ts` (existing MyCERT cases are the parity guard — run unchanged), `workers/src/kg/chatData.d1.test.ts`, `workers/src/kg/agent.sections.test.ts`

**Interfaces:**
- Consumes: `sectionCost`, `costOf`, value passing (Task 1).
- Produces: `listMycertAdvisories(db: DB, here: SQL): Promise<MycertAdvisory[]>` (all published MyCERT advisories, newest first, each with `_cves`) and `mycertSummary(all: MycertAdvisory[]): MycertSummary` in `services/mycertAdvisories.ts`; the route keeps its filters/paging. `asksMycert(question): boolean` in `kg/agent.ts`.

- [ ] **Step 1: Write the failing tests**

`chatData.d1.test.ts` (seed two MyCERT `ti_events` with `tenantId: null`, one with an exploited CVE and an indicator matched to an open alert on the tenant's asset, as `routes/cti.d1.test.ts:200-235` does):
```ts
// tenant user: summary {total:2, affecting:1, exploited:1, ...}; items newest first, ≤ 10, each { id, headline, published_at, threat_level, exploited_cves, devices, alerts, url }
// value 'MA-10.122026' → only that item; value a CVE in its _cves → that item; value 'zzz' → items []
// platform with no company → { summary } only, no items
// query count ≤ sectionCost('mycert') (1)
```
`agent.sections.test.ts`: `asksMycert` true for `'Any new MyCERT advisories?'`, `'Does MA-1506 affect us?'`; false for `'What is MyCERT?'` (that one is guidance).

- [ ] **Step 2: Run them plus `src/routes/cti.d1.test.ts`, expect the new ones FAIL and cti.d1 PASS.**

- [ ] **Step 3: Implement** — move the SQL and the row mapping out of the route unchanged; route builds `here` exactly as now and keeps its `q`/`affecting`/`exploited`/paging code. Section loader builds `here` as `a.tenant_id = tenantId`, filters by `value` the way the route's `q` does (id, title, or CVE equal), returns `{ summary, items: first 10 without _cves }`. Permission `cti.view`; cost 1. Description: `"mycert": MyCERT advisories: the newest, how many affect our devices, which name an exploited CVE; value an advisory id (MA-1506), a CVE or words to find one.` Routing rule `MYCERT_RULE` when `asksMycert` and `ctx.sections` (`/\bmycert\b|\bMA-\d+/i` and own-org or list wording; "what is MyCERT" stays general).

- [ ] **Step 4: Run the three files, expect PASS (cti.d1 still unchanged).**

- [ ] **Step 5: Commit** `feat(chat): mycert section; MyCERT list moved to a service`

---

### Task 3: `licences` section

**Files:**
- Create: `workers/src/lib/licenceClass.ts`, `workers/src/lib/licenceClass.test.ts`
- Modify: `workers/src/kg/sectionNames.ts`, `workers/src/kg/sections.ts`, `workers/src/kg/agent.ts`, `workers/src/mcp/knowledge.ts`
- Test: `workers/src/kg/chatData.d1.test.ts`, `workers/src/kg/agent.sections.test.ts`

**Interfaces:**
- Produces: `type LicenceClass = 'copyleft_strong' | 'copyleft_weak' | 'unknown' | 'other'`; `licenceNames(raw: unknown): string[]` (strings kept; objects read `license.id ?? license.name ?? expression`; anything else dropped); `licenceClass(names: string[]): LicenceClass` (strongest wins: strong > weak > other; empty, `NOASSERTION`, `NONE` → unknown). `asksLicences(question): boolean`.

- [ ] **Step 1: Write the failing tests**

`licenceClass.test.ts`:
```ts
assert.equal(licenceClass(licenceNames(['GPL-3.0-only'])), 'copyleft_strong')
assert.equal(licenceClass(licenceNames(['AGPL-3.0-or-later'])), 'copyleft_strong')
assert.equal(licenceClass(licenceNames([{ license: { id: 'LGPL-2.1-only' } }])), 'copyleft_weak')
for (const l of ['MPL-2.0', 'EPL-2.0', 'CDDL-1.0']) assert.equal(licenceClass([l]), 'copyleft_weak')
assert.equal(licenceClass(licenceNames(['MIT OR GPL-2.0'])), 'copyleft_strong')   // expressions: any copyleft id counts
assert.equal(licenceClass(licenceNames(null)), 'unknown'); assert.equal(licenceClass(licenceNames([])), 'unknown')
assert.equal(licenceClass(['NOASSERTION']), 'unknown'); assert.equal(licenceClass(['MIT', 'Apache-2.0']), 'other')
assert.equal(licenceClass(['GNU General Public License v3']), 'copyleft_strong')   // names Syft writes
```
`chatData.d1.test.ts`: seed the tenant's asset with dependencies (`GPL-3.0-only`, `MIT`, `null`) and another tenant's asset with a GPL package → result `{ classes: { copyleft_strong: { packages: 1, devices: 1 }, unknown: {...}, other: {...}, copyleft_weak: {packages:0,devices:0} }, items: [...] }` with only the tenant's rows; value `'GPL-3.0-only'` or the package name → its rows; role without `sbom.view` → role error; queries ≤ 2.
`agent.sections.test.ts`: `asksLicences` true for `'Do we have any GPL packages?'`, `'Which devices have copyleft licences?'`, `'Any unknown licences in our SBOM?'`; false for `'What is copyleft?'`, `'What does AGPL require?'`.

- [ ] **Step 2: Run, expect FAIL.**

- [ ] **Step 3: Implement** — loader: one query selecting `dependencies.name, version, licenses, asset_id` joined to the company's assets, `LIMIT 20000`, classified in the Worker (`licenceNames` → `licenceClass`), counted per class (packages = distinct name@version, devices = distinct asset), items = copyleft and unknown rows grouped by name@version with licence and device count, top 20 by device count; with `value`, only rows whose name or a licence id equals it (case-insensitive). If the cap is hit, add `truncated: true`. Permission `sbom.view`; cost 2. Description: `"licences": open-source licences in our SBOMs: packages and devices with copyleft (GPL, AGPL, LGPL, MPL) or unknown licences; value a package name or licence id.` Rule `LICENCES_RULE` when `asksLicences`.

- [ ] **Step 4: Run, expect PASS.**

- [ ] **Step 5: Commit** `feat(chat): licences section`

---

### Task 4: Feed freshness on `threat_feed`, and `alert_facts`

**Files:**
- Modify: `workers/src/kg/sectionNames.ts`, `workers/src/kg/sections.ts:105-119`, `workers/src/kg/agent.ts` (description, `asksThreatFeed` wording for freshness, routing), `workers/src/mcp/knowledge.ts`
- Test: `workers/src/kg/chatData.d1.test.ts`, `workers/src/kg/sections.test.ts`, `workers/src/kg/agent.sections.test.ts`

**Interfaces:**
- Consumes: `LAST_INGEST_KEY` and the last-ingest shape from `services/cti.ts:609`; `ACTIVE_FEEDS` (`services/cti.ts:436`: MyCERT, KEV, ThreatFox); `StoredTriage` (`lib/aiTriage.ts:43-55`).
- Produces: `threat_feed` result gains `feeds: { source: string; ok: boolean | null; last_ok_at: string | null }[]` and `last_ingest_at: string | null`; `alert_facts` section; `asksAlertFacts(question): boolean`.

- [ ] **Step 1: Write the failing tests**

`chatData.d1.test.ts`:
```ts
// threat_feed with a KV stub holding { at, feeds: { ThreatFox: { ok: true, last_ok_at: X } } } → feeds row for every ACTIVE_FEEDS source, ThreatFox { ok: true, last_ok_at: X }, others { ok: null, last_ok_at: null }; KV missing → feeds all null, no throw
// alert_facts value = own cve_detected event with details { ai_triage: { exploitability: 'not_affected', confidence: 'high', reason: 'r', closed: true, ... }, malware: true, malware_scope: 'version' }
//   → { alert: { event_id, event_type, status, severity, resolution_note, ai_triage: { verdict: 'not_affected', confidence: 'high', reason: 'r', closed: true }, malware: true, malware_scope: 'version', match_kind: null, rule: null, package: ... } }
//   other keys of details (e.g. a secret-looking 'raw') are NOT in the result
// value = another tenant's event id, or a non-uuid → { error: 'Alert not found' } (same text)
// no value → { ai_triage_30d: { not_affected: { closed: 1, marked: 0 }, ... } } counting only this company's cve_detected events with ai_triage.at in the last 30 days
// platform with no company → 'Pick an organisation to see this.'; queries ≤ 2
```
`agent.sections.test.ts`: `asksThreatFeed` (or the freshness rule) true for `'When did the threat feed last update?'`, `'Is our threat feed current?'`; `asksAlertFacts` true for `'Why was alert 3f2a…(uuid) closed?'`, `'What did the AI triage say about this alert <uuid>?'`, `'How many alerts did AI triage close?'`.

- [ ] **Step 2: Run, expect FAIL.**

- [ ] **Step 3: Implement** — `threat_feed`: one `env.KV.get(LAST_INGEST_KEY, 'json')` in a try (failure → nulls); cost 4. `alert_facts`: uuid check first; one select of `events` joined to `assets` where `assets.tenant_id = tenantId`; pick only the listed `details` keys (`ai_triage` reduced to verdict←exploitability, confidence, reason, closed, at). No value: one aggregate `json_extract(details,'$.ai_triage.exploitability')`, `json_extract(details,'$.ai_triage.closed')`, `count(*)` over `event_type = 'cve_detected'` and `json_extract(details,'$.ai_triage.at') >= since`, joined to the company's assets, grouped. Permission `alert.view`; cost 2. Description lines for both. Pass `value` from the question when the model left it out, as `feedValueOf` does for the feed (a uuid in the question).

- [ ] **Step 4: Run, expect PASS.**

- [ ] **Step 5: Commit** `feat(chat): feed freshness and alert_facts section`

---

### Task 5: Guidance knowledge entries

**Files:**
- Modify: `workers/src/data/securityKb.json` (append), `workers/src/kg/knowledge.ts:18-33` (hosts)
- Modify: `workers/src/kg/knowledge.expansion2.test.ts:69-70`
- Create: `workers/src/kg/knowledge.expansion3.test.ts`

**Interfaces:**
- Consumes: `KbEntry`, `entryProblems`, `searchKnowledge` (unchanged).
- Produces: entries `kb-233` … (about 30, from spec Appendix A); `ALLOWED_SOURCE_HOSTS` adds only the hosts the new entries use, from: `www.iso.org`, `www.mycert.org.my`, `www.nacsa.gov.my`, `osv.dev`, `openssf.org`, `cyclonedx.org`, `www.ntia.gov`, `www.pcisecuritystandards.org`, `www.misp-project.org`.

- [ ] **Step 1: Write the failing test** `knowledge.expansion3.test.ts`:
```ts
const added = KNOWLEDGE.filter(e => Number(e.id.slice(3)) >= 233)
assert.ok(added.length >= 25 && added.length <= 35)
for (const e of added) assert.equal(entryProblems(e), null, e.id)
const n = (t: string) => KNOWLEDGE.filter(e => e.tags.includes(t)).length
assert.ok(n('iso27001') >= 3 && n('mycert') >= 1 && n('threat-intel') >= 5 && n('sla') >= 6 && n('sbom') >= 6)
// retrieval: the right entry ranks in the top 4
for (const [q, tag] of [['what is MTTR', 'mttr'], ['traffic light protocol TLP', 'tlp'], ['ISO 27001 statement of applicability', 'iso27001'],
  ['Cyber Security Act 2024 NCII', 'nacsa'], ['what is a MAL- id osv', 'osv'], ['SBOM minimum elements', 'sbom'], ['PCI DSS 6.3.3 patch', 'pci']] as const)
  assert.ok(searchKnowledge(q, [], 4).some(e => e.tags.includes(tag)), q)
```
In `knowledge.expansion2.test.ts:70` replace the pinned `'kb-232'` with the check that ids run `kb-001`…`kb-<N>` with no gap.

- [ ] **Step 2: Run `src/kg/knowledge*.test.ts`, expect FAIL.**

- [ ] **Step 3: Write the entries.** Each paraphrases its source (no copied text), ≤ 900 chars, cites one primary page that exists on the allowed host; drop or swap a candidate with no such page. `reviewed` the build date. Tag new entries with the tags the test names where they apply.

- [ ] **Step 4: Run, expect PASS; also `src/kg/knowledge.copyleft.test.ts`, `src/kg/agent.knowledge.test.ts` still PASS.**

- [ ] **Step 5: Commit** `feat(kb): SLA, threat intel, SBOM and compliance guidance entries`

---

### Task 6: Product help

**Files:**
- Create: `workers/src/data/productHelp.json`, `workers/src/kg/productHelp.ts`, `workers/src/kg/productHelp.test.ts`
- Modify: `workers/src/kg/agent.ts:713-726` (search_knowledge result), `workers/src/kg/agent.knowledge.test.ts`

**Interfaces:**
- Produces: `interface HelpEntry { id: string; title: string; tags: string[]; guidance: string; where: string }`; `PRODUCT_HELP: readonly HelpEntry[]`; `searchProductHelp(query: string, limit = 2): HelpEntry[]` (same scoring as `scoredKnowledge`, minimum score 4); `helpProblems(e): string | null`. `search_knowledge` returns `{ results, product: [{ ref, title, guidance, where, source: 'UMEagleEye (how this product works)' }] }` (product omitted when empty); refs via `s.kbook.add(id, title, 'knowledge')` with no URL.

- [ ] **Step 1: Write the failing tests** `productHelp.test.ts`:
```ts
assert.ok(PRODUCT_HELP.length >= 12 && PRODUCT_HELP.length <= 20)
for (const e of PRODUCT_HELP) assert.equal(helpProblems(e), null, e.id)   // id ph-NNN, ≤ 900 chars, lowercase tags, where non-empty, no http in guidance
// numbers in the text come from code: the SLA entry names each default in days/hours from SLA_DEFAULTS (lib/alertRank.ts),
// the freshness entry names the IP and domain days from services/threatIntel.ts, the risk entry the weights from lib/riskScore.ts
const sla = PRODUCT_HELP.find(e => e.tags.includes('sla-defaults'))!
for (const days of [SLA_DEFAULTS.kev_exposed / 24, SLA_DEFAULTS.kev / 24]) assert.match(sla.guidance, new RegExp(`\\b${days} days\\b`))
assert.match(sla.guidance, /BOD 22-01/); assert.match(sla.guidance, /BOD 26-04/)
for (const [q, tag] of [['how does UMEagleEye calculate the risk score', 'risk-score'], ['why is this alert P1', 'priority'], ['what is rule R12', 'rules'],
  ['why did this indicator stop alerting', 'freshness'], ['is the baseline score RMiT compliance', 'baseline']] as const)
  assert.ok(searchProductHelp(q).some(e => e.tags.includes(tag)), q)
```
`agent.knowledge.test.ts`: a `search_knowledge` call for `'how does UMEagleEye calculate the risk score'` returns `product[0].source === 'UMEagleEye (how this product works)'` and guidance results unchanged in count (≤ 4); a query with no product match has no `product` key.

- [ ] **Step 2: Run, expect FAIL.**

- [ ] **Step 3: Write the entries** from spec Appendix B (one per topic; read the cited file:line and state what it does), the loader/search in `kg/productHelp.ts` (reuse `words` by exporting it from `kg/knowledge.ts` if it is not already), and the tool change. The search_knowledge description adds: `Also returns "product" entries that explain how UMEagleEye itself works (SLA tiers, risk score, rules, feeds, SBOM, triage); cite them as product behaviour, not as a standard.`

- [ ] **Step 4: Run both files plus `src/kg/agent.test.ts`, expect PASS.**

- [ ] **Step 5: Commit** `feat(chat): product-help entries in search_knowledge`

---

### Finish

- [ ] `cd workers && npx tsc --noEmit && npm test` → `# fail 0`.
- [ ] Staging deploy and chat check only when the owner asks.
