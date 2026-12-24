# Chatbot: SLA, threat intel, SBOM and compliance answers

Date: 24 Dec 2026. Owner request: "add SLA, thread intel, SBOM, and compliance to knowledge graph so when user ask,
chatbot also able to answer", and "check what relevant knowledge base can be added as well".

## Intent

A user who asks the chat about SLA, threat intel, SBOM or compliance gets an answer from the company's own live data
or from cited guidance, instead of "I don't know" or a general answer that contradicts the product. Today the chat
answers the basic questions (SLA targets, overdue count, feed counts, "is this IP in the feed", which devices run a
package, framework status). It cannot answer the detail an analyst asks next.

## Goals

1. **Live answers (read at question time, like `get_section alert_rules` and `threat_feed` today):**
   - **SLA performance:** MTTA and MTTR per priority P1-P4, response and resolution SLA met %, and the lists
     "breached", "no response in time", "at risk" (top rows, with the total).
   - **MyCERT advisories:** the latest, how many affect this company's devices, which name an exploited CVE, and one
     advisory by id (MA-1506) or CVE.
   - **Licences:** copyleft and unknown-licence packages in this company's SBOMs, counted by licence, with the devices
     and packages behind them (top rows, with the total).
   - **Feed freshness:** for each threat feed, when it last loaded and whether that run worked, added to the
     existing `threat_feed` result.
   - **One alert's facts:** for an alert id, its AI triage verdict (verdict, reason, confidence, and whether it closed
     the alert), malware flag and scope, threat-intel match kind and rule, status and resolution note. With no id:
     how many alerts the AI triage closed or marked in the last 30 days.
2. **Guidance knowledge:** about 30 new entries in `workers/src/data/securityKb.json`, from the candidate list below,
   each citing a public primary source.
3. **Product help:** about 15 entries that explain how UMEagleEye itself behaves (SLA tiers and defaults, the SLA
   clock, risk score, detection rules R5-R12, indicator freshness, warninglist, MyCERT ingestion, SBOM pipeline,
   AI and rule triage, baseline score, frameworks evidence, monthly report, Solve, install codes). Each says where in
   the product to look. They are answered by the same `search_knowledge` call and labelled as product behaviour.

## Non-goals

- No change to graph sync: no new outbox triggers, no D1 migration, no re-sync or backfill, no edit to
  `kg/extract.ts`, `kg/sync.ts` or `kg/retrieve.ts`. (Approach B and C were declined for this reason.)
- No syncing of CVE findings (`cve_findings`): deferred, heaviest on D1.
- No new chat actions (no SBOM export, no SLA policy edit from the chat).
- No change to what any existing page or route returns.

## Anti-goals (failure even if it "works")

- A user sees another company's data, or a role sees a section its page would hide.
- A chat question runs an unbounded query on production D1 (every new query has a LIMIT or is an aggregate over the
  company's own rows), or a section exceeds the Worker's subrequest budget and breaks the rest of the answer.
- The chat states product behaviour as if it were an outside standard, or cites an outside standard for product
  behaviour.
- An existing chat answer gets worse: SLA-target questions must still go to `alert_rules`, threat-feed questions to
  `threat_feed`, and the existing MCP `get_section` keeps working for the existing sections.

## Constraints

- Cloudflare Worker + D1 (drizzle), existing chat agent `workers/src/kg/agent.ts`; sections in `kg/sections.ts` with
  names in the leaf module `kg/sectionNames.ts`. The MCP `get_section` (`mcp/knowledge.ts`) shares `SECTION_NAMES`,
  so new sections appear there too, behind the same permission checks.
- Tenant comes from the signed-in user (`intelTenant`), never from the model. Platform Superadmin: as today, a picked
  company or counts only.
- Each section's permission is the one its page needs: SLA performance `alert.view`; MyCERT `cti.view`; licences
  `sbom.view`; alert facts `alert.view`; feed freshness inherits `threat_feed` (`cti.view`).
- KB entries: `source.url` must be https on `ALLOWED_SOURCE_HOSTS` (`kg/knowledge.ts:18-33`); guidance at most 900
  characters; id `kb-NNN`; lowercase tags; `reviewed` the batch date.
- Never stage: `docs/plans/*`, `docs/presentation/`, `kg/extract.ts`, `kg/retrieve.ts`, `kg/retrieve.reliability.test.ts`.
- Staging first; production only on the owner's word.

## Approaches considered

- **A. Live lookups when asked (picked by the owner).** New `get_section` sections read the data at question time,
  reusing the queries the pages already run. No database or sync change; data is always current. Cost: graph search
  and `count_nodes` do not see licences or triage fields, so "how many devices have GPL" is answered by the licences
  section, not by counting graph nodes.
- **B. Everything in the graph.** Sync MyCERT advisories as shared nodes, licences onto dependency nodes, triage and
  malware onto event nodes. Uniform search, but new production D1 triggers, a re-sync, more D1 writes, and edits to
  `kg/extract.ts`. Declined.
- **C. Mix** (live for SLA, MyCERT, feeds; graph for licences and alert fields). Still needs the re-sync and the
  `extract.ts` edit. Declined.

Knowledge: guidance stays in `securityKb.json` (outside sources only, as today); product behaviour goes in a new file,
because the KB's source check rejects any entry without an outside URL, and mixing the two would let the chat cite a
standard for product behaviour.

## Design (what was decided)

### Live sections

`SECTION_NAMES` gains `sla_performance`, `mycert`, `licences`, `alert_facts`. `threat_feed` gains a `feeds` array.

- **`sla_performance`** — `slaPerformance(db, tenantId, 30)` (`services/slaPerformance.ts:111`) and, for
  `value` one of `breached | no_response | at_risk` (default `breached`), the first 10 rows of
  `slaAlertList(..., kind, 1, 10)` (`:202`) with the total. Platform Superadmin with no company: "Pick an
  organisation". `value` "90" or "90d" reads 90 days instead of 30.
- **`mycert`** — the MyCERT advisory list the MyCERT page shows (`routes/cti.ts` `GET /mycert`), moved into a
  service function that the route and the section both call, so the page's output does not change. Section result:
  the page's `summary`, then the 10 newest items (id, headline, published_at, threat_level, exploited_cves, devices,
  alerts, url); with `value` (an MA id, a CVE id, or words) the matching items instead. Platform with no company:
  summary counts only (devices/alerts across all companies are not shown).
- **`licences`** — one aggregate over this company's `dependencies.licenses` (JSON array, joined to the company's
  assets): count of packages and devices per licence class: `copyleft_strong` (GPL, AGPL), `copyleft_weak` (LGPL,
  MPL, EPL, CDDL), `unknown` (empty, NOASSERTION, NONE), `other`; then up to 20 rows (package, version, licence,
  device count) for copyleft and unknown; with `value` a package name or licence id, the rows for it. The classes
  come from a small pure function over SPDX ids and the common names Syft writes. The SBOM page's own output does
  not change.
- **`threat_feed`** — adds `feeds: [{ source, ok, last_ok_at }]` and `last_ingest_at` from the KV key
  `cti_last_ingest` (`services/cti.ts:609`), the same values `GET /cti/stats` returns. One KV read.
- **`alert_facts`** — with `value` an alert (event) id: one row from `events` joined to the company's assets
  (status, event_type, severity, resolution_note, and from `details`: `ai_triage`, `malware`, `malware_scope`,
  `match_kind`, `rule`, `package_name`/`installed_name`), nothing else from `details`. Unknown id or another
  company's: "Alert not found". With no value: counts of alerts whose `details.ai_triage` is set, by verdict and
  by whether it closed the alert, over the last 30 days.

Each section keeps to a stated query count. `SECTION_SUBREQUESTS` (3) becomes a per-section cost so that
`sla_performance` (its summary runs 8 queries, the list 2) is budgeted correctly; the `get_section` tool's `cost`
takes the highest section cost.

### Routing the question

The agent's description of `get_section` names each new section with the questions it answers. Deterministic
routing, like `asksFixTime` and `THREAT_FEED_RULE` today, sends:
- MTTA, MTTR, "breached SLA", "missed SLA", "SLA performance", "met SLA" → `sla_performance` (fix-time target
  questions still go to `alert_rules`);
- "MyCERT", an `MA-NNNN` id → `mycert`;
- "licence/license", GPL/AGPL/LGPL/copyleft about "our"/devices → `licences` (general "what is copyleft" still goes
  to `search_knowledge`);
- "why was this alert closed / auto-accepted / AI triage" with an alert id → `alert_facts`;
- "when did the feed last update", "is the feed current" → `threat_feed`.

### Knowledge

- **Guidance:** about 30 entries from the candidate list (Appendix A), ids from `kb-233` on, `reviewed`
  the build date. New allowed source hosts as needed: `www.iso.org`, `www.mycert.org.my`, `www.nacsa.gov.my`,
  `osv.dev`, `openssf.org`, `cyclonedx.org`, `www.ntia.gov`, `www.pcisecuritystandards.org`,
  `www.misp-project.org`. A candidate with no stable primary page on an allowed host is dropped or swapped for
  one that has (iso.org pages are summaries; cite the standard's iso.org page for what it is, not for its text). The test that pins the last id as `kb-232`
  (`kg/knowledge.expansion2.test.ts:70`) moves to the new last id; per-topic minimums gain `iso27001`, `mycert`,
  `threat-intel`.
- **Product help:** new `workers/src/data/productHelp.json`, entries `{ id: 'ph-NNN', title, tags, guidance,
  where }` where `where` is the product page or setting ("Alerts › SLA policy"). `search_knowledge` searches both
  files with the same scoring; a product hit comes back with `source: 'UMEagleEye (how this product works)'` and
  `where`, no outside URL. Each entry's text states what the code does today; the plan lists the file:line each
  entry is written from, and a test pins the numbers that come from code (SLA defaults, freshness days) to the code's
  own constants so the text cannot drift.
- **BOD 22-01:** the product-help SLA entry says the defaults were set following CISA BOD 22-01, which CISA has
  since replaced with BOD 26-04 (as kb-004 says), so the chat does not contradict either the UI or the KB.

## Calls made after the builder check (author's, not the owner's)

1. **MyCERT query size.** The page query reads every published MyCERT advisory (about 150 a year) with per-row
   counts; that is bounded by the source itself, so the section reuses it as is (page parity kept) and only trims
   what it returns (10 items). If MyCERT ever exceeds 1,000 advisories the plan's test fails and the query gets a
   LIMIT.
2. **Permissions.** `kg/sections.ts:33` already maps each section to an action; the new sections are added to that
   map, and `sectionsRunner` is what both the chat and MCP `get_section` call. "Same as the page" holds even where a
   section shows counts from another area (`mycert` devices and alerts under `cti.view`, as the MyCERT page does).
3. **Platform Superadmin with no company.** `licences` and `alert_facts` answer "Pick an organisation to see this."
   (as `alert_rules` does); no cross-company scan of `dependencies` or `events`.
4. **"Closed the alert".** `details.ai_triage.closed` (`lib/aiTriage.ts:54`). The 30-day count is one aggregate over
   this company's package alerts (`event_type = 'cve_detected'`, joined to its assets) with
   `json_extract(details, '$.ai_triage.at') >= now - 30 days`, grouped by `exploitability` and `closed`.
5. **Subrequest budget.** A section's cost is checked at call time: `get_section` reserves the cost of the section
   asked for (3 for most, 10 for `sla_performance`), not the highest; the existing `subrequests.test.ts` limits
   stay as they are and get a case for `sla_performance`.
6. **Product-help ranking.** `search_knowledge` returns guidance hits as today (up to 4) and, separately, up to 2
   product-help hits in a `product` array, so the two never push each other out.

## Left to the builder

- Exact wording of each KB and product-help entry, within the 900-character limit and the candidate list.
- The licence-class name list, as long as GPL/AGPL/LGPL/MPL/EPL and NOASSERTION are covered and it is tested.
- Shape of the moved MyCERT service function, as long as `GET /cti/mycert` returns the same JSON (pinned by a test
  before the move).
- Exact routing regexes, with tests for each new route and the existing ones (`asksFixTime`, threat-feed).
- Test files follow the existing patterns: `kg/agent.sections.test.ts` (ctxWith), `kg/sections.test.ts`,
  `mcp/knowledge.enums.test.ts`, `tools.sections.test.ts`, D1 tests with `testDb()` and seed helpers.

## Appendix A — guidance candidates

SLA: remediation SLAs by severity (NIST SP 800-40r4, BOD 26-04); response vs resolution SLA, MTTA and MTTR (NIST SP
800-61r3, SP 800-55); missed SLA: escalate, POA&M or time-boxed acceptance (SP 800-37r2); PCI DSS v4.0.1 req 6.3.3.
Threat intel: TI lifecycle and confidence (SP 800-150); indicator ageing; allow-lists and warninglists; TLP 2.0
(FIRST); MyCERT advisories and Cyber999; endpoint sighting of a listed domain or IP; OSV/OpenSSF `MAL-` records;
public IP on blocklists; ISO/IEC 27001:2022 A.5.7. SBOM: typosquatting and dependency confusion (CISA/NSA supply
chain); SBOM minimum elements (NTIA 2021, CISA 2025); purl and CPE (CycloneDX 1.6, NVD); SBOM freshness; VEX
not_affected justifications (CISA); unmaintained components (OWASP A06); GPL/AGPL/LGPL obligations; unknown licence
(SPDX 2.3). Compliance: ISO/IEC 27001:2022 overview and SoA; A.8.8 vulnerability management; A.5.9 and A.8.9; Cyber
Security Act 2024 (Act 854) and NACSA Code of Practice; RMiT monthly threat assessment (App 5 C.3); PDPA retention
(s.10). Other: CIS Benchmarks Level 1 vs 2; CVSS + EPSS + criticality; configuration drift (SP 800-128).

## Appendix B — product-help topics (with where the behaviour lives)

SLA tiers and defaults (`lib/alertRank.ts:5-72,163-168`, `routes/tenants.ts:383`); SLA clock (`services/slaPerformance.ts:6-13`);
why an alert is P1/P2 (`lib/alertRank.ts:102-119`); risk score (`lib/riskScore.ts:27`, `lib/alertRank.ts:147-150`);
detection rules R5-R12 (`services/iocMatch.ts:113`, `lib/sightings.ts:295`, `lib/maliciousPackages.ts:22`,
`lib/publicAddress.ts:121`, `lib/advisoryProducts.ts:249`); indicator freshness (`services/threatIntel.ts:55,74-96`);
warninglist (`lib/warninglist.ts:2-13,40-44`); MyCERT ingestion (`lib/mycert.ts:2-21`); SBOM pipeline
(`routes/sbom.ts:635,756-804`, `lib/sbomStore.ts`, `lib/sbomCoverage.ts:5-10`, `services/epss.ts`); AI and rule
triage (`lib/aiTriage.ts:1-15`, `lib/packageTriage.ts:1-16`); baseline score (`lib/baseline.ts:1-14`,
`lib/rmitMap.ts:4-7`); frameworks are evidence, not certification (`lib/frameworks/iso27001.ts:4-9`, `lib/breach.ts:1-13`);
monthly report (`lib/monthlyReport.ts:1-2`); Solve grants (`lib/solveGrant.ts:1-5`); install codes (`lib/enrolment.ts:1-13`).
