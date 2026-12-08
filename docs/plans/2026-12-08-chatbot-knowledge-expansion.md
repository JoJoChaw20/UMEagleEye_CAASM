# Chatbot knowledge expansion: every section, live integrations, wider knowledge base

Status: design, awaiting approval (8 Dec 2026)

## Why

Engineers should be able to ask the chatbot about anything the left-tab sections show and get a
grounded answer, without "I don't know" because the data never reached the chatbot. They should also
be able to ask about the tenant's cloud and asset-register data (Azure, AWS, Snipe-IT) after an
integration is set up, including its state right now, the way an MCP client reads an outside system.

## What exists today (8 Dec 2026)

- The knowledge graph (`workers/src/kg/`) is filled from 15 tables by Postgres triggers
  (`kg_capture`, migrations 0029/0030) → `kg_outbox` → `kg/sync.ts` `SOURCES` + `kg/extract.ts`.
- The chatbot (`kg/agent.ts`) has 12 tools. `get_overview` and `get_coverage` are live tools: a
  route-provided runner (`kg/intelRunner.ts`) reads the same service code the page uses, with a fixed
  subrequest cost paid before the run.
- Integrations (`lib/integrations/`: Azure VMs via OIDC federation, AWS EC2 via OIDC → STS
  AssumeRoleWithWebIdentity, Snipe-IT via an encrypted API token) sync nightly and on "Sync now" into
  `source_records`, `assets`, `asset_identifiers` and `asset_sources`. `fetchRecords`
  (`services/integrationSync.ts:35`) reads a tool's records without writing. Nothing in the chatbot
  calls an integration. Raw integration data is visible only to the Tenant Superadmin.
- The curated knowledge base (`src/data/securityKb.json`, `kg/knowledge.ts`) has 121 entries,
  searched locally; sources are limited to `ALLOWED_SOURCE_HOSTS`.
- The MCP server `/api/v1/mcp` (`routes/mcp.ts`, `mcp/tools.ts`) exposes 9 read tools to outside
  assistants.

Coverage by left-tab section:

| Section | Today | Gap |
|---|---|---|
| Dashboard | posture node + `get_overview` | none |
| Inventory | asset, address, software, identifier nodes | "Seen by" sources, drift history, identification confidence |
| Discovery | scan node | discovery sensors |
| Network | topology, link, relationship nodes | public addresses (blocklists, Shodan) |
| Alerts | event, cve, indicator nodes | fix-time targets (SLA) per tier |
| Alert rules | nothing | SLA policy |
| Advisories | advisory node | none |
| Threat Intel / Matches / Events | indicators linked to alerts, ti_event node | the feed itself ("is this IP in our feed?") |
| SBOM | sbom, dependency nodes | package CVE findings, licenses (teammate's uncommitted extractor work) |
| Reports | latest posture | weekly history |
| Frameworks | nothing | RMiT and PDPA figures, breach register summary |
| Agents | agent node | none needed |
| Integrations | nothing | connection status, last sync, live lookup |
| Settings, Ownership, Tenants, Users | nothing | out of scope (below) |

## Goals

1. Every in-scope section above can answer its typical questions through the chatbot, with cited
   evidence.
2. A live lookup of one resource in the tenant's Azure, AWS or Snipe-IT, at no money cost.
3. A wider curated knowledge base covering what the sections are about (cloud, PDPA/RMiT, network
   devices, discovery, SBOM/licensing, incident response).
4. A question set per section that measures the result.

## Non-goals

- Users, Settings, Ownership and Tenants data: personal data (PDPA) and account security; it stays out
  of the graph and the tools.
- Writing anything to Azure, AWS or Snipe-IT, or changing integrations from the chatbot.
- Cloud resource types the connectors do not read today (RDS, S3, Lambda, storage accounts, NSGs).
  A later change can widen the live tool once the tenants' cloud roles allow it.
- Breach register details (people affected, chronology): only counts and status.
- Package CVE findings and the teammate's `extract.ts` / `retrieve.ts` changes: their work; this
  design builds alongside it and does not edit those changes.

## Anti-goals (a failure even if it works)

- Any existing tool, page, sync or test behaves differently.
- Someone sees data in the chatbot they cannot see on the page.
- Company data goes to a new outside destination. A live lookup goes only to the tenant's own Azure,
  AWS or Snipe-IT, which the nightly sync already calls.
- A chat answer fails with a subrequest error, or shows synced data as live.
- The new features spend money: no paid API, no new paid Cloudflare product. (Measuring in Part 5 is
  the one exception, below.)

## Constraints

- Workers Free: 50 subrequests per request; a chat answer has a 45 budget (`CHAT_SUBREQUESTS`), at most
  6 tool calls. Each new tool declares a fixed `cost` that covers its worst case.
- The free model chooses tools less reliably as the list grows: add as few tools as possible.
- Shared Neon database: migrations are applied by hand, after the user and the teammate confirm.
  Staging only (`ep-red-flower-apslpk3f`); production untouched.
- The teammate's uncommitted `kg/extract.ts`, `kg/retrieve.ts` and `retrieve.reliability.test.ts` are
  not edited, committed or deployed by this work.
- Changes are additive; existing tests are not edited.
- Deploys keep the teammate's uncommitted files out: stash them, test, commit, deploy, restore them
  byte-identical (the procedure used on 8 Dec).

## Approaches considered

- **A. Everything into the graph.** One searchable place, but about 6 migrations on the shared
  database, edits to the file the teammate is changing, and computed figures (framework scores, due
  dates) that go stale once stored.
- **B. Everything as live tools.** Always fresh, no migrations, but one tool per section overloads the
  free model and nothing can be found by meaning.
- **C. Mixed (chosen by the user, 8 Dec).** Things an engineer names (a public IP, a sensor, a drift
  change, a "Seen by" source) go into the graph; computed views (frameworks, SLA policy, integration
  status, weekly history, threat feed lookups) are read live through one tool; a second tool does the
  live cloud lookup.

## Design

### Part 1: one live section tool, `get_section` (no migration)

One tool with a `section` argument rather than one tool per section, so the model's list grows by one.

| section | Reads (reusing the page's code) | Permission (same as the page) |
|---|---|---|
| `frameworks` | `frameworkMeasures()` for RMiT and PDPA: each requirement's figure and status; breach register counts by status only | `report.view` |
| `alert_rules` | the tenant's `sla_policy` merged with `SLA_DEFAULTS`: fix-time target per tier | `alert.view` |
| `report_history` | `weekly_snapshots`, last 12 weeks: score, assets, open alerts | `report.view` |
| `integrations` | each integration's kind, name, enabled, last sync time, ok/error, last counts; never `secret` or `settings` | Tenant Superadmin |
| `threat_feed` | `cti_indicators`: counts by type and source; with `value`, whether that exact IP/domain/hash is in the feed | `cti.view` |
| `public_addresses` | `public_addresses`: each public IP, source, status, blocklists, last seen | `network.view` |

- Platform Superadmin (builder's call, following `overviewRunner`): `frameworks`, `alert_rules` and
  `report_history` for the picked tenant only, as the pages allow; `threat_feed` and
  `public_addresses` counts only; `integrations` not offered. Without a picked tenant, counts only.

- Runner pattern as `overviewRunner`: a route-provided `sections` runner in `kg/intelRunner.ts`, wired in
  `routes/chatbot.ts`. Without the permission the section returns a plain refusal, as a page would.
- Fixed cost: the largest section's worst case (expected 3–4).
- Each result carries a ref (`section:<name>:<tenant>`) so the answer can cite it, and a `read_at` time.

### Part 2: graph additions (one migration, `0062`)

New extractors live in a new file, `kg/extractMore.ts`, so `extract.ts` is not edited. `sync.ts`
gains `SOURCES` entries; the asset entry's extract is wrapped (`withSeenBy(extractAsset)`).

| Addition | From | Node / props | Trigger |
|---|---|---|---|
| "Seen by" | `asset_sources` | asset node gains `seenBy`: kind, ref, last seen (subquery in the assets SQL) | `INSERT OR DELETE` → `kg_capture('asset_id','assets')` (re-extract the asset; `last_seen` updates are ignored as churn) |
| Drift history | `asset_drift` | `drift` node: field, from, to, source, outcome, at; `DRIFT_OF` → asset | `INSERT OR DELETE` |
| Discovery sensors | `discovery_sensors` | `sensor` node: network, chosen agent, chosen by; `SENSOR_AGENT` → agent | `INSERT OR UPDATE OR DELETE` |
| Identification | `assets.os_info` (already selected) | asset node gains identified type, maker and confidence, including AI results | none new |

- New nodes use role group `analyst`, as existing detail nodes do. Their pages need `asset.view` or
  `scan.view`, both part of the analyst set, so nobody sees more than on the page. Public addresses
  are not added to the graph: their page needs `network.view`, which the analyst set does not check,
  so they are served by `get_section` instead (builder's call; no change to `access.ts`).
- New node types are added to `COMPANY_TYPES` (`agent.ts`) and `EMBEDDED_TYPES` (`store.ts`).
- Built on the committed `extract.ts`. The `sync.ts` edits are additive entries; the teammate's
  pending `cve_findings` source and asset-query fields merge beside them. Migration 0062 is applied
  only after the user and the teammate confirm, and renumbered if the teammate takes 0062 first.
- The migration also queues existing rows of the three tables into `kg_outbox` once, so the graph fills
  without waiting for changes. The drain budget (`DRAIN_REQUESTS`) already spreads that over runs.
- Tool descriptions (`search_graph` types, `count_nodes`) list the new node types.

### Part 3: live cloud lookup, `lookup_integration`

- Arguments: `query` (a name, IP or instance/VM id) and optional `integration` (`azure`, `aws`,
  `snipeit`). Without `integration`, the tenant's enabled integration that already lists a matching
  asset in `asset_sources` is used; otherwise the first enabled one.
- One integration per call. Targeted reads (new additive functions beside the existing fetchers):
  - Azure: token + one Resource Graph query for VMs whose name, computer name or private IP matches,
    joined to NICs (3 subrequests).
  - AWS: STS + `DescribeInstances` with a `tag:Name`, `instance-id` or `private-ip-address` filter,
    in at most 4 regions: first the region of the matching synced record (`source_records`), then the
    integration's regions in their stored order. When regions are left unread the result says which,
    so the answer never claims "not found" for them.
  - Snipe-IT: one `hardware?search=` call (1).
  - Fixed tool cost 9, paid before the run (`live: true`): the AWS worst case of STS + 4 regions, the
    integration row and `asset_sources` reads, and the KV rate-limit read and write.
- The query is validated against a strict character allowlist and escaped for KQL; it is the only
  company value sent, and only to the tenant's own system.
- Result: the same fields as `SourceRecord` (power state, size, region, IPs, MACs, owner, status) plus
  `fetched_at` and "live from Azure". Nothing is written to `source_records` or `assets`.
- Tenant Superadmin only (as the Integrations page). Platform Superadmin: not offered.
- At most 10 live lookups per tenant per minute (KV), so a chat cannot hammer the tenant's cloud.
- On failure the tool returns the error text; the answer falls back to the synced data and says when it
  was synced.

### Part 4: knowledge base expansion

- About 60–80 new entries in `securityKb.json`, paraphrased, each with an allowed source and a
  `reviewed` date. Topics: Azure VM and AWS EC2 security baselines, identity federation basics,
  PDPA 2010 and its 2024 amendments (breach notification, DPO), BNM RMiT technology risk, network
  device and printer/IoT/SNMP hardening, asset discovery and inventory practice (CIS Controls 1–2),
  SBOM and licence risk, incident response (NIST SP 800-61), alert triage and SLA practice.
- `ALLOWED_SOURCE_HOSTS` gains the official hosts these need (e.g. `www.pdp.gov.my`, `azure.microsoft.com`
  docs stay on `learn.microsoft.com`). The existing tests that check sources keep passing.

### Part 5: measuring it

- A question set (scratch script, extending the existing 20-question check) with 3–4 typical engineer
  questions per in-scope section, each with the fact the answer must contain.
- Run against the free model now and DeepSeek once the lecturer unblocks it. The user approved
  (8 Dec) spending about USD 1.50 of the lecturer's DeepSeek credit on this, DeepSeek only; no other
  paid model. Success: every section's
  questions are answered with evidence, and the existing 20 questions score no lower than before.

### Optional: the same tools on the MCP server

`get_section` and `lookup_integration` can also be added to `mcp/tools.ts` with the same permission
checks, so Claude Desktop and similar assistants reach them too. Additive; done last.

## Order of work

1. Part 1 (`get_section`): no migration, deployable alone.
2. Part 3 (`lookup_integration`): no migration.
3. Part 2 (graph additions): needs migration 0062 confirmed by the user and the teammate.
4. Part 4 (knowledge base).
5. Part 5 measurements after each part; optional MCP exposure last.

## Left to the builder

- Exact result field names, ref formats and tool description wording.
- How `withSeenBy` merges into the asset node's body text for search.
- The KQL and EC2 filter details, within the allowlist and cost limits above.
- Exact count of knowledge-base entries and their wording, within the topics and source rules.
