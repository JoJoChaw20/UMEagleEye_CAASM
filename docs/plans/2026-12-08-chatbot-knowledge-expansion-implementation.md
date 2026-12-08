# Chatbot Knowledge Expansion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The chatbot answers questions about every in-scope left-tab section, looks up one resource live in the tenant's Azure, AWS or Snipe-IT, and draws on a wider curated knowledge base.

**Architecture:** Three new live tools (`get_section`, `get_frameworks`, `lookup_integration`) follow the `get_overview` / `get_coverage` pattern: a route-provided runner in `GraphCtx`, a fixed subrequest cost paid before the run, the tool offered only when the runner is wired. Three graph additions ("Seen by" + identification on asset nodes, drift nodes, a sensors node) come through new extractors in a new file, new `SOURCES` entries and one migration. The knowledge base grows by about 60–80 entries.

**Tech Stack:** TypeScript, Cloudflare Workers (Hono), Neon Postgres (Drizzle + raw SQL), zod, Node test runner via esbuild (`npm test`).

**Spec:** `docs/plans/2026-12-08-chatbot-knowledge-expansion.md`

## Global Constraints

- Workers Free: 50 subrequests per request; a chat answer has a 45 budget (`CHAT_SUBREQUESTS`), at most 6 tool calls. Every new tool declares a fixed `cost` that covers its worst case.
- Additive only: no existing test is edited; existing tools, pages and syncs behave as before.
- Nobody sees in the chat what their page would not show them (permissions in each task).
- A live lookup sends only the validated query, and only to the tenant's own Azure, AWS or Snipe-IT.
- `integrations.secret` and `integrations.settings` never appear in any tool result, log or graph node.
- Users, Settings, Ownership and Tenants data stay out. Breach register: counts only.
- Do not edit, commit or deploy the teammate's uncommitted `workers/src/kg/extract.ts`, `workers/src/kg/retrieve.ts`, `workers/src/kg/retrieve.reliability.test.ts`. Build on the committed `extract.ts` (import from it; never modify it).
- Shared Neon DB: migrations are applied by hand, staging only (`ep-red-flower-apslpk3f`), after the user and the teammate confirm. Never production (`ep-orange-tree-apsuadoy`).
- No paid API in any feature. Measurement may spend up to about USD 1.50 of the lecturer's DeepSeek credit, DeepSeek only.
- Commit to `main` (the user's working branch); never push without the user asking. Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Ruling (plan): the spec's KV rate limit for live lookups is replaced by an in-memory limit, because KV allows 1,000 writes a day for the whole account (`services/frameworkMeasures.ts` header). This drops 2 subrequests, so `lookup_integration` costs 8, not 9.
- Ruling (plan): frameworks get their own tool (`get_frameworks`): `frameworkMeasures` makes about 12 database calls, and one fixed cost for all sections would make every cheap section cost that much.

## Review Focus

1. A lookup query carrying KQL or URL syntax (`'`, `|`, `"`, newline, `&`, spaces) is refused before any fetch — Task 4 test `liveQueryOf refuses injection characters`.
2. The Platform Superadmin with no picked tenant gets counts only, and a tenant user's picked tenant is ignored — Task 1 tests `platform superadmin without a picked tenant gets counts only` and `a tenant user cannot pick another tenant`.
3. An AWS integration with more than 4 regions: the result lists the unread regions, and "not found" is never claimed for them — Task 5 test `aws: unread regions are listed, not reported as not found`.
4. A disabled, spreadsheet or half-set-up integration gives a plain error with no outside call — Task 5 test `no live call for a disabled or uploaded integration`.
5. The integrations section never carries `secret`, `settings` or `secret_hint` — Task 1 test `integrations section leaves secrets and settings out`.

---

### Task 1: Section runner (`kg/sections.ts`)

**Files:**
- Create: `workers/scripts/test/one.mjs` (run one test file: bundle it with esbuild into `os.tmpdir()`, run `node --test`; same esbuild options as `scripts/test/run.mjs`)
- Create: `workers/src/kg/sections.ts`
- Test: `workers/src/kg/sections.test.ts`

**Interfaces:**
- Produces:
  - `export type SectionName = 'alert_rules' | 'report_history' | 'integrations' | 'threat_feed' | 'public_addresses'`
  - `export const SECTION_NAMES: readonly SectionName[]`
  - `export const SECTION_SUBREQUESTS = 3`
  - `export interface SectionLoaders` with one loader per section, each taking `(tenantId: string | undefined, value?: string)` and returning plain JSON (shapes below)
  - `export function sectionsRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, loaders?: SectionLoaders): (section: SectionName, args: { value?: string }) => Promise<unknown>`

Section contents (default loaders read the DB with `getDb(env.DATABASE_URL)`, at most 3 queries each):
- `alert_rules`: `{ targets_hours: Record<SlaKey, number>, custom: SlaKey[] }` = `SLA_DEFAULTS` overlaid with `tenants.sla_policy` (`lib/alertRank.ts`). Permission `alert.view`.
- `report_history`: newest 12 rows of `weekly_snapshots` for the tenant: `{ weeks: [{ week_start, metrics, backfilled }] }`. Stored rows only, no current-week compute. Permission `report.view`.
- `integrations`: `{ integrations: [{ name, kind, enabled, last_sync_at, last_sync_ok, last_error, last_counts }] }`. Tenant Superadmin only (`user.role === 'tenant_superadmin'`).
- `threat_feed`: `{ total, by_type, by_source }` over `cti_indicators` where `tenant_id IS NULL OR tenant_id = $tenant`; with `value` (trimmed, max 300), also `match: { indicator_type, source, malware_family, confidence_score, first_seen, last_seen } | null` (exact, case-insensitive). Permission `cti.view`.
- `public_addresses`: `{ items: listPublicAddresses(db, tenantId) mapped to { ip, source, status, blocklists, last_seen } }`. Permission `network.view`.

Scope rules (match `coverageRunner`): tenant user → own tenant, `pickedTenant` ignored; no tenant → `{ error: 'No organisation.' }`. Platform Superadmin (`role === 'superadmin'`): `alert_rules`, `report_history` need a picked tenant (else `{ error: 'Pick an organisation to see this.' }`); `threat_feed` → `{ total, by_type, by_source }` only, no `match`; `public_addresses` → `{ counts: { by_status } }` only; `integrations` → `{ error: "Only the organisation's Tenant Superadmin can see integrations." }`. Missing permission → `{ error: 'This user\'s role cannot see that section.' }`. A thrown loader → `{ error: 'The section failed; answer without it.' }` (logged with `console.error('[kg-section] ...')`, message only).

- [ ] **Step 1: Write `scripts/test/one.mjs`, then the failing tests** in `sections.test.ts`, using injected fake loaders that record the tenant they were asked for:
  - `a tenant user cannot pick another tenant` — loader called with own tenant A when `pickedTenant` is B.
  - `platform superadmin without a picked tenant gets counts only` — `threat_feed` result has no `match` key; `public_addresses` result has `counts` and no `items`; `alert_rules` returns the pick-an-organisation error.
  - `integrations is tenant superadmin only` — `tenant_user` with every action gets the error; `tenant_superadmin` gets the list.
  - `integrations section leaves secrets and settings out` — the default mapper given a full `integrations` row (with `secret`, `settings`, `secretHint`) returns an object whose JSON has none of `secret`, `settings`, `secret_hint`.
  - `a missing permission is refused` — user without `report.view` asking `report_history` gets the role error and the loader is not called.
  - `a loader failure is a plain error` — `{ error: 'The section failed; answer without it.' }`, the thrown message not in it.
  - `alert_rules overlays the tenant policy` — pure helper `slaTargets(policy: Record<string, unknown>)` returns `critical: 360` by default and `critical: 48` with `{ critical: 48 }`, `custom: ['critical']`; unknown keys ignored.
- [ ] **Step 2: Run** `node scripts/test/one.mjs src/kg/sections.test.ts` — Expected: FAIL, module not found.
- [ ] **Step 3: Implement `kg/sections.ts`** per the interfaces above; export `slaTargets` and the integrations row mapper `integrationSummary(row)` for the tests. Use `decide(user, action).ok` (`lib/actions`) for permissions.
- [ ] **Step 4: Run** the test file — Expected: PASS. Then `npm test` — Expected: all pass.
- [ ] **Step 5: Commit** `feat(chatbot): section runner for alert rules, report history, integrations, threat feed, public addresses`

### Task 2: Frameworks runner

**Files:**
- Modify: `workers/src/kg/sections.ts` (append)
- Test: `workers/src/kg/sections.frameworks.test.ts`

**Interfaces:**
- Produces:
  - `export const FRAMEWORKS_SUBREQUESTS: number` — count every database query and KV call `frameworkMeasures` → `gather()` and its helpers can make (one each), plus 1 for the breach query, plus 1 margin. Write the count's breakdown in a comment above it.
  - `export function frameworksRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, load?: (tenantId: string | undefined) => Promise<FrameworksResult>): () => Promise<unknown>`
  - `FrameworksResult = { frameworks: ReturnType<typeof evaluateFramework>[]; breaches: { total: number; commissioner_notified: number; subjects_notified: number } }` for RMiT (`RMIT_ORG`) and PDPA (`PDPA`), one `frameworkMeasures` call.
- Permission `report.view`. Tenant user: own tenant. Platform Superadmin: picked tenant gets the full result; no picked tenant → each framework's `{ framework, title, counts }` only and no `breaches`.

- [ ] **Step 1: Failing tests:** `frameworks: own tenant, rows included`; `frameworks: platform superadmin without a pick gets counts only` (no `rows`, no `breaches`); `frameworks: no report.view is refused` (loader not called); `frameworks: failure is a plain error` (`{ error: 'Frameworks failed; answer without it.' }`).
- [ ] **Step 2: Run** `node scripts/test/one.mjs src/kg/sections.frameworks.test.ts` — Expected: FAIL.
- [ ] **Step 3: Implement** in `sections.ts`.
- [ ] **Step 4: Run** the file — PASS; `npm test` — all pass.
- [ ] **Step 5: Commit** `feat(chatbot): frameworks runner (RMiT, PDPA, breach counts)`

### Task 3: Chat tools `get_section` and `get_frameworks`

**Files:**
- Modify: `workers/src/kg/agent.ts` (`GraphCtx`, `ToolSpec.needs`, `TOOLS`)
- Modify: `workers/src/routes/chatbot.ts:109` (wire the runners)
- Test: `workers/src/kg/agent.sections.test.ts`

**Interfaces:**
- Consumes: `SectionName`, `SECTION_NAMES`, `SECTION_SUBREQUESTS`, `sectionsRunner`, `FRAMEWORKS_SUBREQUESTS`, `frameworksRunner` (Tasks 1–2).
- Produces: `GraphCtx.sections?: (section: SectionName, args: { value?: string }) => Promise<unknown>`, `GraphCtx.frameworks?: () => Promise<unknown>`; `ToolSpec.needs` gains `'sections' | 'frameworks'`.
- `get_section`: args `z.object({ section: z.enum(SECTION_NAMES), value: z.string().trim().min(1).max(300).optional() }).strict()`, `cost: SECTION_SUBREQUESTS`, `live: true`, `needs: 'sections'`. Description names each section and when to call it (fix-time targets/SLA; weekly trend; integration status and last sync; "is this IP/domain/hash in our threat feed"; public IPs and blocklists). Result `{ ref: s.book.add(\`section:${section}:${tenant ?? 'all'}\`, <label>, 'section'), ...result }` unless the result has `error`.
- `get_frameworks`: args `{}`, `cost: FRAMEWORKS_SUBREQUESTS`, `live: true`, `needs: 'frameworks'`, ref `frameworks:<tenant|all>`, type `'frameworks'`. Description: RMiT and PDPA requirements with UMEagleEye's figure and status for each, breach register counts.

- [ ] **Step 1: Failing tests** (pattern of `agent.coverage.test.ts`): `get_section: offered only when the route wires it`; `get_section: the section result grounds the answer, cited` (source type `'section'`); `get_frameworks: offered only when wired`; `get_frameworks: cited as frameworks`; `get_section: an unknown section name is refused by the schema` (tool result error, runner not called).
- [ ] **Step 2: Run** `node scripts/test/one.mjs src/kg/agent.sections.test.ts` — FAIL.
- [ ] **Step 3: Implement** in `agent.ts`; wire `sections: sectionsRunner(c.env, chatUser, tenant_id)` and `frameworks: frameworksRunner(c.env, chatUser, tenant_id)` in the `ctx` object at `routes/chatbot.ts:109`.
- [ ] **Step 4: Run** the file — PASS; `npm test` — all pass (the existing subrequest-budget tests stay green).
- [ ] **Step 5: Commit** `feat(chatbot): get_section and get_frameworks tools`

### Task 4: Targeted connector lookups

**Files:**
- Create: `workers/src/lib/integrations/liveQuery.ts`
- Modify (append only): `workers/src/lib/integrations/azure.ts`, `awsClient.ts`, `snipeit.ts`, `workers/src/services/integrationSync.ts`
- Test: `workers/src/lib/integrations/liveQuery.test.ts`, `workers/src/lib/integrations/find.test.ts`

**Interfaces:**
- Produces:
  - `export type LiveQuery = { kind: 'ip' | 'id' | 'name'; value: string }`
  - `export function liveQueryOf(raw: string): LiveQuery | null` — trimmed; allowlist `^[A-Za-z0-9._:-]{1,64}$`; IPv4 → `ip`; `i-[0-9a-f]{8,17}` or a UUID → `id`; else `name`.
  - `export function regionOrder(regions: string[], hint: string | null, max = 4): { read: string[]; unchecked: string[] }` — hint first if it is in `regions`, then stored order, de-duplicated.
  - `findAzure(settings: AzureSettings, assertion: string, q: LiveQuery): Promise<FetchResult>` — token + one VM query + one NIC query, first page only (`$top` 20), at most 3 fetches. `name` matches `name =~` or `computerName =~`; `id` matches `vmId =~` or `id =~`; `ip` queries NICs first (private IP equals), then VMs by the NICs' VM ids.
  - `findInstances(creds: AwsCredentials, account: string, regions: string[], q: LiveQuery, fetcher = fetch): Promise<{ ok: true; records: SourceRecord[]; unchecked: string[] } | { ok: false; error: string }>` — one `DescribeInstances` per region with `Filter.1.Name` = `tag:Name` / `instance-id` / `private-ip-address` and `Filter.1.Value.1` = value, plus the existing state filter; `regions` already ordered and capped by the caller.
  - `findSnipe(settings: SnipeSettings, token: string, q: LiveQuery): Promise<FetchResult>` — one `GET {base}/api/v1/hardware?search=<encodeURIComponent(value)>&limit=5`.
  - `export type IntegrationRow` (the existing private alias in `integrationSync.ts`, now exported) and `findRecords(env: Env, row: IntegrationRow, q: LiveQuery, regionHint: string | null): Promise<FetchResult & { unchecked?: string[] }>` in `integrationSync.ts`, credentials exactly as `fetchRecords` gets them; uploaded kinds → `{ ok: false, error }` without a fetch.

- [ ] **Step 1: Failing tests:** `liveQueryOf refuses injection characters` (each of `a'b`, `a|b`, `a"b`, `a\nb`, `a&b`, `a b`, 65 chars → `null`); `liveQueryOf sorts ip, id and name`; `regionOrder puts the hint first and caps at 4` (6 regions, hint 5th → `read[0]` is the hint, `read.length` 4, `unchecked.length` 2); `findSnipe makes one call with the search encoded` (fake `fetch` via `globalThis.fetch` swap, restored in `finally`); `findInstances sends the right filter per kind and stops at the given regions` (fake fetcher records URLs); `findAzure makes at most 3 calls and puts the name in the KQL where clause` (fake fetch).
- [ ] **Step 2: Run** each new test file with `node scripts/test/one.mjs …` — FAIL.
- [ ] **Step 3: Implement.** Reuse each file's existing parsers (`parseVms`, `parseNics`, `toRecords`, `parseInstances`, `toAwsRecords`, `toRecord`) and the module-private helpers by adding the new functions in the same files.
- [ ] **Step 4: Run** the files — PASS; `npm test` — all pass.
- [ ] **Step 5: Commit** `feat(integrations): targeted live lookups for Azure, AWS and Snipe-IT`

### Task 5: Live lookup runner and `lookup_integration` tool

**Files:**
- Create: `workers/src/kg/integrationLookup.ts`
- Modify: `workers/src/kg/agent.ts`, `workers/src/routes/chatbot.ts:109`
- Test: `workers/src/kg/integrationLookup.test.ts`, `workers/src/kg/agent.integration.test.ts`

**Interfaces:**
- Consumes: `liveQueryOf`, `regionOrder`, `findRecords` (Task 4).
- Produces:
  - `export const LIVE_INTEGRATION_SUBREQUESTS = 8` (STS + 4 regions + integration rows + synced hint + 1 margin)
  - `export interface LookupDeps { integrations(tenantId: string): Promise<IntegrationRow[]>; hint(tenantId: string, q: LiveQuery): Promise<{ integrationId: string; region: string | null } | null>; find(row: IntegrationRow, q: LiveQuery, regionHint: string | null): Promise<FetchResult & { unchecked?: string[] }>; now(): number }`
  - `export function integrationRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, deps?: LookupDeps): (args: { query: string; integration?: 'azure' | 'aws' | 'snipeit' }) => Promise<unknown>`
  - `GraphCtx.integration?:` that function; `ToolSpec.needs` gains `'integration'`.
- Result: `{ source: 'live', integration: { name, kind }, fetched_at: ISO, records: SourceRecord[] (max 5), unchecked_regions?: string[], note?: string }`. Empty `records` with unread regions → `note: 'Not found in the regions read; these were not checked: …'`.
- Rules: Tenant Superadmin only, else `{ error: "Only the organisation's Tenant Superadmin can look up integrations live." }`; Platform Superadmin → same error. Invalid query → `{ error: 'Give one name, IP address or instance id (letters, digits, . _ : -).' }`. Choice: `integration` arg picks the first enabled row of that kind; else the row from `hint`; else the first enabled non-uploaded row; none → `{ error: 'No live integration is set up.' }`. In-memory limit: 10 calls per tenant per 60 s (module-level `Map<string, number[]>`), over it → `{ error: 'Too many live lookups this minute; use the synced data.' }`. A `find` error → `{ error: <its text, max 300 chars>, synced_hint: 'Answer from the synced inventory and say when it was synced.' }`.
- Tool `lookup_integration`: args `z.object({ query: z.string().trim().min(1).max(64), integration: z.enum(['azure','aws','snipeit']).optional() }).strict()`, `cost: LIVE_INTEGRATION_SUBREQUESTS`, `live: true`, `needs: 'integration'`; ref `integration:<kind>:<first record external_id or query>`, type `'integration'`. Description: live state of one VM, EC2 instance or Snipe-IT asset right now (power state, size, region, IPs); for inventory questions use the graph instead.
- Default `deps`: rows from `integrations` (tenant, enabled), hint from `source_records` joined to the tenant's integrations (`removed_at IS NULL`, name case-insensitive equal, or IP in `data->'ips'`, or `external_id` equal; region from `data->'cloud'->>'region'`), `find` = `findRecords(env, …)`.

- [ ] **Step 1: Failing tests** with fake deps: `tenant superadmin only`; `platform superadmin is refused`; `an invalid query never reaches find`; `the integration argument picks that kind`; `the synced hint picks the integration and region`; `aws: unread regions are listed, not reported as not found`; `no live call for a disabled or uploaded integration` (only enabled, non-uploaded rows are candidates; `find` not called; plain error); `the eleventh lookup in a minute is refused` (fake `now`); `a connector error is plain and capped`. Agent tests: `lookup_integration: offered only when wired`; `cited as integration`.
- [ ] **Step 2: Run** both files — FAIL.
- [ ] **Step 3: Implement**; wire `integration: integrationRunner(c.env, chatUser, tenant_id)` at `routes/chatbot.ts:109`.
- [ ] **Step 4: Run** both — PASS; `npm test` — all pass.
- [ ] **Step 5: Commit** `feat(chatbot): lookup_integration reads one resource live from Azure, AWS or Snipe-IT`

### Task 6: New extractors (`kg/extractMore.ts`)

**Files:**
- Create: `workers/src/kg/extractMore.ts` (imports `clip`, `GraphDelta`, `KgNode`, `Row` from `./extract`; own 3-line `node()` helper with role group `analyst`, visibility `company`)
- Test: `workers/src/kg/extractMore.test.ts`

**Interfaces:**
- Produces:
  - `export function withAssetExtras(base: (r: Row) => GraphDelta): (r: Row) => GraphDelta` — when `base` returns a node of type `asset`, adds `props.seenBy: Array<{ kind, ref, lastSeen }>` from `r.seen_by` and `props.identified: { type, vendor, model, os, confidence }` from `identify({ hostname: r.hostname, mac: r.mac_address, macVendor: r.hardware_vendor, osInfo: r.os_info, deviceType: r.device_type, deviceTypeSource: r.device_type_source, inventory: r.id_inventory })` (`lib/identification.ts`, values only, no evidence list), and appends one sentence each to `body` ("Seen by: Azure VMs (Azure), agent." / "Identified as printer by HP, confidence high."). Anything else passes through unchanged.
  - `export function extractDrift(r: Row): GraphDelta` — key `drift:<drift_id>`, type `drift`, title `<hostname or ip> <field> changed`, body with from, to, source, outcome, ISO time; props `{ field, from, to, source, outcome, at, assetKey }`; edge `DRIFT_OF` → `asset:<asset_id>`. No `tenant_id` → empty delta.
  - `export function extractSensors(r: Row): GraphDelta` — `r = { tenant_id, sensors: [{ network, agent_id, agent_name, manual }] }`; one node key `sensors:<tenant_id>`, type `sensor`, title `Discovery sensors`, body one line per network; edges `SENSOR_AGENT` → `agent:<agent_id>`. Empty `sensors` → empty delta.

- [ ] **Step 1: Failing tests:** `withAssetExtras adds seen-by and identification to an asset`; `withAssetExtras leaves a non-asset delta unchanged`; `withAssetExtras with no seen_by adds no seen-by sentence`; `extractDrift builds the node and DRIFT_OF edge`; `extractDrift with no tenant is empty`; `extractSensors one node per tenant with SENSOR_AGENT edges`; `extractSensors with no sensors is empty`; `a secret in a drift value is blocked by safeDelta` (value `AKIA…`-style secret from `redact.test.ts` fixtures → `safeDelta(...).blocked === 1`).
- [ ] **Step 2: Run** `node scripts/test/one.mjs src/kg/extractMore.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — PASS; `npm test` — all pass.
- [ ] **Step 5: Commit** `feat(kg): extractors for seen-by, identification, drift and discovery sensors`

### Task 7: Sync sources and migration 0062

**Files:**
- Modify: `workers/src/kg/sync.ts` (`SOURCES`: `assets` SQL and extract; new `asset_drift`, `discovery_sensors`)
- Modify: `workers/src/kg/agent.ts:362` (`COMPANY_TYPES` gains `drift`, `sensor`) and the `search_graph` / `count_nodes` descriptions (name the two types)
- Create: `workers/drizzle/0062_kg_more_sources.sql`; add the journal entry the way the 0061 commit did (`git show --stat` of it)
- Test: `workers/src/kg/sync.more.test.ts`

**Interfaces:**
- Consumes: `withAssetExtras`, `extractDrift`, `extractSensors` (Task 6).
- `assets` SQL adds (keep every existing column): `device_type_source`, `jsonb_build_object('os', endpoint_inventory -> 'os', 'hardware', endpoint_inventory -> 'hardware') AS id_inventory`, and `seen_by` = `json_agg(json_build_object('kind', s.source_kind, 'ref', COALESCE(i.name, s.source_ref), 'last_seen', s.last_seen) ORDER BY s.last_seen DESC)` from `asset_sources s LEFT JOIN integrations i ON i.integration_id::text = s.source_ref AND i.tenant_id = assets.tenant_id` (only `i.name`). `extract: withAssetExtras(extractAsset)`.
- `asset_drift`: prefix `drift`, pk `drift_id`, SQL joins `assets` for hostname/ip and tenant.
- `discovery_sensors`: prefix `sensors`, pk `tenant_id`, SQL `SELECT tenant_id, json_agg(json_build_object('network', network, 'agent_id', agent_id, 'agent_name', g.name, 'manual', manual_agent_id IS NOT NULL)) AS sensors FROM discovery_sensors JOIN agents g USING (agent_id) WHERE tenant_id = ANY($1::uuid[]) GROUP BY tenant_id`.
- Migration (each statement separated by `--> statement-breakpoint`):
  - `CREATE TRIGGER kg_asset_sources AFTER INSERT OR DELETE ON asset_sources FOR EACH ROW EXECUTE FUNCTION kg_capture('asset_id', 'assets');`
  - `CREATE TRIGGER kg_asset_drift AFTER INSERT OR DELETE ON asset_drift FOR EACH ROW EXECUTE FUNCTION kg_capture('drift_id');`
  - `CREATE TRIGGER kg_discovery_sensors AFTER INSERT OR UPDATE OR DELETE ON discovery_sensors FOR EACH ROW EXECUTE FUNCTION kg_capture('tenant_id', 'discovery_sensors');`
  - Backfill: `INSERT INTO kg_outbox (table_name, row_pk) SELECT … ON CONFLICT (table_name, row_pk) DO NOTHING` for every asset, every drift row and every tenant with sensors.

- [ ] **Step 1: Failing tests:** `sync sources: assets uses withAssetExtras and selects seen_by and id_inventory` (string checks on the exported `SOURCES`, export it as `SOURCES_FOR_TEST` if it is not exported); `sync sources: seen_by takes only the integration name` (SQL has `i.name` and contains neither `settings` nor `secret`); `sync sources: drift and sensors are registered with their prefixes`; `migration 0062 creates the three triggers and the backfill` (reads the SQL file text).
- [ ] **Step 2: Run** `node scripts/test/one.mjs src/kg/sync.more.test.ts` — FAIL.
- [ ] **Step 3: Implement.** Do not run the migration.
- [ ] **Step 4: Run** — PASS; `npm test` — all pass.
- [ ] **Step 5: Commit** `feat(kg): seen-by, identification, drift and sensors in the graph (migration 0062, not applied)`

### Task 8: Knowledge base expansion

**Files:**
- Modify: `workers/src/data/securityKb.json` (append entries), `workers/src/kg/knowledge.ts` (`ALLOWED_SOURCE_HOSTS` gains `www.pdp.gov.my` and any other official host the entries need; list them in the commit message)
- Test: `workers/src/kg/knowledge.expansion.test.ts`

**Interfaces:**
- Entries follow `KbEntry` (`id`, `title`, `tags`, `guidance` ≤ `GUIDANCE_MAX`, `source { name, url }`, `reviewed: '2026-12-08'`). Paraphrased from the source page, read during this task (web fetch); never copied text; no company data.
- Topics (at least 3 entries each): `azure` (VM security baseline, managed identity / federation, NSG basics), `aws` (EC2 hardening, IMDSv2, security groups, IAM roles), `pdpa` (2024 amendments: breach notification, DPO, data portability; PDP standards), `rmit` (technology risk, patching, access control), `snmp`, `printer`, `iot`, `discovery` (CIS Controls 1–2, asset inventory), `sbom` + `license`, `incident-response` (NIST SP 800-61), `sla` (vulnerability fix-time practice, CISA KEV due dates).

- [ ] **Step 1: Failing tests:** `knowledge base has at least 180 entries`; `each expansion topic has at least 3 entries` (the tag list above); `ids are unique`; `PDPA breach question finds a pdpa entry first` (`searchKnowledge('PDPA breach notification commissioner', [], 4)[0].tags` includes `pdpa`); `IMDSv2 question finds an aws entry` ; `every source host is allowed` (already covered by `knowledge.test.ts`; keep the new test to the new entries).
- [ ] **Step 2: Run** `node scripts/test/one.mjs src/kg/knowledge.expansion.test.ts` — FAIL.
- [ ] **Step 3: Research and write the entries.**
- [ ] **Step 4: Run** — PASS; `npm test` — all pass.
- [ ] **Step 5: Commit** `feat(chatbot): knowledge base gains cloud, PDPA, RMiT, device, discovery, SBOM, incident and SLA guidance`

### Task 9: Deploy to staging and apply migration 0062

**Files:** none (operations).

- [ ] **Step 1:** Keep the teammate's files out: `git stash push -u -q -m others -- workers/src/kg/extract.ts workers/src/kg/retrieve.ts workers/src/kg/retrieve.reliability.test.ts`; `npm test` — all pass; `npx wrangler deploy --env staging`; `git stash pop -q`; restore `retrieve.reliability.test.ts` from the backup copy if line endings changed; confirm the three files are byte-identical to the backup (`cmp`). Expected: deploy prints a version id.
- [ ] **Step 2: Stop and ask the user** (and, through them, the teammate) to confirm applying `0062_kg_more_sources.sql` to the staging database. Without the confirmation, skip Step 3; the new tools in Tasks 1–5 work without it.
- [ ] **Step 3:** Apply 0062 to staging only, through the project's guarded path (`guardTarget()`, `assertStagingBranch()`); check the three triggers exist (`pg_trigger`) and `kg_outbox` received the backfill rows.

### Task 10: Measure

**Files:** scratch only (the session scratchpad; not committed).

- [ ] **Step 1:** Extend the scratch `intel.mjs` with 3–4 questions per in-scope section (Dashboard, Inventory incl. "Seen by" and identification, Discovery sensors, Network public IPs, Alerts SLA, Alert rules, Advisories, Threat feed, SBOM, Reports history, Frameworks RMiT/PDPA, Agents, Integrations status, one live lookup), each with the fact the answer must contain.
- [ ] **Step 2:** Run on the free model (watch the daily allowance; stop at evidence-only answers). Run on DeepSeek only when it answers again, within about USD 1.50 of credit; no other paid model.
- [ ] **Step 3:** Report per-section pass counts and the original 20 questions' score against the 8 Dec baseline (15/20 free).

### Task 11 (optional, last): MCP exposure

**Files:**
- Modify: `workers/src/mcp/tools.ts` (add `getSection`, `getFrameworks`, `lookupIntegration` ToolDefs calling the Task 1, 2 and 5 runners with `ctx.user` and `ctx.tenantId`; `access: 'all'`, the runners enforce the finer permissions)
- Test: `workers/src/mcp/tools.sections.test.ts`

- [ ] **Step 1: Failing tests:** `mcp get_section enforces the runner permission` (a viewer gets the role error); `mcp lookup_integration is tenant superadmin only`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement. Step 4: Run** — PASS; `npm test`.
- [ ] **Step 5: Commit** `feat(mcp): section, frameworks and live integration tools for MCP clients`
