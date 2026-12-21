# ISO/IEC 27001 tab, Frameworks → Compliance, and the SLA pages under Alerts (21 Dec 2026)

Asked by the lecturer: ISO/IEC 27001 beside BNM RMiT and the PDPA. Asked by the user: a better name for the
Frameworks page, and Alert rules rewritten in the wording a SOC analyst or manager expects (SLA), not
"fix-time targets". Plan only; no code until the user says go. Three steps, one commit each.

---

## Step 1 — ISO/IEC 27001:2022 tab

### What it is and how it is shown

- ISO/IEC 27001:2022 (with Amendment 1:2024, climate wording only) has clauses 4–10 (the ISMS) and Annex A:
  93 controls in four themes (5 Organisational 37, 6 People 8, 7 Physical 14, 8 Technological 34).
- Certification is an auditor's decision against the organisation's own risk assessment and **Statement of
  Applicability (SoA)**. The tab follows the RMiT and PDPA rule: evidence from live data, no score, never "compliant".
- The standard is paid and copyrighted: controls are cited by number and a short title in our own words, and
  what each asks is paraphrased, never quoted (as for RMiT). Numbers and titles are checked against ISO's public
  Annex A listing before the build, and the date of that check goes in the file header.
- Same mechanism as RMiT and PDPA: a new `workers/src/lib/frameworks/iso27001.ts` exporting `ISO27001: Framework`
  (rows over `Measures`), registered in `routes/frameworks.ts` `FRAMEWORKS`. The page needs no change to show
  the tab (it lists `GET /frameworks`).

### Rows (21 drafted, 16–18 after merging), each over figures we already hold unless marked NEW

| id | Control(s) | Title (ours) | Needs attention when | Link |
|---|---|---|---|---|
| iso_inventory | A.5.9 | Inventory of assets | a computer has no agent, or a connected tool lists a device not seen in 30 days | /inventory?scope=any&gap=no_agent |
| iso_owners | A.5.9 | Each asset has an owner | an asset in My Assets has no owner | /inventory?scope=mine&gap=owner |
| iso_classification | A.5.12 | Assets classified by importance and data | NEW `assets.importance_unset` in My Assets > 0 → partial; PDPA suggestions waiting → attention | /inventory?scope=mine |
| iso_unapproved | A.5.9, A.8.1 | Unknown devices found | a new device is waiting, or a device is missing from the register | /alerts?view=new_devices |
| iso_disposal | A.5.11, A.7.14 | Returned and disposed equipment | a device marked retired, lost or disposed was seen in the last 7 days; partial without a register | /inventory?scope=any&finding=retired_active |
| iso_endpoints | A.8.1 | User endpoint devices protected | a computer has no agent, or the baseline is below target | /inventory?scope=any&gap=settings_issues |
| iso_privileged | A.8.2, A.8.5 | Privileged access and secure sign-in | baseline groups privilege or passwords below target | same |
| iso_malware | A.8.7 | Protection against malware | baseline group endpoint below target | same |
| iso_vulns | A.8.8 | Technical vulnerabilities managed | an exploited vulnerability is open, an OS is unsupported, or an alert is past its SLA | /alerts?view=exploitable |
| iso_vuln_scan | A.8.8 | Networks assessed for vulnerabilities | a network had no full scan in 90 days | /discovery |
| iso_config | A.8.9 | Secure configuration kept | the organisation's baseline is below its target | /inventory?scope=any&gap=settings_issues |
| iso_media | A.7.10 | Removable storage controlled | some computers allow USB storage → partial (as PDPA) | /inventory?scope=any&gap=no_agent |
| iso_crypto | A.8.24 | Disks encrypted | baseline group disk below target | /inventory?scope=any&gap=settings_issues |
| iso_logging | A.8.15, A.8.17 | Logging and clock synchronisation | baseline group logging below target; otherwise partial (device logs, not a central log) | same |
| iso_monitoring | A.8.16 | Monitoring for anomalies | a threat sighting is open; partial when some agents have sightings off | /threat-intel/matches |
| iso_threat_intel | A.5.7 | Threat intelligence | a source failed or is older than 36 h | /threat-intel |
| iso_software | A.8.19 | Software on operational systems known | a computer has no SBOM from the last 2 days | /sbom |
| iso_network | A.8.20, A.8.22 | Network security and segregation | always partial: we map networks, not the intended zones | /network-map |
| iso_incidents | A.5.24–A.5.26 | Security events assessed and handled | a possible compromise is open and not assessed, or past its SLA | /alerts?view=compromise |
| iso_pii | A.5.34 | Privacy and protection of PII | PDPA rows say attention (systems unmarked, suggestions waiting) | /frameworks?framework=pdpa |
| iso_measurement | Clause 9.1 | Monitoring and measurement | info only: % resolved within SLA (30 d), median time to resolve, last Monthly report | /alerts/sla/performance |

(That is 21 lines but iso_inventory/iso_owners and iso_vulns/iso_vuln_scan may be merged at build time if the
table reads too long; target 16–18 rows.)

Header figure, from the rows' controls: **"UMEagleEye shows evidence for N of the 93 Annex A controls"**,
with "partial" counted separately. Adds an optional `controls?: string[]` to `FrameworkRow` (ISO only); the
RMiT and PDPA rows are unchanged.

### Outside UMEagleEye (listed, so the tab is never read as full coverage)

Clauses 4–10 (context, leadership, risk assessment and treatment, SoA, internal audit, management review,
improvement) · A.5.1–5.6 policies, roles, segregation of duties, contacts · A.5.15–5.18 access control and
identity as a process · A.5.19–5.23 suppliers and cloud services · A.5.29–5.30 continuity and ICT readiness ·
A.5.31–5.33, 5.35–5.37 legal, records, independent review, procedures · A.6 all people controls (screening,
awareness, discipline, remote working…) · A.7 physical controls except 7.10 and 7.14 · A.8.11–8.14 masking,
DLP, backup, redundancy · A.8.25–8.34 secure development and testing.

### NEW measure

- `assets.importance_unset`: in My Assets with `criticality_override IS NULL` (automatic importance only).
  One `count(*) filter` in the existing assets query of `services/frameworkMeasures.ts`. No migration.

### Also in this step

- `iso27001.test.ts` (as `pdpa.test.ts`): every row evaluates on `testMeasures`, each status reachable, ids unique
  across all three frameworks (the report's BM titles are keyed by row id).
- Monthly report: an ISO section after PDPA (`reportData.ts` `iso_org`, `reportPdf.js` `frameworkSection`),
  headings and the outside line in EN and BM (`reportText.js` `fw.isoHeading`, `fw.isoOutside`), BM row titles in
  `frameworkRow`. Terms per docs/i18n/glossary-ms.md.
- `scripts/frameworks-probe.ts` prints the ISO tab too.
- Chatbot / knowledge graph: none needed (it reads alerts and assets, not framework rows) — confirm at build.

---

## Step 2 — Frameworks → **Compliance**

- Nav label, page title and page intro say **Compliance**; the tabs stay `BNM RMiT · PDPA · ISO 27001 · Breach register`.
  Intro: "What UMEagleEye can show for the requirements of the regulations and standards you follow…" and keeps
  "evidence for your own assessment, not a compliance rating".
- Route `/compliance`; `/frameworks` (and `?framework=…`) redirects so old links, reports and bookmarks work.
  Every in-app link to `/frameworks…` (PDPA row links, BreachNotice, PersonalDataField, InventoryPage) moves to
  `/compliance…`. The API stays `/frameworks` (internal, no reason to break it).
- Search keywords keep `frameworks rmit pdpa iso 27001 bnm`.
- Report and alert texts that say "Frameworks page" → "Compliance page" / "halaman Pematuhan".

---

## Step 3 — SLA pages under Alerts

Today: one page, "Alert rules", with tiers, a catalogue and "fix-time targets". Nothing says SLA, priority,
breach, response or resolution, which is what a SOC analyst and their manager look for.

### Vocabulary (display only; `lib/alertRank.ts` tiers and `sla_policy` keys unchanged)

| Now | Becomes |
|---|---|
| Tier 1 · Possible compromise | **P1 · Critical** — possible compromise |
| Tier 2 · Exploited | **P2 · High** — known exploited vulnerability |
| Tier 3 · Fix | **P3 · Medium** — fix by severity (critical / high / medium / low targets) |
| Tier 4 · Review | **P4 · Low** — review |
| Fix-time target | **Resolution SLA** |
| Due soon (last quarter of the window) | **SLA at risk** |
| Overdue | **SLA breached** |
| On time % | **SLA compliance** |
| Time to resolve (median) | **MTTR** |

Applied on the Alerts page (badges, the Overdue view → "SLA breached", due column → "SLA due"), the alert side
panel, the Dashboard FixTimeCard, notifications/emails, and both report languages (BM: "SLA" kept;
"Melanggar SLA", "SLA berisiko", "Pematuhan SLA").

### Three sub-pages (nav under Alerts)

1. **SLA policy** — `/alerts/sla`. Reads like a written SLA:
   - Purpose and scope (which alerts, which tenants, who it binds: Tenant Superadmin sets it, analysts work to it).
   - **Priority matrix**: P1–P4 × definition × examples × response target × resolution target × escalation.
   - **Clock rules**: starts when first seen or reopened; stops when resolved; false positive and accepted risk
     are decisions, not fixes, and are left out of SLA compliance; a reopened alert restarts its clock.
   - **Status definitions**: within SLA, at risk (last 25 % of the window), breached.
   - **Escalation**: what UMEagleEye does on breach today (Dashboard, notifications, weekly email, reports) — only
     what really happens, nothing invented.
   - **Targets** (the existing editable card, renamed "Resolution targets"), with the source of each default
     (CISA BOD 22-01, PCI DSS v4.0 6.3.3, RMiT 10.18(b), ISO A.8.8).
   - Policy version line: "Last changed by X on date" from the audit log (`tenant.sla_policy`).
2. **SLA performance** — `/alerts/sla/performance`. The SOC manager's view:
   - Tiles: SLA compliance (30 d), breached now, at risk (next 24 h / 7 d), MTTR, MTTA (if response SLA is in).
   - Per priority table: open, at risk, breached, resolved in period, % within SLA, MTTR.
   - Trend: SLA compliance per week, last 12 weeks.
   - Lists: breached alerts (oldest first) and at-risk alerts, each linking to the alert.
   - Period selector 30 / 90 days. Backed by an extended `services/fixTime.ts` (group by sla key) and a new
     `GET /alerts/sla-performance`.
3. **Detection rules** — `/alerts/rules` (the existing catalogue). Each rule gets a stable ID (e.g. `UEE-CVE-01`),
   default priority, source, auto-resolve behaviour and estimated effort; the tier text moves to SLA policy.

### Response (acknowledge) SLA — DECIDED 21 Dec: included

The database is D1 since the teammate's merge (Postgres schema.ts is legacy; `schemaParity` only needs pg ⊆ d1).

- **Migration** `drizzle-d1/0003_event_acknowledged_at.sql` (drizzle-kit generate from `schema.d1.ts`):
  `events.acknowledged_at` (ISO text, NULL). Back-filled in the same file from the audit log: the first
  `alert_update` by a person at or after the alert's clock start. No Postgres migration (the teammate's 0001/0002
  are D1-only too).
- **When it is set**: in `routes/events.ts` `applyUpdate` / `applyUpdateMany` (every change a person makes:
  status, assignee, note), only when the alert is not yet acknowledged since its clock started (first seen, or
  reopened). Set in app code, not a trigger: `scripts/d1/postload.sql` is generated by the teammate's tool.
  Automatic closes (scans, updates, register) never acknowledge: they are not a response.
- **Targets**: `sla_policy` keys `ack_p1…ack_p4` in `lib/alertRank.ts` beside the resolution keys, same storage,
  validation and audit. Defaults P1 1 h, P2 4 h, P3 24 h, P4 72 h (common SOC practice; editable).
- **SQL** in `lib/priority.ts`: `ackKeyExpr` (by tier), `ackHoursExpr`, `ackDueAtExpr`, `ackStatusExpr`
  (acknowledged / on_track / at_risk / breached), as the resolution ones.
- **Response compliance**: alerts whose clock started in the period and that a person acknowledged, or that are
  still open and unacknowledged past the target (breached). Alerts closed automatically before anyone responded
  are left out. MTTA = median clock start → acknowledged.

### Server work (step 3a)

- `GET /events/sla-performance?days=30|90[&tenant_id]` (alert.view): per priority P1–P4 — open, at risk,
  breached (resolution), response breached, resolved in period, % resolved within SLA, % responded within SLA,
  MTTR and MTTA medians; weekly resolution SLA compliance for 12 weeks; the oldest 50 breached and the open
  alerts at risk in the next 24 h.
- Alert list / detail: `priority` (P1–P4), `ack_due_at`, `ack_status`, `acknowledged_at` beside `due_at`.
- `GET /tenants/:id/sla-policy`: adds `last_changed` (who, when) from the audit log.
- Server texts: "overdue" → "past SLA" in notifications, weekly email, report story, assistant tools.

### Pages (step 3b)

- Nav under Alerts: **SLA policy** (`/alerts/sla`), **SLA performance** (`/alerts/sla/performance`),
  **Detection rules** (`/alerts/rules`, the catalogue with rule IDs).
- `FixTargetsCard` → SLA targets: response and resolution columns per priority.
- Vocabulary sweep (table above) in AlertsPage, alertMeta, triageViz, FixTimeCard, WeeklyCard,
  RemediationAndTrend, reportText/reportPdf (EN + BM).

### Release note

Staging D1 needs the migration applied **before** the Worker that reads `acknowledged_at` is deployed. The
user's Cloudflare token has no D1 permission (error 7403), so the user adds D1 Edit to the token or the
teammate applies it: `npx wrangler d1 migrations apply umeagleeye-staging --env staging --remote`.

---

## Step 4 — Custom API connector (Integrations)

Asked: "let the end user decide what tool to connect, then with the key being fed, our system connects to that tool
and starts reading and feeding data". Today only the built-in connectors exist (Snipe-IT, Azure, AWS, plus the
spreadsheet upload). The built-in ones stay as the one-click way; a **Custom API** connector covers any other tool
that has a REST API answering JSON.

### What it reuses (no migration)

- `integrations` row: `kind = 'custom'`, `settings` (JSON, not secret), `secret` (the key or password, sealed by
  `lib/secretBox.ts` like Snipe-IT's token, shown back only as a hint).
- Every connector turns its tool's data into `SourceRecord` (`lib/integrations/types.ts`); from there the nightly
  sync, matching to assets, "Seen by", the four cross-checks, records list and Compliance figures are unchanged.
- The spreadsheet's column-name aliases (`lib/spreadsheet.ts` ALIASES, STATUS, TYPES: "Serial No.", "Assigned to",
  "Deployed"…) move to a shared `lib/integrations/fieldMap.ts` and serve both: the custom connector suggests a
  mapping from the tool's own key names the same way.

### What a person enters (Integrations › Add › Custom API)

1. **Connection**: a name; the URL of the list endpoint (`https://assets.example.com/api/v2/assets`); how to sign
   in: **Bearer token**, **API key in a header** (header name + key), or **Basic** (user name + password).
2. **Test and map**: UMEagleEye reads the first page and shows what came back:
   - where the list of devices is in the answer (auto-detected: the top-level array, or the first array of objects
     such as `data`, `results`, `assets`; editable as a path like `data.items`);
   - each of our fields (name, serial, asset tag, MAC, IP, owner, location, status, OS, model, manufacturer, device
     type, last seen, ID) with the tool's key suggested from the aliases, changeable from a dropdown of the keys
     found (nested ones shown as `assigned_to.name`);
   - a preview of 5 devices as UMEagleEye will store them, and which field is the record's **ID** (required: it is
     what makes "the same device" across syncs).
3. **Pages**: none / `page` + page size / `offset` + `limit` / "next link" in the answer (path such as
   `links.next`, `next`) / RFC 8288 `Link` header. Auto-detected where obvious.
4. **What the list means** (`settings.category`): *Asset register* (lists everything the organisation owns: a device
   missing from it is "Not in any register", as Snipe-IT) or *Other source* (a partial list: adds evidence, no
   absence finding). Then save; it syncs nightly with the others, or now with Sync.

### Safety (the Worker fetches a URL a person typed)

- `https://` only; a host name, never an IP literal, `localhost` or internal suffixes (the same rule as
  `snipeUrlError`, moved to a shared `urlRules.ts`); no user name or password in the URL; redirects refused.
- GET only; the header name allow-listed (letters, digits, `-`; never `Host`, `Cookie`, `Content-*`, `X-Forwarded-*`).
- Per page: `readCapped` (8 MB); in all: `MAX_RECORDS` (20,000) and at most 40 pages a sync (the Worker's
  subrequest budget), with "stopped at 40 pages" said in the sync result, never silently.
- Only the mapped fields are kept; the raw answer is never stored or shown beyond the 5-device preview.
- Only the Tenant Superadmin adds or edits one (as today); every change is audited (`integration.*`).

### Server work

- `lib/integrations/custom.ts` (pure where possible): settings check and clean, records-path and key discovery,
  value at a path, mapping a JSON object to a `SourceRecord`, pagination step, `fetchCustom` / `previewCustom`.
- `lib/integrations/fieldMap.ts`: the aliases and value parsers shared with `spreadsheet.ts` (which keeps its tests).
- `registry.ts`: `custom` connector entry; `category` read from the row's settings where today it is per kind
  (`registerKinds()` becomes a SQL condition on kind + settings, used by the cross-checks).
- `routes/integrations.ts`: `kind: 'custom'` in create/patch; `POST /integrations/preview` (a connection + mapping
  not yet saved → first page: detected path, keys with sample values, 5 mapped devices, errors).
- `services/integrationSync.ts`: `custom` in `fetchRecords`; live lookups for the assistant: `list` reads the first
  page; `find` says "this tool cannot be searched live" (no search parameter is known for an arbitrary API).
- Tests: mapping (nested keys, arrays of MACs/IPs, numbers as text), every pagination kind against a fake fetch,
  the URL and header rules, caps (40 pages, 20,000 records, 8 MB), secrets never in settings or responses, the
  register/other category in the cross-checks, a D1 route test for create → preview → sync.

### Page work

- Integrations › Add: a **Custom API** tile beside Snipe-IT / Azure / AWS / Spreadsheet, a 3-step form
  (Connection → Test and map → Save) in the side panel, and the custom connector's card shows its mapping and the
  pagination in its details.

### Evaluation (FYP)

- A small public JSON asset list (no sign-in) and NetBox's REST API (token header, `results` + `next` link) as two
  real shapes; each mapped from the form alone, synced, and its devices matched to the inventory on staging.

### Not in step 4 (said on the page)

OAuth 2.0 sign-in (client credentials), GraphQL or POST-only APIs, XML answers, tools only on the internal network
(they need the network agent). Each is a later step if asked for.

## Order, tests, release

1. Step 1 (ISO) → tests, typecheck, build, staging deploy, probe → user commits.
2. Step 2 (rename) → same.
3. Step 3 (SLA) → same; migration only if the response SLA is chosen.
Production only after the user approves.

## Decisions (21 Dec)

Compliance; 18 ISO rows; P1–P4 everywhere; response SLA included.
