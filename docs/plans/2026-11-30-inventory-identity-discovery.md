# Inventory, device identity, change tracking, criticality and discovery: redesign plan

Status: **plan only, no code** (30 Nov 2026). Follows the integrations plan (`2026-11-28-inventory-integrations.md`)
and the Frameworks / PDPA / BM plan (`2026-11-29-frameworks-pdpa-bm.md`).

**Revised 30 Nov after the user's answers:** drift detection keeps its name (it is in the AP1 report) but gets the
"record every change, alert on the ones that matter" design, and every alert type it raises stays the same
(Part 3, impact check in 3.3). Criticality stays automatic for every asset and is shown on screen as an
**Importance** level without the number (Part 4). *My Assets / Discovered* names kept (D3). Discovery sensor
chosen automatically (D5). D1 / D2 recommendations in Part 11.

Goal: make the asset side of UMEagleEye a real **AI-driven CAASM** (one trusted, correlated inventory built from
many sources, with the gaps turned into findings) and make it **easy to understand for an SME IT person**.

The review covered six areas. Each part below gives what the code does today (with file references), what is
wrong, and the redesign. Part 10 gives the build order; Part 11 lists the decisions the user must make first.

---

## Part 0: What a CAASM must do, and where UMEagleEye stands

| CAASM job | Today | After this plan |
|---|---|---|
| **Collect** from many sources | Agents, own scans, passive, network agent; Azure + Snipe-IT read but kept apart | Every source, including the organisation's own register and spreadsheet, feeds one inventory |
| **Correlate** into one record per device | Six different matching rules in six places; duplicates use a seventh | One identity rule set, used by every path and by duplicate review |
| **Show provenance** | One overwritten `source` column ("last seen by") | Every asset lists which sources saw it and when, and which source each key field came from |
| **Find gaps** | 4 integration checks, several "stale" and "no agent" definitions | One set of coverage findings with one definition each |
| **Prioritise** | Criticality fully automatic from technical guesses only | Still automatic, now also from personal data, the register's category, the computer's role and software; a person may override |
| **Track change** | Drift baseline (shown as plain "Baseline", which clashes with the security baseline), ports and a few fields | Drift detection kept and widened: drift history per asset, the agent's own ports and admin accounts, clear "drift baseline" naming |
| **Discover the unmanaged** | Discovery is a side job of the host agents; nothing scheduled | A discovery role per network, scheduled scans, better agentless identification |

The AI in "AI-driven" is used today for device descriptions, advisories, the assistant and reports. This plan adds
AI where it helps the inventory itself (Part 8), always as a **suggestion a person confirms**, never as a silent
change, and with an accuracy measurement for the final report.

---

## Part 1: The inventory the organisation feeds itself

### 1.1 Today

- One `assets` row per device (`workers/src/db/schema.ts:231-309`). `ip_address` is **NOT NULL** (`:236`), so a
  laptop that only exists in a register, or a SaaS item, cannot be an asset.
- No columns for serial, asset tag, location, department, tags, lifecycle status or business importance. The
  serial lives only inside the agent's inventory blob (`services/integrationSync.ts:54`). `owner` is free text.
- Integrations (Azure, Snipe-IT) are stored in `source_records` and **never create or change an asset**
  (agreed in v1-lite so no score moved). Their owner, location, asset tag and status are never used.
- Manual add (`routes/assets.ts:812-950`) needs an IP and offers 5 fields. CSV import (`:1352-1573`) is keyed on
  IP and has a bug: on a matched row it **always** sets the device type (locked as "manual") and the
  internet-facing flag (`:1500-1506`), so an empty cell wipes an agent-confirmed server to "unknown".
- No bulk edit, no lifecycle (assets live until deleted by hand), no retention of old addresses or identifiers.
- **Bug:** a computer with the agent is created with `inMyAssets: false` (`routes/agents.ts:857`), so it lands in
  *Discovered*, while the comment just below says "an agent is installed by IT, so its computer is a managed
  device by definition".

### 1.2 Redesign: the organisation's own list becomes a source like any other

The organisation can tell UMEagleEye what it owns in four ways, all treated the same way: **as a source**, kept
with its own record, matched with the identity rules (Part 2), and checked against what our sensors see.

| Way | For whom | How |
|---|---|---|
| **Connected tool** (live API) | Has Snipe-IT, GLPI, Intune, Google Workspace, AWS, Azure… | As today, but its devices now **become assets** (see 1.3) |
| **Spreadsheet** (the existing *Import CSV*, upgraded) | Keeps the asset list in Excel, which most SMEs do | Same button. The upload is remembered as a source. Re-uploading shows new / changed / removed rows before applying. IP optional; new columns serial, asset tag, location, department, status. Empty cells never overwrite (fixes today's bug) |
| **Add asset** form | One-off items | Same fields; IP optional |
| **Bulk edit** on the Inventory list | Setting owner, location, department, status (or a criticality override) for many at once | Select rows, choose field, set value |

**CSV import already exists** (`POST /assets/import`, *Import CSV* on the Inventory page), but today it is a
one-time copy into assets: it forgets where the rows came from, needs an IP, has few columns, cannot tell when a
row was removed from the list, and overwrites good values with empty cells (`routes/assets.ts:1500-1506`). The
plan upgrades it rather than adding a second feature (**D2**). It also covers tools that have no connector yet
(export from the tool, upload the file). The earlier decision "retrieved live, not imported from files" (28 Nov)
was about integrations and still holds for them.

### 1.3 Records from tools become assets

Change the v1-lite rule "a record only a tool knows about is not made into an asset":

- A device listed by a **register, MDM or cloud** source becomes an asset with state **Listed, not seen yet**.
  It counts in the inventory and in coverage ("registered but never seen" is exactly the finding a CAASM shows).
- It does **not** count in security scores until a sensor has seen it (no data = not scored, the same fairness
  rule as unreadable checks).
- Each connection has a switch "Add its devices to the inventory" (default **on** for registers, MDM and cloud;
  off for anything else). The current *Listed only* tab becomes a filter of the inventory, not a separate list.
- UMEagleEye still **never scans an address only because a tool listed it** (integrations plan §2.1).

### 1.4 Asset fields (data model)

New or changed columns on `assets` (migration, backfilled):

| Field | Notes |
|---|---|
| `ip_address` | becomes nullable (registered-only assets, phones away from the office) |
| `serial_number`, `manufacturer`, `model` | from agent, register, MDM; matched (Part 2) |
| `asset_tag` | register / spreadsheet |
| `location`, `department` | register / spreadsheet / manual; the network location (switch port) stays separate |
| `owner_user_id` + `owner` | link to a UMEagleEye user when the e-mail matches, else text |
| `tags` | free tags (text array) |
| `lifecycle` | `in_use` · `in_stock` · `in_repair` · `retired` · `lost` · `disposed` (default `in_use`) |
| `criticality_override`, `criticality_override_reason` | optional hand-set criticality (Part 4); null = automatic |

Lifecycle effects: `retired`, `lost` and `disposed` assets leave the scores and counts. If one is still seen on the
network, that raises the existing **Retired but active** alert (now also for assets retired by hand, not only
by a register).

### 1.5 One "Sources" view per asset

Replace the single overwritten `source` column with a small table `asset_sources`:
`(asset_id, source_kind, source_ref, first_seen, last_seen)`, where `source_kind` is one of `agent`,
`active_scan`, `passive`, `network_agent`, `integration`, `spreadsheet`, `manual`, and `source_ref` is the
agent, connection or upload id.

- Written once per source per day at most (an upsert that only touches `last_seen` when the day changes), so it
  adds almost no database load: this matters while Neon compute is limited.
- The asset page shows **Seen by**: chips such as *Agent · Scan · Snipe-IT · Spreadsheet*, each with its last-seen
  time. The Inventory **Source** column shows the same chips, and its filter becomes "Seen by" with every kind.
- The asset's **state** comes from it (integrations plan §2.4): **Confirmed** (a sensor and a list agree),
  **Seen only**, **Listed only**, **Manual only**.
- `source_records` stays as the store of what each tool said; `asset_sources` is the index of who said anything.

**Field provenance:** a jsonb `field_origin` on the asset, `{ hostname: { from: 'agent', at }, owner: { from:
'snipeit', at }, … }`, for the fields that several sources can set (hostname, MAC, serial, OS, owner, location,
device type, lifecycle). The trust order is the table in the integrations plan §2.3, kept in one file
(`lib/fieldTrust.ts`) and used by every write path. The asset page shows a small "from Snipe-IT" under each field,
and disagreements stay visible (the amber cells in `SourcesSection.jsx` today).

### 1.6 "My Assets / Discovered": names kept, meaning fixed

The tab names stay (**decided 30 Nov, D3**). Today *Discovered* mixes "found by a scan, nobody has looked" with
"agent computers" (the bug above). New rule for what goes where:

- **My Assets**: has the agent, listed by a connected register / MDM / cloud, in the spreadsheet, added by hand,
  or added by a person from Discovered. All of these arrive in My Assets automatically.
- **Discovered**: found only by our scans or passive listening, and nobody has added or dismissed it yet. This is
  the shadow-IT queue; each row offers *Add to My Assets*, *Not ours / ignore* and *Merge with…*, and the tab
  shows a count of devices waiting.

The column stays `in_my_assets` (no rename in the database).

### 1.7 Lifecycle and staleness: one definition

Today there are three: `gap=stale` = not scanned for 7 days (`routes/assets.ts:241`), *Not seen* = 30 days
(`lib/sourceChecks.ts`), new-device alerts closed after 14 days unseen (`services/alertHygiene.ts:11`).

- One measure: **Last seen** = the newest `last_seen` across all sensor sources (agent, scans, passive, network
  agent). Shown everywhere with the same words; "Last scanned" goes away.
- **Not seen for 30 days** is the single "stale" finding (tenant setting, 7-90 days).
- A *Discovered* device not seen for 30 days is archived automatically (hidden, restorable for 90 days, then
  deleted). My Assets are never removed automatically: they show as stale and the owner decides (*Mark
  retired*).
- Retention for `asset_addresses` (ended rows) and `asset_identifiers`: kept 1 year after they end.

### 1.8 Connector framework

Today a new connector touches about 8 hard-coded places (`lib/integrations/types.ts`, `services/integrationSync.ts`
`fetchRecords`, `routes/integrations.ts` settings and secret handling, `REGISTER_KINDS`, two frontend maps).

- One registry `lib/integrations/registry.ts`: per kind its **category** (register, MDM, cloud, RMM), the settings
  form fields, whether it has a secret, `fetch()`, and which fields it is trusted for. Routes, sync, checks and
  the frontend read from it (the frontend through `GET /integrations/kinds`).
- Sync per connection as its own queue message (no 20k-in-memory, one-tenant-after-another limit).
- Re-match immediately when an agent registers or a merge happens, not only at the next nightly sync.
- **Next connectors**, in the order SMEs are likely to have them: **Microsoft Intune + Entra ID** (most SMEs have
  Microsoft 365), **Google Workspace devices**, **AWS EC2**, then **GLPI and on-premises Snipe-IT through the
  network agent** (a relay for LAN-only tools). Each one is a single file plus a registry entry.

---

## Part 2: One identity rule set (device matching and duplicates)

### 2.1 Today: seven answers to "is this the same device?"

| Path | Key order today | Ties |
|---|---|---|
| Scan ingest (`lib/identity.ts:180-271`) | agent NIC MAC › global MAC › ended global MAC › private MAC same net › name + rotated MAC › host key same net › IP same net | newest |
| Agent inventory (`lib/endpointInventory.ts:144-171`) | bound › hardware UUID › OS install id › MAC (any history) › **hostname on any network** › IP | silently "best" |
| Integrations (`lib/sourceMatch.ts`) | hardware UUID › serial › global MAC | ambiguous = no match |
| Network topology (`lib/networkTopology.ts:121`) | IP › MAC | first hit |
| Network agent host (`lib/networkAgentHost.ts`) | MAC › IP | must be unique |
| Manual / CSV (`routes/assets.ts:846, 1487`) | MAC › unscoped IP (CSV skips the agent-MAC rule) | newest |
| Duplicates (`lib/duplicates.ts:105-358`) | its own rules: hostname with seen-spans, host key only *across* networks, no IP, no serial | — |

Consequences found in the code:
- Hostname alone never matches in ingest (`identity.ts:172`) but does in agent binding, on any network.
- **Serial number** is collected by all three desktop agents but used only by integrations.
- Two different "generic hostname" lists (`identity.ts:81-95` vs `hostnames.ts:15-28`): "MacBook-Pro" is generic
  for duplicates but not for agent binding.
- A manually added IP never matches a scanned device on the same IP (`ipScopeCond` ⇒ `network_key IS NULL`).
- The slow scan path has no name-rotation rule and passes no `ownIps` (`routes/scans.ts:138, 1311-1382`).
- "Possible duplicate" (router/server seen on two networks) and the VM-clone conflict are **only logged**.
- Android: the hash of ANDROID_ID is the only strong key; after a reset the hostname "Samsung SM-A546E" can bind a
  second phone of the same model to the first one.
- The network agent stores its own MAC as an agent identifier without checking it is a real (global) MAC
  (`routes/network.ts:107`).
- Network keys are IP-subnet only: two offices both on 192.168.1.0/24 share one key (`identity.ts:216-219`).

### 2.2 The standard: evidence strength

One module `lib/identityEvidence.ts` defines every key once, with its strength and how to clean it:

| Strength | Keys | Cleaning |
|---|---|---|
| **Strong** | hardware UUID (SMBIOS / cloud VM id), serial + manufacturer, cloud instance id, OS install id, agent binding | placeholders and junk serials dropped (today's lists merged) |
| **Medium** | global physical MAC, a tool's own record id (once linked) | shared virtual MACs (VRRP, HSRP, VMware host-only, NLB…) dropped |
| **Weak** | private MAC on the same network, host key on the same network, specific hostname, IP on the same network | one generic-name list (merged), network-scoped |

Rules, the same for every path:
1. **Conflict wins first.** Two different strong keys of the same kind (two hardware UUIDs, two serials from the
   same maker) mean two devices, never merged (today's VM-clone guard, now everywhere, including Android
   `os_install_id`).
2. **Match** on one strong key, or one medium key without a conflict, or **two weak keys together** (for example
   private MAC rotated + same hostname on the same network; host key + IP on the same network).
3. **Never** match on hostname alone, or on IP alone when both sides have a different MAC.
4. **IP only** (no MAC on either side, common for scans across a router): match only if the candidate is the
   current holder of that IP on that network and nothing conflicts; mark the match *weak* so duplicate review can
   undo it.
5. **Ambiguous** (one key, several assets): no automatic match anywhere; a **review item** is created instead
   (persisted, shown in duplicate review). Today agent binding picks "best", integrations refuse, topology takes
   the first.

Every path (scan fast and slow, agent, phone, network agent host, topology, integrations, spreadsheet, manual)
calls `resolveIdentity(observation, candidates)`, which returns `{ assetId | null, strength, reasons[],
review? }`. The paths keep their own data loading; only the decision is shared.

### 2.3 Duplicates use the same engine

`findDuplicateGroups` becomes "run the evidence rules on pairs of existing assets":
- **Safe to merge** = they share a strong or medium key and nothing conflicts.
- **Check first** = only weak evidence, or the review items from rule 5, or a router/server on two networks.
- Each group says **why** in plain words: "Same serial number (from the agent and Snipe-IT)", "Same hostname
  *jo-laptop* on the same network, never online at the same time".
- Serial numbers and integration records become evidence (today they are not).

### 2.4 Merge that can be undone

Today merge hard-deletes the losers, drops analyst fields (`internet_facing_override`, `personal_data`,
`network_location`…, `lib/merge.ts:11-44`), unlinks `source_records`, `network_links` and `breach_register`
(`SET NULL`), keeps only one current address (breaks multi-NIC), and `POST /assets/merge` accepts any assets.

- **Soft merge:** the merged asset is kept as a tombstone (`merged_into`, hidden) for 30 days with the list of
  moved rows; **Undo merge** on the survivor's page puts them back. After 30 days the tombstone is deleted.
- Carry every field with the field-trust rules (Part 1.5), including personal data (keep the stricter of the
  two), the internet-facing override and network location.
- Move `source_records`, `network_links`, `breach_register` and `asset_sources` to the survivor.
- Keep all current addresses whose MAC differs (multi-NIC).
- A manual merge of assets with **no shared evidence** asks for a typed reason and says so in the audit log.

### 2.5 Network key per site

Add the gateway's MAC to the network key (the pending "item 5" of the alert follow-ups): two offices on
192.168.1.0/24 behind different routers get different keys, so IP-based matching and coverage stop mixing them.
Existing keys are kept; new ones gain the suffix only when two different gateways are seen on one subnet.

### 2.6 Tests

Today: 3 + 3 + 4 identity tests; the scenario scripts (`scripts/identity-demo.ts`, `duplicates-demo.ts`,
`machine-identity-demo.ts`, `endpoint-inventory-demo.ts`) are not in `npm test`, and duplicates and merge have
no tests. Move every scenario into one **golden table** test (`identityEvidence.test.ts`): each row = two
observations + expected decision, run against `resolveIdentity` *and* the duplicate engine, so the two can never
disagree again. Add `merge.test.ts` (including undo). This table is also the evaluation for the report
(precision of automatic merges, number sent to review).

---

## Part 3: Drift detection (kept, widened)

### 3.1 Today

- `assets.baseline_state` (`schema.ts:270`): a snapshot of ports, OS version, hostname, MAC, internet-facing,
  device type and SNMP sysDescr; packages stored but **not compared**. No history.
- Alerts (`services/drift.ts:260-379`): new port (from active scans only), OS downgrade, and five attribute
  changes. Software changes from the agent are synced silently; the agent's own listening ports are ignored.
- **Same word, two features:** the asset page has a section "Baseline" (this snapshot) and "Security baseline (BNM
  RMiT)" (the CIS checks), and the API returns `baselineState` and `baseline` side by side. In Malay both are
  "garis dasar".
- **Bug:** *Set baseline* (`routes/assets.ts:1216-1224`) stores `ports_known: true` even when the asset was never
  actively scanned, so the first scan raises an alert for every open port.
- Accepting an alert re-baselines one field, but the dialog says "the current state becomes the approved
  baseline" (`AlertsPage.jsx:695`). *Set baseline* has no audit log. False-positive suppression never expires.
- Stale text: Settings says the audit runs "Every 15 minutes" (`SettingsPage.jsx:395`); it runs every 6 hours
  plus after scans and inventory. The asset page section shows only ports, packages and OS, not the other
  fields it compares.

### 3.2 Redesign: keep drift detection, widen it, name it clearly

Drift detection stays as described in the AP1 report: a per-asset **drift baseline**, compared every 6 hours and
after every scan and agent upload, raising drift alerts.

The first version of this plan proposed a "Changes" design: every change recorded in a timeline, and alerts only
for the changes that matter. **Decided 30 Nov: that design replaces today's drift internals, under the name
"drift".** It is the better architecture: today a change that raises no alert leaves no trace, and the snapshot
compares too little. Nothing below is lost from the "Changes" version except the name. What changes:

- **Naming only on screen.** The asset section "Baseline" becomes **Drift baseline**, *Set baseline* becomes
  *Set drift baseline*, and the Alerts view stays "Drift to review". "Security baseline" stays the RMiT checks.
  Malay: "garis dasar hanyutan" vs "garis dasar keselamatan". The column `baseline_state`, the API field and the
  alert types do not change.
- **Drift history on each asset** (new table `asset_drift`: field, old value, new value, which source saw it,
  when, and what happened: *alerted*, *accepted*, *recorded only*). Today a change that raises no alert is
  invisible; the history shows every one. Written only when something changes, so it adds little database load.
- **What is compared** (new rows in bold):

| Change | Alert | Alert type (unchanged where it exists) |
|---|---|---|
| New open port seen by a network scan | yes, severity as today | `port_opened` |
| **New listening port reported by the agent on its own computer** | yes, same rules | `port_opened` (marked "reported by the agent") |
| Became internet-facing | yes, critical | `config_change` |
| OS downgrade | yes | `version_downgrade` |
| MAC, hostname, device type, firmware | yes, as today | `config_change` |
| **New local administrator account** (agent) | yes, medium | `config_change` with attribute `local_admins` |
| **Software installed or removed** (agent) | history only; watchlist and known-exploited CVEs already alert | — |
| OS upgrade | history only (as today, the baseline moves) | — |

  Using the existing types means no database enum change, and alert ranking, the dashboard, reports, the RMiT
  page, advisories, the assistant and the Malay alert texts all keep working without edits (see 3.3).
- **The agent's listening ports are learned first.** The first upload after the release fills the drift
  baseline's ports from the agent without alerts, the same "learning, not drift" rule used today for the first
  active scan and the first SBOM (`services/drift.ts:143-151`, `lib/ingest-plan.ts:345-366`). Without this,
  every managed PC would raise one alert per open port on release day.
- **Accept** on a drift alert keeps accepting that one field (as today), and the dialog says so ("Port 3389
  becomes part of the drift baseline"). *Set drift baseline* lists what will be accepted before confirming and
  writes an audit entry.
- **Fix the *Set baseline* bug:** ports count as known only if an active scan or the agent reported them.
- **False-positive suppression** shows on the asset's drift history and expires after 180 days.
- The asset's Drift baseline section shows every compared field (today it hides hostname, MAC, exposure, device
  type and firmware).
- Correct the Settings text ("Every 15 minutes" → "Every 6 hours and after each scan and agent upload") and the
  confirmation text that lists packages, which are not compared.
- Retired types (`port_closed`, `version_upgrade`, `new_package`, `removed_package`): removed from filters and
  the New-alert lists only. Their labels stay, because closed alerts of those types are kept 365 days and still
  appear in reports and history.

### 3.3 Impact check: what else uses drift

Checked in the code (30 Nov). The drift alert types are read by:

| Area | File | Effect of 3.2 |
|---|---|---|
| Alert ranking and fix-time targets | `lib/alertRank.ts`, `lib/priority.ts` | none: same types; agent-reported risky ports rank like scanned ones (intended) |
| Dashboard "Exposure and changes", change counts | `routes/dashboard.ts:101`, `dashboard/ExposureAndChanges.jsx` | counts include agent-reported ports and admin changes (intended); wording "new open ports" still true |
| Monthly / Executive report story, new-port count | `services/reportStory.ts:63-72, 142` | none for types; needs one text for attribute `local_admins` (EN + BM) |
| RMiT Frameworks page ("ports opened") | `lib/frameworks/rmitOrg.ts:22` | the figure rises once agent ports are counted: correct, but the release note must say so |
| AI advisories, urgency | `lib/advisoryKit.ts:215-255`, `services/advisory.ts` | `port_opened` text uses "seen by a scan"; add "reported by the agent" wording |
| Concerns / assistant | `lib/concerns.ts:44-50`, `kg/detection.ts`, `kg/*` | none |
| Alert texts in Malay and English | `common/alertMeta.jsx`, `common/WhyAlert.jsx`, `utils/reportText.js` | one new label for `local_admins` (EN + BM); "Baseline" wording |
| Run drift check permission | `lib/actions.ts:74` (`scan.drift.run`) | none |
| Alert hygiene, unseen devices | `services/alertHygiene.ts` | none |
| Asset merge | `lib/merge.ts` | merge must also move `asset_drift` rows (Part 2.4) |
| Ingest and agent upload | `lib/ingest-plan.ts`, `routes/scans.ts`, `routes/agents.ts:922-925` | agent upload passes its listening ports and admins to the drift check (data already sent, no agent change) |
| AP2 deck | "Per-asset baseline snapshot; drift checked every 6 h and on every agent upload" | still true |

Tests to extend: `services/drift.test.ts` (agent ports learned then alerted, admins), `lib/alertRank.test.ts`
(agent-reported port), report text tests for the new attribute.

---

## Part 4: Criticality (automatic, better inputs, shown as "Importance")

### 4.1 Today

- `lib/criticalityV2.ts` (1-10): device type base (network 6, server 5, IoT 4, others 3) + domain controller +2
  + internet-facing +2 + risky ports (up to +2) + database port +1 + 10 or more ports +1 + hostname words
  (prod/db/gw +1 each, dev/test −1). **Always automatic, no override** (`routes/assets.ts:1038`).
- No business input: the PDPA personal-data flag on the same row does not count. The same server scores
  differently depending on how many ports a scan happened to see.
- "Critical" means ≥8 in the backend (posture, advisories, KG rules, exposure rules) but ≥9 in the badge.
- The edit dialog says criticality uses "owner" (`AssetModals.jsx:245`); v2 does not. The badge has a dead
  "Drag slider to override" text. v1 (`lib/criticality.ts`) is still imported behind `model === 1`.
- Port lists are defined four times with different contents (`criticality.ts`, `criticalityV2.ts`,
  `exposure.ts` `RISKY_PORTS`, `exposureRules.ts` `ADMIN_PORTS`).
- Other scores users confuse with it: the asset "posture" (0-100, hidden for most computers), the organisation
  "Security posture" (from alert counts, and lowered just by having many important assets), the CVE "risk
  score" and the alert "risk score" within a tier (two different numbers with one name).

### 4.2 Redesign: criticality v3, still automatic for every asset

Criticality keeps its name, its 1-10 scale and its place in every formula (risk score, alert ranking, exposure
weighting, advisories, the RMiT page). Nobody has to score assets by hand: every asset is scored automatically,
as today. What changes is **what the automatic score looks at**, so it reflects the business and not only open
ports:

| Input | Today | v3 |
|---|---|---|
| Device type | base 3-6 | same |
| Role | domain controller +2 | domain controller +2; **from the agent's software and services:** database server, web server, mail server, file server, backup server, **accounting / payroll / POS software common in Malaysian SMEs** (+1 or +2 each, capped) |
| Personal data (PDPA field) | not used | **+1 personal, +2 sensitive** (the value a person set; suggestions do not count) |
| Register | not used | the register's category (server, network) fills the device type when nothing better is known; retired / disposed assets are not scored |
| Internet-facing | +2 | same |
| Open ports | up to +4 from scanned ports | same rules, from the **shared port list**, and also the agent's own listening ports (a managed server no longer scores low just because no scan reached it) |
| Hostname words | ±1 | same |
| AI | not used | for assets whose role is still unknown, the AI names a likely role from the evidence ("point-of-sale terminal", "NAS"), which counts as a **low-confidence role** in the formula and is labelled "AI-inferred" (Part 8) |

- **On screen it is "Importance", a level, not a number (decided 30 Nov).** Users see **Importance: Low · Medium ·
  High · Critical**; the 1-10 criticality score stays underneath for every formula and in the API, and is not shown
  on badges, lists or alerts. The breakdown on the asset page explains the level in words, each reason with its
  source ("Holds sensitive personal data, set by Aina", "Runs SQL Server, reported by the agent", "Reachable from
  the internet"), plus the confidence. In code, in the database and in the AP reports
  the concept stays *criticality*.
- **One set of bands everywhere:** today "critical asset" means ≥8 in the backend rules but ≥9 on the badge.
  Bands: **Critical 8-10, High 6-7, Medium 4-5, Low 1-3**, so the level agrees with the rules already used by
  alerts, advisories and the RMiT page. One shared function `importanceLevel(score)` (server and frontend).
- **Optional override:** an owner or admin may set the level by hand for an asset or a selection of assets, with
  a short reason; it shows "Set by hand", the nightly rescore never overwrites it, and it is audit-logged. This is
  for the few key systems, not a required job.

**Where the number is shown today, and what replaces it** (checked 30 Nov):

| Place | Today | After |
|---|---|---|
| Inventory column, asset page badge | `CriticalityBadge` with number | Importance level chip; sort by level |
| Asset edit dialog | "criticalityScore/10" (`AssetModals.jsx:242`) | Importance level + "Set by hand" option |
| Alerts list and detail | "crit N" (`AlertsPage.jsx:585`), "Critical asset N/10" (`alertMeta.jsx:348`) | "Critical asset" / "High importance" |
| Network map side panel | "N/10" (`NetworkBands.jsx:366`) | level |
| Report story (EN and BM) | "critical asset (N/10)" / "aset kritikal (N/10)" (`lib/storyText.ts:59, 92`) | "critical asset" / "aset kritikal" |
| AI advisory reasons | "the asset is critical (N/10)" (`lib/advisoryKit.ts:110`) | "the asset is of critical importance" |
| Assistant facts | "Criticality N out of 10" (`kg/extract.ts:90`), KG rule text (`kg/rules.ts:55`) | "Importance: Critical"; the KG keeps the number for its rules |
| Dashboard posture driver | "% of assets are high-criticality" (`routes/posture.ts:83`) | "% of assets are of critical importance" |

No formula changes because of the label: risk score, alert ranking (`lib/priority.ts` `CRIT10`), exposure
weighting and the RMiT page keep reading the number.
- Model version 3 (`criticality_model`), applied by the nightly rescore; `scripts/compare-scorers.ts` shows v2 vs
  v3 side by side on staging before release (evaluation for the report).

Clean-ups:
- One shared port list (`lib/portCatalog.ts`) used by criticality, exposure rules and drift.
- Remove v1, the `?? 1` merge default, the dead "Drag slider to override" text and the "owner" wording in the edit
  dialog.
- Names that stay because they are in the AP reports: **Security posture** (organisation), **Risk score** (CVE
  composite); **criticality** stays the name in code and reports, *Importance* is its on-screen label. Two renames
  only where one word means two things: the asset-level "posture"
  (shown for phones) becomes **Device security checks**, and the within-tier ranking number on the dashboard and
  triage tooltip becomes **Priority** (it is not the CVE risk score).

---

## Part 5: Discovery engine vs agent inventory

### 5.1 Today

- There is no separate discovery engine: active scanning, passive listening, inventory, SBOM and updates all run
  in the one host-agent service (`agent-gui/eagleeye/service.py:191-199`). The network agent reads routers and
  switches over SNMPv3; endpoints from ARP tables get only IP, MAC and vendor.
- Nothing is scheduled: full scans only start from **New scan**; auto-investigation of new devices is off by
  default; passive listening is **off by default** (`lib/agentPolicy.ts:91`), so the Discovery headline "agents
  listen to them all the time" is false by default.
- The agent's own listening ports are not used for exposure (`services/exposure.ts:35-36`).
- The dashboard accepts a /16; the agent's engine refuses more than 4096 addresses and tells the user to "Install
  Nmap" (`stages/scan_own.py:31`, `stages/scan_nmap.py:55-58`).
- Dead code still shipping: the Nmap stage, local scans and schedules (`service.py:106, 475-525`), `POST
  /scans/agent-start` (always 403).
- Identification without an agent: rule-based hints (`lib/deviceHints.ts`), Recog used only for service CVEs, the
  AI writes a free-text description shown without a label. Missing: SSDP search, WS-Discovery, SNMP v2c sysDescr,
  HTTP title / TLS certificate rules for IoT, LLDP/CDP frames, IPv6 neighbours.
- Settings words (Sensor, Scanner, Collector, "Scan only", "Listen only") assume the user knows active vs passive;
  *Passive scan (listen only)* is not a scan, it uploads what was already heard.

### 5.2 Redesign: two clear jobs

**Agent = inventory of its own device.** Hardware, OS, patches, software / SBOM, security baseline, USB, listening
ports with their program, threat sightings. On by default, no network settings.

**Discovery = finding and identifying devices that have no agent.** One job per network, done by a **discovery
sensor**:

- **Automatic choice:** for each network, UMEagleEye picks one online agent as its discovery sensor (prefer a
  dedicated network agent, then an always-on desktop or server, never a laptop that moves when another choice
  exists). The Discovery card says "Discovery on this network: done by *OFFICE-PC-01* (chosen automatically) ·
  Change". The other agents on that network only do inventory, so ten PCs no longer scan the same subnet.
- **The network agent becomes a full discovery sensor** (Linux / Docker / a small box): SNMP crawl as today, plus
  active scanning and passive listening of its own segment, plus name lookups for endpoints it learns from ARP
  tables. For SMEs with no spare box, a host agent does the job (as today).
- **Scheduled by default:** passive listening always on for the sensor; a full scan of each network weekly (tenant
  setting; the RMiT measure needs one every 90 days); new devices investigated automatically (on by default,
  rate-limited as today).
- **Better identification without an agent** (all on the sensor, read-only, safe):
  SSDP search and WS-Discovery (printers, TVs, cameras, Windows devices), SNMP v2c `sysDescr` with a community the
  admin enters (off until set), HTTP title / server header / TLS certificate subject, LLDP / CDP frames heard
  passively, IPv6 neighbours, and Recog's device and OS fingerprints (already bundled) for device type, vendor and
  model.
- **One identification result per device:** type, vendor, model, OS with a **confidence** (High / Medium / Low) and
  the evidence list, combining today's hints and the new fingerprints. The AI step (Part 8) only fills what the
  rules leave open.
- Clean-up: remove the Nmap stage, schedules, local scans and `agent-start`; one size limit everywhere (/20, with a
  clear message to split the range); privacy page says the computer may scan its network when chosen as the
  sensor.

User-facing words: **Discovery** (finding devices), **Listening** (passive, continuous), **Network scan** (active),
**Router and switch reading** (SNMP). No "Sensor / Scanner / Collector" chips; the agent side panel shows
"Inventory of this computer" and, when chosen, "Discovery sensor for 192.168.1.0/24".

---

## Part 6: Coverage findings (the gaps a CAASM shows)

One list, one definition each, used by the Inventory filters, the dashboard and reports (replacing the two
"no agent" lists, three "stale" rules and the separate integration check chips):

| Finding | Definition |
|---|---|
| **Waiting in Discovered** | In Discovered for more than 7 days, not added or dismissed |
| **Not seen for 30 days** | In My Assets, in use, no sensor saw it in 30 days |
| **Not in any register** | Computer / server / phone seen by sensors, not listed by any register, MDM or spreadsheet (only when one is connected) |
| **No agent** | Computer or server in My Assets, no agent inventory |
| **Retired but active** | Lifecycle retired / lost / disposed (by hand or by a register) and seen in the last 7 days (alert) |
| **No owner** | In My Assets, owner empty |
| **Unidentified** | Device type unknown after discovery |
| **Network not covered** | A network with assets but no discovery sensor, or no full scan in 90 days |

Each asset finding opens its Inventory list; **Network not covered** opens the Network page (changed 9 Dec 2026
from Discovery, which has no card for a network no agent watches).

The dashboard "Asset visibility" card becomes these counts with links; the measure **% of assets confirmed by 2
or more sources** stays.

---

## Part 7: Wording (dashboard and agent)

The review found 38 confusing strings; examples: "17 of 30 judged checks passed; 31 of 31 could be read" (the 1
*does not apply* is not mentioned), "posture" for three scores, "baseline" for two features, raw ids and enum
values shown, a setting name in the install guide that does not exist (`InstallTab.jsx:274`), build dates as
instructions, and one word for different things (asset / device / host / machine; scan / listen / crawl).

1. **English glossary first** (`docs/i18n/glossary-en.md`, paired with the Malay one): one word per concept.
   Proposed: *asset* (any row in the inventory), *computer* (desktop, laptop, server), *agent*, *discovery*,
   *network scan*, *listening*, *security baseline* (RMiT checks), *drift baseline* / *drift*, *importance* (the on-screen label of criticality),
   *security posture* (organisation), *risk score* (CVE), *priority* (alert ranking), *last seen*, *alert* (not
   finding / issue / event). Terms used in the AP1 / AP2 reports are kept.
2. **Counts must add up on screen**: every "x of y" line names what is left out ("17 of 30 passed, 1 does not
   apply, 31 of 31 read"); group headers likewise.
3. **Never show internal values**: ids, enum strings, environment variables, model numbers, build dates.
4. **Each check says where its rule comes from honestly** (for example the Linux endpoint protection check:
   "UMEagleEye's own rule: RMiT App 5 A.4(d) requires endpoint protection but names no product", and a fix
   command for both apt and dnf).
5. **Agent GUI**: same glossary, a readable privacy preview instead of raw JSON, remove texts for features that
   are off (Scan now, Schedules).
6. Done area by area with each build step (new screens use the glossary from the start), then one sweep of the
   remaining pages. Strings stay inline (no full i18n refactor now); Malay stays for alerts, reports and emails as
   agreed.

---

## Part 8: Where AI is used (the "AI-driven" part)

Every AI output carries an "AI" label and a one-line reason, and a person can change it. Where a person must not be
asked to review every asset (criticality, identification), the AI result is used automatically but only as a
low-confidence input that any stronger evidence overrides. Each one gets an accuracy measurement for the final
report.

| Where | What the AI does | Measured by |
|---|---|---|
| **Device identification** (Part 5) | For devices the rules leave unclear: type, vendor, model from the evidence bundle, with confidence and one-line reason. Replaces today's unlabelled free-text description | `scripts/evaluate-classifier.ts` on a labelled set from the lab and the home network: accuracy rules-only vs rules + AI |
| **Criticality role** (Part 4) | For assets whose role the rules cannot tell, names a likely role from services, software and register category; counts as a low-confidence input to the automatic score, labelled "AI-inferred" | v2 vs v3 scores on staging, and the AI role vs the role a person would give on a labelled sample |
| **Duplicate review** (Part 2) | Explains a *Check first* group in one sentence ("likely the same iPhone: same name, private address changed, never online together"); never merges | reviewers' decisions vs suggestions |
| **Source disagreements** (Part 1) | Summarises field conflicts per asset ("Snipe-IT says retired; the agent reported it today") | — (text only) |
| **Inventory questions** | The existing assistant answers inventory questions with the new fields ("laptops in Finance not seen for 30 days") | existing chatbot tests |

The AI call moves **off the ingest path** (today it runs synchronously inside `POST /scans/ingest` with a 25 s
timeout, `routes/scans.ts:1005-1177`) into a queue, only for devices whose evidence changed (cache kept).

---

## Part 9: What changes for existing data

- Migration backfills `asset_sources` from today's columns (agent inventory, `source`, `last_scanned`,
  `source_records`), `in_my_assets` set **for every asset with an agent**, `serial_number` from the
  agent blob, `lifecycle = in_use`.
- Criticality is recomputed with v3 by the nightly rescore (model column 3); no manual values exist yet, so
  nothing set by a person is lost. Compare v2 vs v3 on staging first.
- Drift baselines stay as they are; open drift alerts stay; the agent's listening ports are learned into them on
  the first upload after release (no alerts).
- Run on staging first with a Neon branch; check counts before/after (assets per state, duplicates found, alerts
  open) and keep a dump, as with earlier migrations.

---

## Part 10: Build order

One step per commit, each tested and deployed to staging before the next (the user commits; production only
after approval). The detailed change list per step is in 10.1; the summary table follows it.

### 10.1 Changes per step

**Step 1: Quick fixes** (no database change, no agent change)
- Agent computers go to **My Assets**: on create (`routes/agents.ts:857`) and when an agent binds to an asset in
  Discovered; one data update moves today's agent computers (run on staging, then production with the release).
- CSV import: empty cells never overwrite device type or internet-facing (`routes/assets.ts:1500-1506`).
- *Set baseline*: ports count as known only if a scan or the agent reported them (`routes/assets.ts:1216-1224`).
- Android binding: a different `os_install_id` blocks a match (`lib/endpointInventory.ts:144-171`).
- Network agent: only a global MAC is stored as its identifier (`routes/network.ts:107`).
- Texts: security baseline count line names "does not apply"; Linux endpoint protection "Setting from" says it is
  UMEagleEye's rule; fix command for apt and dnf; Settings drift cycle "every 6 hours and after each scan and agent
  upload"; install guide names the real setting (`InstallTab.jsx:274`).
- Tests: one unit test per fix.

**Step 2: One matching rule set** (built 1 Dec on staging; no migration in the end: every ambiguous or
"possible duplicate" case shares a strong or medium key, which duplicate review already shows as a group, so no
separate review table was needed. Serials are stored as agent identifiers, kind `serial`, from the next upload.
The scan fallback path got the agent-address rule; its private-MAC name rule stays fast-path only, since the
fallback runs for at most 10 hosts after a database clash.)
- `lib/identityEvidence.ts`: every key once, strong / medium / weak, one cleaning rule each (one generic-hostname
  list, one junk-serial list); `resolveIdentity()` with the five rules of 2.2.
- Serial number becomes a strong key everywhere (agent binding, duplicates, integrations, CSV).
- The seven paths call it: scan fast and slow path, agent inventory, phone, network agent host, topology,
  integrations, manual and CSV. Each keeps its own data loading.
- Ambiguous and "possible duplicate" cases (today only logged) are stored and shown in the duplicates panel.
- Duplicate detection uses the same evidence rules.
- Tests: golden table from today's demo scripts plus new cases (register laptop then agent; same IP manual then
  scan; reset phone); duplicates and resolver must agree on every row.
- Measure on staging: assets created, groups flagged, before vs after (for the report).

**Step 3a: Inventory fields and sources** (migration 0053, backfill; built 1 Dec on staging. Not in it: the agent's
hostname stays fill-only for now, since moving a name would raise a hostname drift alert, so it is left for step 6
with drift; the spreadsheet's trust order comes with D2 in step 4; the owner-to-user link with the registers in
step 4. Retired assets' open alerts close when they are retired, so alert counts need no lifecycle filter.)
- New columns: serial, manufacturer, model, asset tag, location, department, tags, lifecycle, owner user link.
- `asset_sources` (who saw each asset, first and last seen) and `field_origin` (where each key field came from),
  written by every path through one trust order (`lib/fieldTrust.ts`).
- One **Last seen** (newest sensor sighting) replacing "Last scanned" and the three stale rules.
- Lifecycle: retired / lost / disposed leave scores and counts; *Mark retired* on the asset page.
- UI: Inventory *Seen by* column and filter, lifecycle filter; asset page *Seen by* chips and "from …" under fields.
- Retention for ended addresses and identifiers (1 year).

**Step 3b: Assets without an IP** (migration 0054: `ip_address` nullable; built 1 Dec on staging. The type checker
found 14 places, all fixed; the raw-SQL ones only compare or display the IP. Manual add needs an IP, a name, a serial,
an asset tag or a MAC, and matches a serial or asset tag first; a typed serial is now evidence for agent binding,
integrations and duplicates. Topology and the network map skip assets with no address. CSV still needs an IP until
the spreadsheet source of step 4.)
- Needed only for D1 / D2 (register laptops, spreadsheet rows without an IP).
- About 110 backend and 50 frontend places read the IP today; each is checked (scan routing, network map, exposure,
  public addresses, reports, assistant, lists) and shows "No address yet" where needed.
- Done as its own step because it is the widest change in the plan.

**Step 4: The organisation's own list** (D1 and D2 both chosen 1 Dec; split into 4a D1, 4b D2 spreadsheet, 4c bulk
edit and coverage findings. 4a built 1 Dec on staging, migration 0055: per-connection "Add its devices to the
inventory", existing connections off, new ones on; connector registry lib/integrations/registry.ts; records nothing
matches become assets with no IP, keys kept as identifiers with source 'integration'; retired and lost records make
none; matched assets get owner, location, asset tag, serial, model and a register's status through the trust order;
scan rule 1-listed for a register's MAC, below every sensor rule; merge moves the records; Retired but active for
assets retired by hand moves to 4c with the coverage findings. 4b built 1 Dec on staging, no migration: a spreadsheet
is a connector of kind 'spreadsheet' whose records arrive by upload (lib/spreadsheet.ts, routes/spreadsheets.ts,
action asset.import); preview then apply; a new version shows new, changed and gone rows; rows may also match the one
device holding their IP; a record keeps the asset it is linked to when its keys match nothing (no duplicate every
sync); the old POST /assets/import is kept but no longer used by the page. 4c built 1 Dec on staging, no
migration: coverage findings as one list (lib/coverageFindings.ts, services/coverageFindings.ts, GET
/assets/findings, Inventory ?finding=) on the Inventory bar, the dashboard card (replacing the gaps card and the
Inventory check card), the reports' coverage section and the Weekly Summary (the same report story); Retired but
active also for assets marked retired, lost or disposed in UMEagleEye, only when seen after the marking (nightly for
every tenant, on a status change, after a register sync); the RMiT disposal row counts it without a register; bulk
edit of owner, location, department and status (POST /assets/bulk). Not changed: the Frameworks page's own agent
and owner measures (any scope, documented in lib/frameworks/measures.ts), and the older ?gap= links.)
- Connector registry (`lib/integrations/registry.ts`); one queue message per connection sync; re-match when an agent
  registers or assets merge.
- D1: devices from registers, MDM and cloud become assets in My Assets ("Listed, not seen yet", not scored until
  seen), switch per connection; *Listed only* tab becomes an Inventory filter; register status sets lifecycle.
- D2: *Import CSV* upgraded to a spreadsheet source: remembered upload, re-upload shows new / changed / removed,
  new columns, IP optional.
- Add asset form with the new fields; bulk edit (owner, location, department, lifecycle).
- Coverage findings (Part 6) as one list on Inventory, dashboard card, reports and the weekly summary;
  *Retired but active* also for assets retired by hand.

**Step 5: Duplicates and merge** (migration: `merged_into`; split 1 Dec into 5a merge v2 and 5b archive. 5a built 1 Dec on
staging, migration 0056 `asset_merges` instead of a `merged_into` column: the copies are kept as rows in a merge
journal for 30 days rather than as hidden assets, so no query has to learn to skip them; lib/mergeUndo.ts,
services/mergeJournal.ts, POST /assets/merges/:id/undo, GET /assets/:id/merges, Undo merge on the asset page; fields
picked by the trust order, personal data stricter, exposure override, newest network reading, ports seen; network links
and breach entries move; one current address per factory MAC (multi-NIC); a merge with no shared evidence needs a typed
reason; journals purged after 30 days. Not restored by undo: a dropped copy's installed-software list. 5b built 1 Dec on
staging, migration 0057 `assets.archived_at`: nightly (and with the manual drift audit) Discovered devices unseen and
unchanged for 30 days are archived, except ones a connected tool lists or an agent runs on; archived = archived_at set
and not seen since, so a sighting brings a device back with no code in the scan path; inService() excludes archived, so
every count and list drops them; Status filter "Archived", Restore (keeps it 30 more days), deleted 90 days after
archiving; one audit row per tenant and run.)
- Soft merge with 30-day *Undo merge*; every field carried (personal data keeps the stricter value,
  internet-facing override, network location); related rows moved (integration records, network links, breach
  register, sources); all current addresses kept (multi-NIC).
- Manual merge without shared evidence needs a typed reason (audit-logged).
- Discovered devices unseen for 30 days archived, restorable for 90 days (D9).

**Step 6: Drift** (migration: `asset_drift`; built 1 Dec on staging, migration 0058. lib/driftFacts.ts, history written by
the drift check (alerted, recorded, reverted), Accept and Set drift baseline (accepted, person) and the agent upload
(software, recorded); agent ports = TCP from the network below 32768, learned first; a new one alerts only when it is a
service port (below 1024, risky, or a common web / remote-admin port), an app's random port is recorded only and
follows the computer (found on staging: 21617, 23182, 5468-5476); administrators by name when sent, else by number;
false positives quiet 180 days; Set drift baseline previews its changes and is audit-logged; Drift baseline and Drift
history on the asset page; merge and undo carry the history; kept 365 days. Staging run: 0 alerts, ports and
administrators learned on 4 computers.)
- Drift history per asset; agent listening ports (learned first, no alerts on release) and new local admins;
  software changes in the history only (D6).
- "Drift baseline" wording on screen; accept text per field; *Set drift baseline* lists what it accepts and is
  audit-logged; false-positive expiry 180 days; retired types out of filters only.
- Impact items of 3.3: report and Malay texts for `local_admins`, advisory "reported by the agent" wording, merge
  moves the history, RMiT "ports opened" release note.

**Step 7: Criticality v3 and Importance** (small migration: override and reason; built 1 Dec on staging, migration 0059:
lib/criticalityV3.ts, lib/assetRoles.ts (software_roles stored at upload, listening programs), lib/importance.ts and
frontend utils/importance.js (one set of bands), lib/portCatalog.ts; the agent's ports count only when no active scan
has checked the ports (v2's fairness rule kept for scanned assets); the override is kept by a database trigger so no
writer can overwrite it; PATCH and bulk importance with a reason, audit-logged; v1 removed; compare-scorers.ts now v2
vs v3. Staging: 3 of 108 scores change from v3 inputs today, more after each agent's next upload brings its
software roles. Register category not added: step 4a already fills the device type from a register.)
- New inputs: role from software and services, personal data, register category, agent ports, AI-inferred role
  (filled in step 9; the input exists from here).
- Importance levels on screen everywhere the number appears today (table in 4.2), bands 1-3 / 4-5 / 6-7 / 8-10
  from one shared function.
- Optional override with reason; shared port list; v1 removed.
- v2 vs v3 comparison on staging before release.

**Step 8: Discovery** (small migration: scan schedules; **agent change**, stays 0.1.0; split 1 Dec into 8a server side, 8b
agent probes and network-agent scanning, 8c identification with confidence. 8a built 1 Dec on staging, migration 0060:
discovery_sensors table, tenants.discovery_sensor and weekly_network_scan (on for new tenants, off for existing ones, as
0055), auto-investigate on for new tenants; lib/discoverySensor.ts (server > desktop/VM > unknown > laptop, kept while it
works, a person's choice kept while away), the role is a policy layer between the agent's override and the tenant
default (sensor listens, the others do not), scans routed to the sensor first, nightly refresh + weekly scan queued
(networks up to /20), Change on the Discovery card, Scan Policy switches, agent panel line; one range limit /20 (the
agent's 4,096); POST /scans/agent-start removed. 8b built 1-2 Dec in two commits: 8b-1 probes (agent engine/discover.py
SSDP search + UPnP description, WS-Discovery + ONVIF scopes, SNMP v2c with tenant communities, migration 0061 sealed and
added only to active jobs as they are handed out, IPv6 neighbours, LLDP/CDP listener; hint rules and asset-page facts);
8b-2 the Nmap stage, the installer downloader, local scans, schedules and the comparison stage removed (ground-truth
scoring kept as `scan --truth`), privacy notice v9, and the network agent as a discovery sensor: it reports its
networks, ranks first in the sensor choice, runs the network scans and listens, and names the ARP-table devices.
8c built 2 Dec: lib/identification.ts identify() (computed on read, no migration): type, maker, model, OS each with
High / Medium / Low and the evidence; the agent, a type set by hand, the device's own answers (UPnP, LLDP/CDP, ONVIF,
SMB), the deviceHints rules, Recog (now also web page titles, TLS certificate subjects and DHCP vendor classes), the
port classifier and the MAC maker; two agreeing sources raise medium to high, two disagreeing at one level lower it;
`open` lists the fields left for the AI step 9. Asset page Identification card for devices with no agent.
Decided 2 Dec after the GNS3 test: the network agent stays narrow, reading routers and switches only (plus the names
of the ARP-table devices); it neither scans nor listens, so it is never a discovery sensor. Scanning and listening are
the computer agents' job; a box that should do both runs a computer agent next to it (one asset, both agents).)
- Discovery sensor chosen automatically per network (D5), with *Change*; other agents do inventory only.
- Passive listening on for the sensor; weekly full scan per network; new devices investigated automatically (D8).
- Network agent can also scan and listen on its own segment, and looks up names of devices from ARP tables.
- New agentless probes: SSDP search, WS-Discovery, SNMP v2c sysDescr (only with a community the admin sets),
  HTTP title and TLS certificate, LLDP / CDP frames, IPv6 neighbours, Recog device fingerprints.
- Identification with confidence and evidence; dead code removed (Nmap stage, schedules, local scans,
  `agent-start`); one range limit with a clear message; agent privacy page mentions scanning.
- Agent rebuilt and tested on both lab VMs before upload.

**Step 9: AI** (no migration)
- AI moved off the scan upload into a queue; labelled outputs: identification, criticality role, duplicate
  explanation, source disagreement summary.
- Evaluation scripts: identification accuracy rules-only vs rules + AI; criticality v2 vs v3.

**Step 10: More connectors**: Intune + Entra ID, Google Workspace, AWS, then GLPI and on-premises Snipe-IT through
the network agent. One file and one registry entry each.

**Step 11: Wording sweep**: English glossary, then the remaining dashboard pages and the agent GUI.

### 10.2 Production releases

Released in groups, each after the user's approval, with a Neon backup before any migration:
**A** step 1 · **B** steps 2-3b (foundation) · **C** steps 4-5 · **D** steps 6-7 · **E** step 8 (agent) ·
**F** step 9 · then each connector and the wording sweep on their own.

### 10.3 Summary

| Step | Contents | Migration | Agent change |
|---|---|---|---|
| **1. Quick fixes** | Agent computers go to My Assets (`agents.ts:857`, plus existing ones); CSV overwrite bug; *Set baseline* ports bug; Android `os_install_id` conflict guard; network agent self-MAC check; the three baseline text fixes from today (counts, Linux AV wording, dnf command) | no | no |
| **2. Identity standard** | `identityEvidence.ts` (strengths, conflicts) used by agent binding, duplicates, integrations, topology, manual and CSV; serial as a strong key; one generic-name list; golden-table tests | no | no |
| **3a. Inventory fields and sources** | new fields, `asset_sources`, `field_origin` + trust order, lifecycle, one *Last seen*; Inventory columns and filters; asset page *Seen by* | yes | no |
| **3b. Assets without an IP** | `ip_address` nullable; every place that reads it checked | yes | no |
| **4. Organisation's own list** | connector registry; integrations create assets; spreadsheet source with re-upload diff; Add asset v2; bulk edit; coverage findings (Part 6) | yes | no |
| **5. Duplicates + merge v2** | duplicate engine on the evidence rules (serial, integrations as evidence); soft merge with 30-day undo; carry all fields; multi-NIC | yes (`merged_into`) | no |
| **6. Drift** | "Drift baseline" naming; `asset_drift` history; agent listening ports (learned first) and local admins; accept wording; suppression expiry; retired types out of filters; impact items in 3.3 (report and BM texts, advisory wording, merge) | yes (`asset_drift`) | no (uses data already sent) |
| **7. Criticality v3 + Importance** | role from software/services, PDPA input, register category, agent ports, optional override with reason; Importance levels on screen (table in 4.2) with one set of bands; shared port list; v1 removed; v2 vs v3 comparison | small (override reason) | no |
| **8. Discovery** | sensor chosen per network; schedules on by default; network agent as full sensor; new agentless probes; identification confidence; clean-up of dead code | small (schedules) | **yes** (agent stays 0.1.0) |
| **9. AI** | identification, criticality role, duplicate explanation, off the ingest path; evaluation scripts | no | no |
| **10. Connectors** | Intune + Entra ID, Google Workspace, AWS, then GLPI via the network agent | no | network agent relay |
| **11. Wording sweep** | glossary-based review of the remaining dashboard pages and the agent GUI | no | GUI text |

Step 1 is safe to do immediately. Steps 2 and 3 are the foundation; the rest depends on them. Steps 6 and 7 could move
before 4 and 5 if needed (the register-category input and the merge of drift history would then follow later). Steps 9 and 10 can run in parallel with 6-8.

For the final report, steps 2, 5, 8 and 9 each come with a measurement (matching precision, merge review rate,
discovery coverage and identification accuracy before vs after).

---

## Part 11: Decisions

| # | Question | Status |
|---|---|---|
| **D1** | Should devices from connected tools (register, MDM, cloud: today Snipe-IT and Azure, later Intune, AWS…) become assets ("Listed, not seen yet")? | Recommended **yes**, switch per connection. Needs step 2 first (see note). Awaiting answer |
| **D2** | Upgrade the existing CSV import into a kept, re-uploadable spreadsheet source? (Live connectors are D1.) | Recommended **yes**. Awaiting answer |
| **D3** | Rename *My Assets / Discovered*? | **Decided 30 Nov: names kept**; agents, registers, spreadsheet and manual go to My Assets automatically (1.6) |
| **D4** | ~~Criticality set by people~~ | **Decided 30 Nov: automatic for every asset**, better inputs, optional override, shown as **Importance** levels without the number (Part 4) |
| **D5** | One discovery sensor per network chosen automatically? | **Decided 30 Nov: yes**, with a manual override |
| **D6** | Software installs / removals in the drift history only (no alert unless watchlist / exploited CVE)? | Recommended **yes** (avoids alert floods) |
| **D7** | Soft merge with 30-day undo? | **Yes** |
| **D8** | Weekly full scan and passive listening on by default for the discovery sensor? | **Yes**, tenant can change |
| **D9** | Discovered devices unseen for 30 days archived automatically (restorable 90 days)? | **Yes**; My Assets never removed automatically |

**Note on D1 and duplicates.** Today's duplicate detection *flags* duplicates after they exist; what stops a
duplicate being created is the matching at entry, and that is where the gaps are:
- A register record usually carries a **serial** and often no MAC. If it creates an asset, and the agent is later
  installed on that laptop, agent binding (`lib/endpointInventory.ts:144-171`) does not look at serials, so it
  creates a **second asset**; and duplicate detection (`lib/duplicates.ts`) does not use serials either, so the
  pair is **not even flagged**.
- A manually added or spreadsheet IP never matches a device already found by a scan on that IP (Part 2.1), so the
  same thing happens with today's CSV import.

So D1 and D2 are only safe after step 2 (serial as a strong key in every path, and the same rules in duplicate
detection). That is why step 2 comes before step 4.
