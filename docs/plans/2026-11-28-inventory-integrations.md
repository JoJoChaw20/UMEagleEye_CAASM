# Hybrid discovery: own scanning + inventory retrieved from other tools: plan

Status: **v1-lite built and evaluated on staging** (28 Nov 2026): steps 1-3 done, matching 10/10 and every sync and
check as fixed in advance (results in `C:\FYP\AP2\eval\integrations\RESULTS.md`); not yet released to production.
Follows the RMiT plan (`2026-11-28-bnm-rmit.md`).

## Agreed v1-lite (28 Nov 2026)

The full design below stays as the direction; this is what gets built now.

- **Connectors:** Azure VMs and Snipe-IT. AWS EC2 followed on 3 Dec 2026 (`2026-12-03-aws-integration.md`).
  GLPI, Intune, the network-agent path and the others are *Later*.
- **Azure signs in with no stored secret** (workload identity federation). The customer creates a
  user-assigned managed identity, gives it **Reader** on the resource group (or subscription) and adds a
  federated credential that trusts UMEagleEye's token issuer (`<api>/oidc`, RS256, key in the Worker
  secret `OIDC_SIGNING_KEY`). The subject is `umeagleeye:tenant:<tenant id>`, and the Worker only ever
  signs a tenant's own subject. Reason: UM's directory blocks app registrations and tenant creation;
  this also suits any customer whose directory does the same. Snipe-IT's API token is encrypted with
  AES-GCM (`INTEGRATION_KEY`).
- **Matching:** hardware UUID / Azure VM id (byte-order independent), serial number (placeholders
  ignored), physical MAC. A hostname never matches on its own.
- **Records only a tool knows about are not created as assets.** They stay in `source_records` and are
  shown from there, so no existing score, count or dashboard changes.
- **Checks (step 2):** Not seen, Not in any register, Retired but active (the only alert, high), No agent.
  One measure: % of assets confirmed by 2 or more sources.
- **Who:** the Tenant Superadmin connects and manages integrations.
- **Sync:** nightly step plus *Sync now*. Unchanged records are not written; a record missing from the
  tool is marked removed and deleted 30 days later.
- **Steps:** (1) framework + Azure + Snipe-IT + Integrations page, (2) checks + Sources on Inventory and
  the asset page + dashboard measure + alert, (3) evaluation (Azure for Students VMs in East Asia,
  Snipe-IT in Docker through a tunnel, ~8 planted cases) and docs.

The user wants:
1. UMEagleEye to **retrieve** asset inventory directly from the inventory tools a customer already runs, live
   through their APIs and kept in step (not imported from files).
2. Each source checked against the others, so the inventory can be trusted.
3. A clear **positioning** for how integrations and UMEagleEye's own scanning work together ("hybrid").
4. A way to **test without owning assets** on any third-party platform.

---

## Part 1: Positioning

### 1.1 What UMEagleEye is today

UMEagleEye is positioned as a **CAASM localised for Malaysian SMEs** (README; MyCERT the main threat-intel
source). CAASM means one trusted list of assets, built by **combining sources and correlating them**. Today
every source is our own sensor:

| Our own sensors | What they see well | What they cannot see |
|---|---|---|
| **Host agent** (Windows / Linux / macOS) | Deep facts on its own machine: hardware, serial, OS, patches, software / SBOM, security baseline, DNS and connection sightings | Machines without the agent; who owns the machine; whether it is meant to exist |
| **Active scan** (agent's own engine) | Every live device on the networks an agent sits on, ports, services, names (ARP, port probes, SNMP engine, NetBIOS, mDNS) | Devices that are off, away from the office, or on networks with no agent; cloud servers |
| **Passive listening** (ARP, mDNS / NetBIOS, DHCP, SSDP) | Devices that come and go, phones, IoT, without sending probes | Same blind spots as active, with less detail |
| **Network agent** (SNMPv3) | Routers and switches, ARP / MAC tables, switch port of each device | Devices beyond the polled equipment |
| **Manual / CSV** | Anything a person types | Goes stale; nothing checks it |

**Our sensors answer "what is out there and what state is it in". They cannot answer "what should be
there, who owns it, and is it still in use"**. Those answers live in the customer's other tools.

### 1.2 What integrations add

| From their tools | Adds |
|---|---|
| **Asset register / ITAM** (Snipe-IT, GLPI, Freshservice, ServiceNow) | What the company *believes* it owns: asset tag, owner, location, status (in use, in repair, retired, lost), purchase and warranty |
| **Device management / MDM** (Intune + Entra ID, Google Workspace, ManageEngine) | Company laptops and phones **wherever they are**, including home and travel; the signed-in user; compliance |
| **RMM** (NinjaOne) | Managed endpoints for customers whose IT is outsourced to a managed service provider |
| **Cloud** (AWS, Azure) | Servers that **never appear on the office network**: third-party-hosted systems |

### 1.3 Hybrid: the positioning statement

> **UMEagleEye sees for itself and checks what you have been told.**
> Its own agents and scans find what is really on your networks. Its integrations bring in what your other
> tools believe you own. Where the two disagree, UMEagleEye says so: an unknown device on the network, a
> registered laptop no one has seen in months, a "retired" PC still online.

The three CAASM approaches on the market:

| Approach | Example vendors | Weakness for an SME |
|---|---|---|
| **Integration-only**: collects from existing tools | Axonius, JupiterOne | An SME has few tools, so the list is only as good as the tools, and nothing finds what no tool knows |
| **Scan-only**: discovers by itself | classic network scanners | Misses remote laptops and cloud servers; cannot tell "unknown" from "approved" |
| **Hybrid**: scanning + passive + integrations | runZero (claims to be the only one combining all three), Lansweeper (discovery + ITAM) | Priced and built for mid-market / enterprise; no Malaysian context |

UMEagleEye takes the **hybrid** approach, aimed at **Malaysian SMEs**:
- **Works with zero tools.** Agents and scans are the base; an SME with nothing else still gets an inventory.
  Integrations are optional and add value one at a time. That is the difference from integration-only CAASM.
- **Starts from what SMEs actually have.** Usually Microsoft 365 (so Intune / Entra ID), perhaps a cloud
  account (AWS and Azure both have Malaysian regions now), perhaps a free register such as Snipe-IT or GLPI, or
  an outsourced IT provider's RMM.
- **Local context on top.** MyCERT advisories, BNM RMiT mapping, PDPA-aware handling of personal data
  (Part 5).
- **The cross-check is the feature.** Most tools merge sources quietly. UMEagleEye shows each source's view
  and turns disagreements into findings.

### 1.4 Wording for outward material

- "UMEagleEye discovers assets with its own agents and network scanning, and **connects to the tools you
  already use** (Microsoft Intune, AWS, Azure, Snipe-IT …) to build one checked inventory."
- "Every asset shows **who reported it**. Gaps between what is seen and what is registered become findings."
- Say "connects to" / "reads from", never "manages" or "syncs both ways": v1 reads only.

---

## Part 2: Hybrid scanning (how the sources work together)

Integrations do more than add rows. They and the scanners improve each other in a loop:

```
   integrations ──(where to look, what is expected)──► scanning / agents
        ▲                                                   │
        └────────(what was actually found)──────────────────┘
                         ▼
                 cross-checks + one inventory
```

### 2.1 Integrations guide the scanning

| Integration says | UMEagleEye does |
|---|---|
| MDM lists a company laptop that has no host agent | **"No agent"** list with the owner's name, so IT knows whom to ask to install it |
| Register lists a router or switch | Suggests it to the network agent as an **SNMP polling target** |
| Register lists a device at a site where no agent runs | Shows the site as a **coverage gap** ("12 registered devices at Penang, no agent there") |
| Cloud lists servers with private addresses | Shows them per **cloud network**, and the host agent can be installed on them. Public cloud IPs can be added to **Public addresses** for threat-intel matching, only after the customer marks them *ours* (as today) |
| A record changes (new owner, status *lost*) | Asset updated; **lost or stolen** turns any later sighting into an alert |

UMEagleEye **never scans an address only because a third-party tool listed it**. Scanning stays limited to
the networks the customer's own agents sit on, plus addresses the customer confirms. This avoids probing
something the customer does not control (for example an old cloud IP now used by someone else).

### 2.2 Scanning checks the integrations

| Our sensors find | Becomes |
|---|---|
| A computer or phone on the network that no connected register lists | **Not in any register** (shadow IT, RMiT 10.16) |
| A registered device not seen by any sensor for 30 days | **Not seen**: away, switched off, or a record to retire |
| A device the register says is retired / disposed / lost, still answering | **Retired but active**: alert |
| Different OS version, name, or owner than the record | **Disagreement** shown field by field |

### 2.3 Field-by-field: who is trusted for what

Each field has a source order. All views are kept and shown, so nothing is hidden by the merge.

| Field | Order (first available wins) |
|---|---|
| Serial, hardware ID, OS, patches, software | host agent → MDM / RMM → cloud → register → scan |
| MAC, IP, open ports, services | host agent → scan / passive / network agent → MDM → register |
| Hostname | host agent → MDM → scan → register |
| Owner / assigned user | register → MDM (signed-in user) → manual |
| Asset tag, location, status, purchase, warranty | register only |
| Cloud account, region, instance type, tags | cloud only |
| Device type | manual choice → host agent → MDM / cloud → our classifier |

### 2.4 Confidence of an asset

Every asset shows **Sources** chips (*Agent · Scan · Intune · Snipe-IT*) with each one's last-seen time, and one
state:

| State | Meaning |
|---|---|
| **Confirmed** | Seen by our sensors **and** listed by at least one connected tool |
| **Seen only** | Our sensors only (a shadow-IT candidate when a register covering that device kind is connected) |
| **Listed only** | Connected tools only, not seen by us yet (includes cloud servers without an agent) |
| **Manual only** | Typed or CSV, never confirmed |

Measures (dashboard, reports, weekly, later the RMiT page):
- **% of assets confirmed by 2 or more sources**,
- **% of computers in a register**,
- **% of registered computers with an agent**.

---

## Part 3: Design

### 3.1 Read-only connectors behind one interface

Each connector calls the tool's API, fetches pages and turns records into one shape:

```
{ external_id, name, serial, manufacturer, model, macs[], ips[], os, os_version, device_type,
  owner (email / name), status (active | inactive | retired | lost), location, asset_tag,
  cloud { account, region, instance_type, tags }, last_seen_external, url }
```

| Kind | Tool | API | Usually hosted | Match keys |
|---|---|---|---|---|
| Cloud | **AWS EC2** (built) | `ec2:DescribeRegions` + `ec2:DescribeInstances` only; sign-in by web identity federation (no stored keys) | cloud | network-card MAC of the instance (cloud MAC; locally administered, matched only for cloud tools) |
| Cloud | **Azure VMs** | app registration with the built-in **Reader** role on the subscription | cloud | VM id (also the machine's SMBIOS UUID, checked in that step), private IP, name |
| ITAM | **Snipe-IT** | REST `/api/v1`, Bearer token | self-hosted or Snipe-IT cloud | serial, asset tag, MAC (custom field) |
| ITAM | **GLPI** | REST (app token + user token) | mostly on-premises | serial, MAC, name |
| MDM | **Microsoft Intune + Entra ID** | Microsoft Graph, read-only application permissions | Microsoft cloud | serial, Wi-Fi / Ethernet MAC, name |
| MDM | **Google Workspace** | Cloud Identity devices, read-only scopes | Google cloud | serial, MAC |
| MDM | **ManageEngine Endpoint Central** | REST, API key | on-premises or cloud | serial, MAC, name |
| RMM | **NinjaOne** | REST v2, OAuth client credentials | cloud | serial, MAC, name |
| Service desk | **Freshservice**, **ServiceNow CMDB** | REST | cloud | serial, asset tag, name |
| Discovery | **Lansweeper** | GraphQL; full API access only on its Enterprise plan (Starter / Pro: proof of concept) | Lansweeper cloud | serial, MAC, name |

Field names, scopes and limits are confirmed against each vendor's documentation in the step that builds
that connector.

**How each tool is reached depends on where it runs.** The Worker runs on Cloudflare and cannot reach a
server inside the customer's LAN:
- **Cloud tools**: the Worker calls the API directly.
- **On-premises tools** (GLPI, self-hosted Snipe-IT, Endpoint Central on-premises): the **network agent**
  already in that LAN calls the API locally on the same schedule and uploads the records. The token stays
  in the agent machine's Credential Manager / keyring, never in our database.

The CSV upload stays for customers with only a spreadsheet, as a fallback.

### 3.2 Stored as source records, kept apart from the asset

One migration:
- `integrations`: tenant, kind, name, settings, **secret encrypted** (AES-GCM, key in a Worker secret, never
  returned; last 4 characters shown), enabled, last sync, last error, counts.
- `source_records`: one row per record per integration (the shape above, `fetched_at`, a content hash,
  `removed_at`), linked to an `asset_id` once matched.
- `asset_source` gains `integration`; `asset_identifiers` gains kinds `serial` and `external`. The agent
  **already collects the serial number** (Windows BIOS, Linux DMI, macOS ioreg), so it becomes an identifier
  with no agent release.

### 3.3 Matching a record to an asset

Pure and tested, like `lib/identity.ts`:
1. Same **serial** (same manufacturer when both have one), or same hardware UUID / cloud VM id.
2. Same **physical MAC**. Random / private MACs are ignored, as now.
3. Cloud: instance id, then private IP within that cloud network.
4. **Hostname alone is never enough.** It only produces a *possible match* for a person to confirm or
   reject, using the duplicates review flow and its "Not a duplicate" memory.

Unmatched records become assets marked **Listed only** (decision 2).

### 3.4 Keeping in step

Each sync compares the tool's full list with the last one:
- new → added,
- changed → stored view updated (only rows whose hash changed are written, to keep the database quiet),
- **gone from the tool** → marked *removed from <tool>*. Dropped after 30 days if nothing else sees the asset;
  if something still does, it shows under *Not seen in <tool>*.

Daily from the nightly cron, plus **Sync now** (rate-limited) and **Test connection**. One queue message per
page keeps big tenants inside the Worker's per-request limits. Where a tool can push changes (webhooks:
Snipe-IT, Freshservice, NinjaOne), the push only triggers an early sync; the daily pull stays the source of
truth.

### 3.5 Cross-checks

| Check | Rule | Shown as |
|---|---|---|
| **Not seen** | Listed by a tool; no sensor saw it in 30 days | Review list |
| **No agent** | MDM / RMM synced it in 7 days; a computer without our agent | Coverage list, with owner |
| **Not in any register** | Seen by our sensors; a computer or phone; absent from every connected register covering that kind | Flag + optional alert |
| **Retired but active** | Register says retired / disposed / lost / stolen; seen after that date | **Alert** |
| **Disagreement** | Same device; sources differ on name, OS version, owner, type | Field table on the asset |
| **Duplicate records** | Two records in one tool for one serial | Hygiene list for that tool |
| **Stale source** | Sync failed or older than 48 h | Banner + age on records |

### 3.6 Where it shows

- **Settings › Integrations** (new tab): one card per connector with setup steps, the read-only permissions
  it asks for, Connect, Test, status, last sync, counts (records / matched / new / possible matches /
  disagreements), Sync now.
- **Inventory**: Sources column, state filter (*Confirmed / Seen only / Listed only / Manual only*), check
  filters.
- **Asset page**: Sources panel with the field-by-field comparison and a link to the record in each tool.
- **Dashboard and report**: an **Inventory check** card with the three measures.
- **Network page**: cloud networks next to office networks.

---

## Part 4: RMiT fit

| RMiT | How hybrid discovery helps |
|---|---|
| 11.3(h) central, automated technology asset inventory | One inventory, filled automatically from sensors and tools |
| App 12 §8.1.2 categories (end-user, network, IoT, servers, software) | Device types from sensors + tools; software from SBOM |
| App 12 §8.1.7 owner per asset | Owner from the register / MDM, checked |
| App 12 §8.1.8 review: owner, status, disposal, licence | *Retired but active*, *Not seen*, owner disagreements |
| 10.16 shadow IT | *Not in any register* |
| 10.46–10.52 third-party / cloud systems | Cloud connectors bring hosted servers into the inventory |
| 10.17 / 10.18 known vulnerabilities, patches, EOL on **all** assets | *No agent* list shows where patch and baseline evidence is missing |

---

## Part 5: Security and personal data

- **Read-only** scopes only, listed on the connect screen. UMEagleEye never writes to the other tool in v1.
- New permission **`integration.manage`** (Tenant Superadmin by default). Every connect, change, sync and
  delete goes to the audit log.
- Secrets encrypted at rest and write-only from the browser. On-premises tokens stay on the agent machine.
- Customer-entered URLs must be `https` with a public hostname, never an IP literal. Responses are size-capped
  and paged.
- Tenant isolation on every new table (remember the kg_outbox NULL-tenant lesson).
- **PDPA 2010 (amended 2024)**: MDM and register records name people (owner, signed-in user). Keep only
  **name and email** of the owner, nothing else about the user. Records are removed with the integration,
  and the tenant (data user) is told what is read. Retention follows the record (deleted 30 days after
  removal from the tool).

---

## Part 6: Testing without owning assets

The user owns no assets on any third-party platform. Testing needs (a) **real APIs** to prove the
connectors work against the real thing, and (b) **known, planted cases** to measure the cross-checks.
No single source gives both, so the test uses three layers.

### 6.1 Real platforms that cost nothing

| Platform | How to get it | Card? | Data | Proves |
|---|---|---|---|---|
| **Azure for Students** | Sign up with the UM student email (`@siswa.um.edu.my`) | **No card**; USD 100 credit for 12 months, plus free hours on small B-series VMs; limited supply, one per person | Create 3–5 small VMs, stop (deallocate) most of them: they are still listed by the API and cost only disk | Azure connector against real Azure |
| **AWS Free Tier** (new account) | aws.amazon.com sign-up | Since Sept 2026 **most new sign-ups need no card** (staged rollout); up to USD 200 credit, free plan ends after 6 months or when credits run out, and charges hit credits, not a card | Create small EC2 instances in a few regions (one in Malaysia, ap-southeast-5), tag `umeagleeye-test=true`, stop them | AWS connector, multi-region paging |
| **Snipe-IT, self-hosted in Docker** | Official image on the lab PC; built-in **seeder** loads realistic laptops, phones and displays | Free | Seeded data, plus records the test adds with the **lab VMs' real serials and MACs** | Snipe-IT connector, on-premises path via the network agent, planted matches |
| **GLPI, self-hosted in Docker** | Official image on the lab PC, API enabled with app + user token | Free | Records added by script, including the lab VMs | GLPI connector through the network agent |
| **ServiceNow Personal Developer Instance** | Free with a ServiceNow Developer Program account | Free (reclaimed if unused) | Ships with demo users and some configuration items / assets; how many computers it has is to be checked on the instance | ServiceNow connector (optional, later) |
| **Freshservice trial** | 14-day trial | No card | Empty: assets created by script through its API | Freshservice connector (optional, later) |
| **Snipe-IT public demo** (`demo.snipeitapp.com`) | Public admin login | Free | Shared, resets daily; whether API tokens can be made there is to be checked | Quick smoke test only, never the evaluation (shared, changes daily) |

Not planned for testing:
- **Microsoft 365 developer sandbox.** It now needs a qualifying work account or partner programme, and has
  no sample Intune devices. Intune can be tested later with a trial and the lab VMs enrolled, if the user
  wants Intune in the evaluation.
- **Lansweeper.** Full API access is Enterprise-only.

### 6.2 Our own mock inventory service (for planted cases)

Real platforms cannot easily produce every case on demand (a stolen laptop still online, a record deleted
between syncs, two records with one serial). So a small, separate **mock inventory Worker**
(`tools/mock-inventory/`, deployed to its own `*.workers.dev` address, online so production can reach it)
answers in the **documented response formats** of Snipe-IT, AWS EC2 and Azure (from their published API
references), with a fixed, seeded data set:
- records matching the **lab machines' real serials and MACs** (LAB-WIN11, the Ubuntu VM, JOJOCHAW), so
  matches can be checked against devices UMEagleEye really sees;
- planted cases (6.3), switchable per test run with a `scenario` parameter, so a sync can be run before and
  after a change.

It proves **our logic**, not vendor compatibility, so it never replaces 6.1, and results from each are
reported separately. It holds only fictitious data and its own throw-away tokens.

### 6.3 Planted cases and measures

| Case | Planted where | Expected |
|---|---|---|
| Lab PC registered with its real serial | Snipe-IT + mock | **Confirmed**, matched by serial |
| Lab PC registered with MAC only | GLPI + mock | Matched by MAC |
| Lab PC registered with hostname only | mock | **Possible match** (not auto-matched) |
| Lab PC marked *lost* / *retired* | Snipe-IT + mock | **Retired but active** alert |
| Device on the lab network not in any register | lab network | **Not in any register** |
| Registered laptop that never appears | Snipe-IT + mock | **Listed only** → **Not seen** after the window (time shifted in tests) |
| Record deleted between two syncs | AWS (terminate one VM) + mock | *removed from <tool>* |
| Record renamed / OS changed | Azure (rename) + mock | Updated, **Disagreement** shown |
| Two records with one serial | mock | **Duplicate records** |
| Cloud VM with our host agent installed | Azure | Agent asset and cloud record are **one asset** |
| Stopped / deallocated VMs | AWS + Azure | Listed, status inactive, not *Not seen* noise |
| Wrong / expired credential | each | Clear error, *Stale source*, no data lost |

Measures: match precision and recall against the planted truth; planted findings detected / missed /
false; add / change / remove handled correctly; sync time and number of API calls; database rows written
per unchanged sync (target: none). Results go in `C:\FYP\AP2\eval\integrations\RESULTS.md`, as in earlier
evaluations.

### 6.4 Where tests run

1. Unit tests (matcher, cross-checks, each connector's parser against saved real responses).
2. **Staging** with the mock service, then with the real Azure / AWS / Snipe-IT / GLPI.
3. **Production**: a **separate test tenant** connected to the mock service and the test cloud accounts.
   Removed afterwards, records included, as in the 16 Nov clean-up. Production only after the user approves.
4. Afterwards: delete the cloud test VMs (tag filter) so credits are not used up, and revoke the test keys.

---

## Part 7: Steps

1. **Framework + AWS and Azure**: migration, secret encryption, connector interface, matcher, sync service and
   queue, *removed from tool*, serial identifier, Settings › Integrations (basic). **Mock inventory Worker**
   (AWS and Azure formats). Server-only, no agent release.
2. **Cross-checks + UI**: seven checks, Sources chips and panel, asset states, Inventory filters, dashboard
   card and measures, *Retired but active* alert, possible-match review, cloud networks on the Network page.
3. **Snipe-IT** connector (cloud path) + mock format.
4. **On-premises path through the network agent** (Snipe-IT self-hosted, GLPI). Agent release.
5. **Microsoft Intune + Entra ID** (when a test tenant is available).
6. Then, in the order the user picks: Google Workspace, ManageEngine, NinjaOne, Freshservice / ServiceNow.
7. **Evaluation** (Part 6) and docs: README, stakeholder report, feature guide, AP2.

After that, back to the RMiT work: the device baseline relabel first, then the RMiT page using the
inventory measures above.

## Decisions for the user

1. **Positioning**: is "sees for itself and checks what you have been told" (hybrid, works with zero tools)
   the message you want?
2. **Unmatched records** become assets marked *Listed only* (recommended), or wait in a review list?
3. **Alerts**: *Retired but active* = high alert; *Not in any register* = tier 3 alert, only when a register
   covering that device kind is connected; the rest = review lists (recommended)?
4. **Who can connect**: Tenant Superadmin only (recommended)?
5. **Trust order** in §2.3?
6. **Test sources**: Azure for Students + AWS free plan + Snipe-IT and GLPI in Docker + the mock service
   (recommended). Intune with a trial later, or leave it out of the evaluation?
