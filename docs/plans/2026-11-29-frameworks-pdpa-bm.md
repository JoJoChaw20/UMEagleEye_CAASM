# RMiT release, organisation-level frameworks page (RMiT + PDPA), and Bahasa Melayu: plan

Status: **proposal, no code yet (29 Nov 2026).** Agreed order: build 1 (release the RMiT baseline), build 2 (the
organisation-level RMiT page), build 3 (a PDPA view on the same page), then Bahasa Melayu where it pays off. Removable
media and password history are left aside unless a stakeholder asks.

Why these: RMiT (BNM) binds financial institutions; the law that binds **every** Malaysian SME that handles customer
or staff data is the **PDPA 2010**, amended in 2024. Showing both, on one page, from data UMEagleEye already holds, is
what makes "localised for Malaysian SMEs" concrete. BM is required by the PDPA for one thing we already ship (the
agent's privacy notice) and is useful for the documents managers read.

Wording rule for all of it: "evidence for", "aligned with", "mapped to"; never "RMiT compliant", "PDPA compliant" or a
compliance percentage. The PDPA view says it is not legal advice.

---

## Build 1: release the RMiT baseline to production

**DONE 29 Nov 2026** (commit 76fef75): Worker version 04a4788e, frontend deployed, agent builds Windows
0.1.0+20261129T065148Z.76fef75 and Linux 0.1.0+20261129T065307Z.76fef75 in production R2 (SHA-256 read back = signed
manifests), production bundle shows the RMiT text; stakeholder report and feature guide v18. Server tests 958, agent
tests 722.

Before the release: the Worker and frontend had **integrations** (released), but **not** the RMiT framing (R1,
45eee25) or the two new checks (R2, 0520e68). No migration was needed.

| Step | Who |
|---|---|
| Server tests + frontend build | me |
| Deploy the Worker to production (`wrangler deploy`) and the frontend to production Pages | me, after your go |
| Rebuild the Windows and Linux agent packages with fresh build stamps (version stays 0.1.0), sign, upload packages then manifests to production R2, check SHA-256 against the manifests | me |
| Press **Update agent** on any production agent (or reinstall) so it reports Windows time sync / Linux endpoint protection | you |
| Check on production: asset page grouped by RMiT, dashboard "By RMiT requirement", report PDF table; the nightly refresh re-judges stored results (or **Collect inventory** for at once) | me (read-only), you (UI) |
| Stakeholder report + feature guide: integrations and RMiT chips from Staging to Live (v18) | me |

Effort: about half a session. Risk: low (no schema change; the score and rules for existing checks are unchanged).

---

## Build 2: the organisation-level page, RMiT tab

**BUILT, on staging 29 Nov 2026** (Worker 73fb5913): `lib/frameworks/measures.ts` + `rmitOrg.ts` (14 rows, 11
outside items; tests), `services/frameworkMeasures.ts`, `routes/frameworks.ts` (`GET /api/v1/frameworks`,
`/frameworks/rmit`, Reports permission), `lib/monthlyReport.ts` (+ test) and the nightly `monthly-report` step,
`rmit_org` in the report data with a PDF section (Monthly: every row; Executive: rows needing attention),
`FrameworksPage.jsx` under Reports. Figures kept 5 minutes **in the Worker's memory, not KV** (KV allows 1,000
writes a day account-wide). Checked with `scripts/frameworks-probe.ts` on the staging lab tenant: every figure
matches an independent count (computers without an agent 0, My Assets without owner 4, open new devices 11, open
sightings 0, 2 of 7 networks fully scanned in 90 days); the Monthly PDF renders the section. Server tests 968.

### Shape

One page, **Frameworks**, under Reports in the sidebar, with tabs **BNM RMiT** and (build 3) **PDPA**. Each tab is a
list of requirements; each row shows:

- the paragraph and what it asks, paraphrased (never quoted);
- the live figure from UMEagleEye, linking to the list behind it (Inventory filter, Alerts view, Discovery, SBOM);
- a status: **No open issues**, **Needs attention**, **Partial evidence** (UMEagleEye covers part of it) or
  **Outside UMEagleEye**; the rule for "Needs attention" is written on the row;
- "as of" time.

No overall score or percentage. The Outside rows are listed (folded) so the page never implies full coverage.

### RMiT rows (data already held)

| RMiT | Figure | Needs attention when |
|---|---|---|
| 11.3(h), App 12 §8.1.2 Asset inventory | assets; % with an agent; % listed by a connected tool; Listed only | any computer in use without an agent, or Not seen > 0 |
| App 12 §8.1.7 Asset owners | assets without an owner | > 0 in My Assets |
| 10.16 Shadow IT | unclaimed new devices; Not in any register | > 0 |
| App 12 §8.1.8 Disposal | Retired but active | > 0 |
| 10.17(a) Hardening baseline | organisation %, devices at target, weakest requirement | organisation % below the tenant's target |
| 10.17(c), 10.18(a) Known flaws, end of life | open CVE alerts; exploited; unsupported OS | any exploited open, or any unsupported OS |
| 10.18(b) Patch turnaround | overdue alerts; % fixed on time (30 days) | overdue > 0 |
| 10.15 SBOM | computers with an up-to-date SBOM | any computer with an agent and no SBOM in 2 days |
| 10.41 Network blueprint | networks; mapped by a network agent | always **Partial** (no segment / zone design) |
| 11.10, App 5 C.4 Threat intelligence | sources and freshness (MyCERT first) | a source failed or > 36 h old |
| App 5 C.2(f) Signs of compromise on endpoints | agents with threat sightings on; open sightings | open sightings > 0; **Partial** if sightings are off on some computers |
| **App 5 D.2 Quarterly vulnerability assessment** (new figure) | per network: last full active scan | a network with devices and no full scan in 90 days |
| **App 5 C.3 Monthly threat assessment** (new figure) | last Monthly report (made automatically on the 1st, decision 2) | none in the last 31 days |
| App 12 §17.1.3(c) Time to respond | median time to fix (90 days) | never (shown, not judged) |

Outside UMEagleEye (folded): governance and board duties, project delivery, data centres and availability, backup and
recovery, third parties and cloud management, incident response plans and drills, reporting to BNM, digital services
and fraud, audits, awareness training, DDoS protection, DLP, 24x7 SOC, penetration tests and red teaming.

### Build

- `lib/frameworks/measures.ts` (pure): the status rules above, tested.
- `services/frameworkMeasures.ts`: one set of aggregate queries per tenant (the same SQL as the Inventory filters,
  Alerts views and dashboard cards, so every figure equals its list), kept in KV for 10 minutes, so opening the page
  does not keep the database awake.
- `lib/frameworks/rmitOrg.ts`: the rows (paragraph, paraphrase, which measure, which link).
- `routes/frameworks.ts`: `GET /api/v1/frameworks/:framework` (same view action as Reports).
- Last full scan per network: from the Discovery scan records (kept 180 days, enough for the 90-day rule).
- Frontend: `FrameworksPage.jsx` built from the shared parts (Tabs, StatTile, PanelList, SidePanel for a row's detail,
  Badge for status); sidebar entry under Reports.
- PDF: a "BNM RMiT: organisation level" section in the Monthly and Executive reports.
- Evaluation: on the staging lab tenant, the expected figures written first (as for integrations), then compared.

No migration. Effort: about 1.5-2 sessions.

---

## Build 3: the PDPA tab

**BUILT, on staging 29 Nov 2026** (Worker e0f9b47d; migration 0050 applied to staging only):
`lib/frameworks/pdpa.ts` (11 rows, 9 outside items), `lib/breach.ts` (criteria, deadlines, retention, DPO record),
`lib/personalData.ts` (suggestions), all with tests; `routes/breaches.ts` (list, prefill from an alert, add,
update, CSV export, delete only after retention; audited); `routes/frameworks.ts` PDPA tab, `/pdpa/systems`,
`/pdpa/dpo`; `PUT /assets/:id/personal-data` (audited) and the `personal_data` Inventory filter; actions
`breach.view` and `breach.edit` (group "Data protection (PDPA)", not in any preset: granted by the Tenant
Superadmin); alert detail carries the asset's marking and its register entry; PDPA section in the Monthly and
Executive PDFs. Frontend: Frameworks tabs BNM RMiT / PDPA / Breach register, the review list and DPO record in
their rows' side panels, the asset page's Personal data field, the 72-hour notice on possible-compromise alerts.
Probe on the staging lab: 2 suggestions, 2 open possible compromises (matches an independent count), no DPO.

### What the PDPA asks (sources: Act 709; Amendment Act 2024; PDP Standard 2015; Commissioner's guidelines 2025)

*Checked against the official texts (29 Nov): Act 709 reprint as at 15 September 2026 (English and BM, pdp.gov.my,
includes Act A1727); Act A1727; P.U.(B) 522 (commencement); DPO Guideline v1.0 (25 Feb 2025, English and BM); CBPDT
Guideline v1.0 (29 Apr 2025). Section numbers below are **Act 709** numbers (A1727's own section numbers differ: do
not mix them in outward material).*

- **Who it binds:** every person processing personal data in commercial transactions: in practice every SME with
  customers or staff ("data controller" since 1 April 2025, formerly "data user"). Since **1 April 2025** data
  **processors** must comply with the Security Principle themselves (**s.5(1A)** and the amended **s.9(1)-(2)**).
- **Penalty** for breaching a principle: up to **RM1 million and/or 3 years** (s.5(2), from 1 April 2025; was
  RM300,000 / 2 years). Failing to notify the Commissioner of a breach: up to RM250,000 and/or 2 years (s.12B(3)).
- **Security Principle (s.9) and the PDP Standard 2015:** practical steps against loss, misuse, unauthorised access.
  The **Standard 2015** (made 23 Dec 2015 under regs 6-8 of the PDP Regulations 2013, official bilingual PDF on
  pdp.gov.my) is **still the one in force** (checked 29 Nov 2026); a revision ("PDP Standard 2025", consultation papers
  04/2024 and 4/2025) has not been issued. Its security items for electronic data (para 4.1):
  1 register staff who process personal data; 2 end access when staff leave or change role; 3 control and limit
  staff access; 4 user ID and password for authorised staff; 5 cancel them immediately when no longer needed;
  6 physical security of the storage site; 7 keep backup / recovery and antivirus updated; 8 protect systems from
  malware; **9 no transfer by removable media or cloud without written consent from top management; 10 record every
  such transfer**; 11 cloud transfers follow Malaysian and foreign PDP law; 12 keep records of access to personal data;
  13 staff confidentiality; 14 contracts with third parties that process data.
  **Not in the 2015 Standard:** patching, encryption, password strength, MFA, vulnerability scanning, incident
  response (patching and password policy appear only as examples in the 2024 consultation paper).
  Retention items (para 6.1) include records of disposal, a disposal schedule for data inactive 24 months, and **no
  storing personal data on removable media without written approval from top management** (item 7).
- **Retention Principle (s.10):** destroy or permanently delete personal data no longer needed.
- **Breach notification (s.12B, from 1 June 2025; Guideline: Data Breach Notification v1.0, 25 Feb 2025, read with
  Circular No. 2/2025):**
  - Tell the Commissioner "as soon as practicable and no later than **72 hours**" (G 6.1), counted in practice from
    when the controller becomes aware of or confirms the breach (G 6.2), if it causes or is likely to cause
    **significant harm** (G 5.1). Any **one** of five criteria is enough (G 5.2-5.5): physical harm, financial loss,
    credit or property damage; misuse for illegal purposes; **sensitive personal data**; data that combined could
    enable identity fraud; **significant scale = more than 1,000 data subjects**. Missing details within 30 days
    (G 7.5); a late notice needs written reasons and evidence (G 7.7). Filed online at pdp.gov.my or by email.
  - Tell **affected people** without unnecessary delay and **no later than 7 days** after notifying the Commissioner
    (G 9.1), on the same test **minus the 1,000-people criterion** (G 8.2).
  - Keep a **register of every breach, notified or not**, for **at least 2 years** (G 14.1: from the notification;
    Circular 4(7): from the breach, in physical and electronic form). Minimum contents (G 14.1.1-14.1.5): when the
    controller became aware, root cause, types of data, estimated people and records affected, the system involved,
    likely consequences, chronology, containment and recovery, notifications made or the reason for not notifying.
  - Processors are not bound by s.12B directly; the controller's contract must make them report promptly (G 12).
  - The 72 hours come from the guideline, not the Act (s.12B(1) says "as soon as practicable"). Penalty for not
    notifying: up to RM250,000 and/or 2 years.
- **Data Protection Officer (s.12A, from 1 June 2025):** the DPO Guideline para 4.2 requires one when processing
  personal data of **exceeding 20,000** data subjects, **sensitive personal data including financial information of
  exceeding 10,000**, or activities that need **regular and systematic monitoring** of personal data. Registered with
  the Commissioner within **21 days** of appointment (para 7.1, through daftar.pdp.gov.my), changes within 14 days.
  The DPO must be proficient in BM and English, and either resident in Malaysia **or** easily contactable (para 6.10).
- **Sensitive personal data (s.4):** physical or mental health, political opinions, religious or similar beliefs,
  (alleged) offences, **biometric data** (added 1 April 2025), and anything the Minister adds by order. Financial data
  is not in the Act's definition (only grouped with it for the DPO threshold).
- **Notice (s.7(3))** must be in the **national language and English** (not changed by A1727).
- **Cross-border transfer (s.129):** the whitelist is gone; transfer where the destination has a substantially
  similar law or an adequate level of protection, or an exception applies (CBPDT Guideline: transfer impact
  assessments, valid up to 3 years).

### Rows

| PDPA | Figure | Needs attention when |
|---|---|---|
| s.9 Systems holding personal data (new field) | assets marked personal / sensitive; suggestions not yet reviewed | suggestions waiting, or none marked at all |
| s.9 + Standard: security of those systems | their baseline %, below target, open exploited / critical CVEs, overdue | any exploited or overdue on a marked system |
| s.9: exposed personal-data systems | marked systems internet-facing, or with an exposure alert (database without a password, RDP from the internet) | > 0 |
| Standard 4.1(7)(8): antivirus updated, malware protection | baseline group *Endpoint protection*, all computers (staff computers handle personal data too) | below target |
| Standard 4.1(3)(4): controlled access, user ID and password | baseline checks for guest accounts, empty passwords, automatic login, admin count (**supports**: the Standard asks for IDs and passwords, not their strength) | any of those failing |
| **Standard 4.1(9)(10), 6.1(7): removable media** | **not checked yet** (see the removable media check, build 4) | **Partial** until checked |
| Standard 4.1(12): records of access | baseline group *Logging and time* (**Partial**: OS logs, not records of access to personal data) | below target |
| s.9 practical steps (not named in the 2015 Standard): patches, disk encryption, password strength | baseline groups *Patches*, *Disk encryption*, *Passwords* + OS update alerts, labelled "beyond the 2015 Standard; proposed in its revision" | below target or open |
| s.12B Breach readiness | compromise alerts (tier 1) on any device, more prominently on marked systems, with the time since first seen against 72 h; breach register entries with a notification still due | any open compromise alert not yet assessed, or a register entry past a deadline |
| s.12A DPO | DPO recorded (name, contact, date registered with the Commissioner), or "not required" with the reason (the guideline para 4.5 suggests keeping one) | neither recorded: **Partial** (UMEagleEye cannot count data subjects) |
| s.10, Standard 6.1 Retention / disposal | Retired but active; marked systems unseen for 30 days (**Partial**: disposal records and schedules are kept outside UMEagleEye) | > 0 |
| Standard 4.1(7): backup / recovery updated | not visible to UMEagleEye | **Outside** |

Outside UMEagleEye (folded): staff register and leavers' access (4.1(1)(2)(5)), physical security (4.1(6)),
confidentiality (4.1(13)), third-party contracts (4.1(14)), cloud transfer rules (4.1(11)), consent and notice to
individuals, disclosure, access and correction requests, data portability, data integrity standard, registration of
data controllers, cross-border transfers.

The rows live in one data file (`lib/frameworks/pdpa.ts`) with the Standard's item numbers, so when the revised
Standard is issued only that file and its tests change.

### New pieces

1. **"Holds personal data" on an asset:** *not marked / none / personal / sensitive*, set by a person (audited), never
   by a scan. UMEagleEye **suggests** candidates to review: database ports, Windows file servers, mail servers. Shown
   on the asset page, an Inventory filter chip and the PDPA tab. Migration 0050 (one column).
2. **Breach readiness on the alert:** a compromise alert on a marked system says "This may be a personal data breach:
   if confirmed and it may cause significant harm (for example sensitive data, or more than 1,000 people), the
   Commissioner's guideline asks for notice within 72 hours", with the time since first seen. A person decides;
   UMEagleEye never decides a breach happened or that the threshold is met.
3. **Breach register** (decided): *Record in breach register* from the alert, or by hand for a breach UMEagleEye did
   not see (a lost laptop, an email sent to the wrong person). Fields follow G 14.1: when you became aware, root cause,
   types of data (sensitive yes / no), estimated people and records, system involved (linked asset), likely
   consequences, chronology, containment and recovery, and notifications: Commissioner (date, reference) and affected
   people (date), or the reason for not notifying. A helper shows the significant-harm criteria and the two deadlines
   (72 hours, then 7 days) from the date of awareness. Every entry kept at least 2 years from the **later** of the
   breach date and the notification date (meets both the guideline and the circular); exportable as PDF / CSV for the
   Commissioner. Its own table in 0050 (closed alerts are deleted after 365 days).
4. **DPO record:** tenant settings (Tenant superadmin): name, email, date registered. In 0050.
5. PDF: a "PDPA: security evidence" section in the Monthly and Executive reports.

(The agent privacy notice in BM and English moved to build 4, decision 5.)

### UMEagleEye's own PDPA position (for the product benchmark)

UMEagleEye is a data processor for its customers (owners' names, users' names from integrations, device names), so
since April 2025 it is bound by the Security Principle itself. The benchmark (parked) should cover: where data is
stored (Cloudflare, Neon region), cross-border transfer, the processor contract customers would sign, retention, and
the BM/English notice.

Effort: about 2-2.5 sessions plus 0.5 for the agent notice. Migration 0050.

---

## Build 4 status

**BUILT, on staging 29 Nov 2026** (Worker 4f43d577; migration 0051 applied to staging only; agent builds
0.1.0+20261129T094701Z.d70ce03 Windows and 0.1.0+20261129T094832Z.d70ce03 Linux in staging R2):
- Language settings (0051): `users.language` (Settings › Language / Bahasa, `PUT /auth/me/language`) and
  `tenants.report_language` (scheduled reports, Tenant Superadmin). `lib/language.ts`.
- Agent privacy notice in Malay and English, English prevails (`privacy.py`, CONSENT_VERSION 8); it also now says
  threat sightings check running programs' fingerprints (shipped 23 Nov, missing from the notice until now).
- USB storage facts on all three collectors; `lib/removableMedia.ts` judges blocked / read only / encryption
  required / allowed; asset page field; PDPA row *Removable media controlled* now counts computers (never scored).
- Reports in Malay: `frontend/src/utils/reportText.js` (every PDF word), `workers/src/lib/storyText.ts` (verdict,
  actions, reasons), language per report on the Reports page, the user's language by default, the tenant's for
  scheduled reports. Frameworks rows: titles translated, figures still English (noted in the report).
- AI advisories and the assistant answer in the user's language (`answerLanguage` in their prompts).
- Alerts: type labels, filter groups and descriptions, the next step (playbook) and Why this alert, via `tr()`
  (`frontend/src/i18n/lang.js`).
- Emails: Malay first, then English (`lib/mailText.ts`): MFA reset and recovery code in full, ownership emails
  with a Malay summary.
- Glossary: `docs/i18n/glossary-ms.md`. Self-reviewed (fixes: "Tugaskan" for assigning alerts, "Eskalasi" for
  escalate, short column headers, no double brackets); a native speaker reviews before release.
- Tests: server 1001 (key parity, no English left in the Malay report text, Malay dates), agent 728.

## Bahasa Melayu: where it applies

Ranked by need, cost and who reads it.

| # | Where | Why | Cost |
|---|---|---|---|
| 1 | **Agent privacy notice** (agent window → Privacy, first-run notice) | **Required:** PDPA s.7(3) says the notice is in BM and English. Both shown, with "the English version prevails" | small; agent build |
| 2 | **PDF reports** (Executive, Monthly, Weekly), chosen per report | managers and owners read these; the Executive report is the one most often passed on | medium: report text in `reportPdf.js` + `reportStory.ts` |
| 3 | **AI advisories and the assistant** | DeepSeek writes BM well; the user's language goes into the prompt | small; needs a native speaker to spot-check |
| 4 | **Alert names, one-line explanations, Why this alert, fix text** | read every day by whoever triages | medium: `alertMeta.jsx`, `WhyAlert.jsx`, server fix text |
| 5 | **Emails** (invites, ownership notices) | first contact with a new user | small: `mailer.ts`, bilingual body |
| 6 | **The PDPA and RMiT tabs** | their readers are compliance and management | small once 7 has a framework |
| 7 | **Whole dashboard** | full localisation | large: a translation layer (`t()`) and every page's text; do page by page later (nav, Dashboard, Alerts first) |

Not translated: MyCERT advisory text (published in English), CVE descriptions, CIS setting names, product names,
paragraph numbers. Technical words keep the English Malaysian IT staff use (firewall, patch, CVE, SBOM), with the
Dewan Bahasa dan Pustaka term where it is natural (e.g. *kemas kini* for update). A glossary
(`docs/i18n/glossary-ms.md`) keeps terms consistent; I draft, a native speaker reviews.

Language setting: per user (default from the tenant), and per report when generating. Needs a column (in 0050 if
built with PDPA).

Decided: items 1-5 as one BM build (build 4) after build 3, the notice included (it needs an agent update); 6-7
later.

---

## Order and effort

| Build | What | Effort | Migration | Agent |
|---|---|---|---|---|
| 1 | RMiT release to production + docs to v18 | 0.5 session | none | rebuild + upload |
| 2 | Frameworks page, RMiT tab, VA age per network, PDF section | 1.5-2 | none | none |
| 3 | PDPA tab, personal-data field + suggestions, breach readiness + register, DPO record, PDF section | 2-2.5 | 0050 | none |
| 4 | BM: agent privacy notice, reports, advisories / assistant, alert text, emails | 2.5-3.5 | language column | notice: rebuild + Update agent |

One commit per step; staging first, verified on the lab tenant with expected figures written first; production only
after your go.

## Decisions (29 Nov)

1. **Frameworks** page under Reports.
2. Monthly report made **automatically** on the 1st of each month (00:00 Malaysia time, with the Monday weekly job's
   pattern), so App 5 C.3 can pass; manual ones still count.
3. PDPA **breach register: yes** (own table in 0050, kept at least 2 years).
4. Personal-data **suggestions on**: UMEagleEye suggests, a person confirms; nothing is set by a scan.
5. The BM privacy notice needs an agent update, so it moves **out of build 3** into the BM build (build 4), shipped
   together with the other BM items (reports, advisories / assistant, alert text, emails) after build 3.
6. BM wording: I build a glossary from official Malay sources (JPDP, NACSA, MyCERT, Dewan Bahasa dan Pustaka); a
   native speaker reviews before release.

Before build 3: every PDPA fact in this plan is checked against the official texts (the amended Act, the
Commissioner's breach notification and DPO guidelines, the PDP Standard or its replacement), and this plan corrected.
**Done 29 Nov** (sections above corrected; extracted texts were in that session's scratchpad).

### Agreed 29 Nov: the removable media check, now for the PDPA

Earlier set aside (RMiT Appendix 1 is about banks' media transport). The PDP Standard 2015, which binds every SME,
names removable media twice: no transfer (4.1(9)) or storage (6.1(7)) of personal data on it without written approval
from top management, and a record of every transfer (4.1(10)). Proposal: collect the facts in **build 4's agent
update** (no extra agent release): Windows (removable storage denied by policy, write blocked to drives without
BitLocker To Go, USB storage driver disabled), Linux (usb-storage module unavailable, USBGuard blocking by default),
macOS (managed restriction, untested). Shown on the PDPA tab and the asset page as **"USB storage: blocked /
encryption required / allowed"**, **not counted** in the baseline score (the Standard allows USB with written
approval, so "allowed" is not a failure by itself). Agreed by the user 29 Nov.

### Official Malay terms (seed for `docs/i18n/glossary-ms.md`, build 4)

From the BM Act 709 reprint (15 Sep 2026), the BM breach notification guideline and circular, the BM DPO guideline
and the BM half of the PDP Standard 2015:

| English | BM (official) |
|---|---|
| personal data breach / data breach | pelanggaran data peribadi / pelanggaran data |
| data controller / data processor / data user (old) | pengawal data / pemproses data / pengguna data |
| Data Protection Officer | pegawai perlindungan data |
| Commissioner / Department | Pesuruhjaya Perlindungan Data Peribadi / Jabatan Perlindungan Data Peribadi (JPDP) |
| significant harm / significant scale | kemudaratan yang ketara / berskala signifikan |
| data subject / affected data subject | subjek data / subjek data yang terjejas |
| without unnecessary delay | tanpa kelengahan yang tidak perlu |
| sensitive personal data / biometric data | data peribadi sensitif / data biometrik |
| security / retention / data integrity standard | Standard Keselamatan / Standard Penyimpanan / Standard Integriti Data |
| user ID and password | ID pengguna dan kata laluan |
| antivirus software | perisian anti-virus |
| backup / recovery | "Back up/Recovery System" in the Standard's text; "sistem sandaran/pemulihan" in JPDP's infographic |
| removable media device / cloud computing service | peranti media mudah alih / perkhidmatan pengkomputeran awan |
| record of access / record of disposal / disposal schedule | rekod akses / rekod pelupusan / jadual pelupusan |
| destroyed or permanently deleted | dimusnahkan atau dipadamkan secara kekal |
| notice in the national and English languages (s.7(3)) | dalam bahasa kebangsaan dan bahasa Inggeris |

### Sources (official)

- Act 709 reprint as at 15 Sep 2026, English: https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf ; BM: https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BM.pdf
- Act A1727: https://www.pdp.gov.my/wp-content/uploads/2024/11/Act-A1727.pdf ; commencement P.U.(B) 522/2024: https://www.pdp.gov.my/en/akta/personal-data-protection-amendment-act-2024-appointment-of-date-of-coming-into-operation/
- Guideline: Data Breach Notification v1.0 (BM + English): https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/02/GARIS-PANDUAN-PERLINDUNGAN-DATA-PERIBADI_-PEMBERITAHUAN-PELANGGARAN-DATA-1.pdf ; Circular No. 2/2025: https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/02/Pekeliling-DBN-1.pdf
- Guideline on Appointment of DPO v1.0: https://www.pdp.gov.my/wp-content/uploads/2025/08/GP_DPO_ENG.pdf ; BM: https://www.pdp.gov.my/wp-content/uploads/2025/08/GP_DPO_BM.pdf
- CBPDT Guideline v1.0: https://www.pdp.gov.my/wp-content/uploads/2025/08/BUKU-GARIS-PANDUAN-PEMINDAHAN-DATA-PERIBADI-RENTAS-SEMPADAN-CBPDT-BI.pdf
- PDP Standard 2015 (BM + English): https://www.pdp.gov.my/wp-content/uploads/2024/07/LatestStandard.pdf ; revision consultation 04/2024: https://www.pdp.gov.my/wp-content/uploads/2025/08/JPDP-FSB-241001-Standard-PCP-ENG-TC.pdf
