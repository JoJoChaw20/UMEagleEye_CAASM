# Reports: three reports for three readers (design)

Date: 31 Dec 2026. Status: design, awaiting approval. Build and validate on staging first; prod only after approval.

## 1. Why

Today the Executive briefing, the Weekly summary and the Monthly report are one PDF layout (`frontend/src/utils/reportPdf.js`)
with small differences: the period (7 / 30 / 30 days), a week-vs-week table in the Weekly, the RMiT / PDPA / ISO tables
(all rows in the Monthly, "needs attention" rows in the Executive) and an appendix the Executive leaves out. So the
Executive briefing is 3 to 4 pages of technical tables, and none of the three answers its own reader's question.

Each report now gets its own reader, its own question and its own layout:

| Report | Reader | Pages | The question it answers |
|---|---|---|---|
| Executive briefing | Director / management | 1 to 2 | How exposed are we, is it getting better, what do you need from me? |
| Weekly summary | Security / IT team lead | 3 to 4 | What must my team act on this week, who owns it, what is late? |
| Monthly report | Management and auditor | 4 to 6 | How did we do this month against our targets, and is it on record for RMiT / PDPA / ISO? |

On the Reports page the user picks the type (Executive, Weekly, Monthly); each type builds only its own report.

## 2. Goals, non-goals, anti-goals

Goals
- Three distinct layouts, chosen by the type picker, each built only from the data its layout needs.
- Every figure equals the page it names (the Dashboard, Alerts, SBOM, Threat intel, SLA performance, Frameworks pages,
  as aligned on 30 to 31 Dec 2026): P1 to P4 tiers, the owner rule (alert assignee, else its advisory's), fixes past SLA
  (P1 to P3) apart from reviews past SLA (P4), posture score v2.
- Each report keeps the current storyline order: verdict, what to act on, where the risk sits, what changed, progress,
  coverage, compliance.
- English and Bahasa Melayu, as today (`reportText.js`, `lib/storyText.ts`).
- Plain words, in sentences or bullet points, with no dot separators (§8); no key point dropped.

Non-goals
- No new data collection, no new feeds, no email delivery, no change to the schedules (Weekly every Monday, Monthly on
  the 1st, 00:00 Malaysia time).
- No new PDF engine: jsPDF stays, in the browser (Generate) and in the report queue (scheduled), sharing one module.

Anti-goals (a failure even if it works)
- A report figure that differs from the page it names.
- Personal data beyond a username (PDPA): no email addresses, no device owner names sent anywhere new.
- An Executive briefing over 2 pages, or a term used without its first-mention explanation (§8).
- Words joined by dots ("·") instead of sentences or points.
- Breaking the scheduled reports or the Frameworks page, which reads the last automatic Monthly report.

## 3. Constraints (from the code today)

- `GET /reports/data?type=&lang=` builds the data (`services/reportData.ts` + `services/reportStory.ts`); the browser draws
  the PDF and uploads it (`POST /reports/upload`). The report queue (`queues/consumer.ts`) draws the same PDF with the same
  module for the scheduled reports. Both paths must keep working.
- Scheduled file names are fixed per week / month / tenant (`lib/monthlyReport.ts`, `cron/nightly.ts`); the Frameworks
  page finds `report:report_monthly_*`.
- Superadmin with no organisation chosen: the all-organisations report (SLA targets across organisations, as
  `slaPolicyAcross`).
- D1 limits: subrequests per Worker invocation; keep the report data to a bounded number of queries.

## 4. Approaches

A. **One data endpoint and one PDF module, three layouts (chosen).** `/reports/data` builds a per-type payload from the
   same services the pages use; `reportPdf.js` keeps its drawing primitives (header, tiles, tables, section titles) and
   dispatches to `buildExecutive`, `buildWeekly`, `buildMonthly`. Shared figures come from one place, so the three
   reports cannot drift from each other or from the pages.
B. Three endpoints and three PDF modules. Simpler to read one at a time, but the queries would be copied three times and
   drift: the problem just fixed on the dashboard.
C. Server-side HTML to PDF (Cloudflare Browser Rendering). Better typography, but a new paid dependency and a rewrite of
   the queue path, for no change in what the reader learns.

## 5. Periods (decided)

- **Executive:** as of now; trends against 30 days earlier.
- **Weekly:** the last finished week, Monday to Sunday, Malaysia time (the same week as the week-vs-week table and the
  scheduled Weekly); the "act now" lists are as of generation and say so.
- **Monthly:** the last finished calendar month, Malaysia time (as the scheduled Monthly and its file name); state lists
  as of generation. A manual Monthly mid-month reports the last finished month too (our call: an auditor needs a closed
  period; month-to-date is what the Dashboard is for).

## 6. Shared corrections (all three reports)

| Today | Becomes | Source (same as the page) |
|---|---|---|
| Tiles by severity (open critical / open high) | Priorities P1 to P4 | Alerts `stats/summary` by_tier |
| "Exploited or threat intel" | Critical threats (P1 + P2), Most urgent | Dashboard overview `urgent_issues`, posture `act_now` |
| "Past target" = every late alert (reviews included) | Fixes past SLA (P1 to P3); reviews past SLA apart | Alerts `sla_breaches_fix`, `sla_breaches_review` |
| Remediation progress = AI advisories by status | Alerts by workflow status (open, in progress, resolved, accepted risk) | events status counts |
| Unassigned = alert assignee only | Owner rule: alert assignee, else its advisory's | `lib/eventStatus.ts` ownerExpr |
| Score trend = latest snapshot minus the day before (mixes v1 and v2) | Score v2 now, and v2 at the period start, recomputed | `postureHistory` |
| Threat intel = global indicator counts per feed | This organisation's matches (open, past SLA, unassigned) and feed health | `/cti/stats` |
| No SBOM figures | Exploited packages, vulnerable packages, package fixes past SLA, SBOM coverage | `/sboms/computers` |
| Superadmin's organisation picker only filters the list | Generate builds the chosen organisation's report (`tenant_id`) | Reports page, `/reports/data` |

Dead data removed from the payload: `event_by_type` (includes closed alerts), the 72-hour advisory "SLA" count,
`top_assets` by criticality (unused), global `cti_summary`.

## 7. Ideas taken from industry reports (only where they fit our structure)

1. **Situation, change, ask** (vulnerability-management narrative template): the Executive's three blocks.
2. **Scorecard tiles**: value, guide target (§13), arrow against the last period, one line of commentary (monthly SOC templates).
3. **SLA attainment counts what fell due**: of the alerts whose deadline fell in the period, the share fixed by it;
   still-open late ones stay in the denominator, so a growing backlog cannot flatter it. Monthly only, beside today's
   "resolved on time" (which stays, labelled as what it is).
4. **Overdue backlog by age band**: fixes past SLA by 0 to 30, 31 to 90, over 90 days late, per priority.
5. **Named breach list**: every fix past SLA by name, with owner and days late (Weekly: by owner; Monthly: the top 10).
6. **Coverage with freshness**: devices covered *and* seen in the last 7 days (posture coverage parts), not coverage alone.

## 8. Writing rules (all three reports)

Every report is read by people who do not work in security every day. The words change; no key point is dropped.

1. **Sentences or bullet points, never fragments joined by dots.** No "·" or "|" between words in titles, tiles, headers or
   notes. Write "Weekly security summary for 22 to 28 December 2026", not "Weekly security summary · week 52".
2. **The system's own terms, explained once.** Reports use the terms the user sees on the pages (P1 to P4, SLA, KEV,
   SBOM, posture score, threat intel, MyCERT, internet-facing), so the report and the system read alike. The first time a
   term appears in a report it carries a short plain explanation in brackets, for example "Fixes past SLA (past their fix
   deadline)". Terms the pages never show (EPSS, CVSS) stay out of the main text (decided by the user, 31 Dec 2026).
3. **Every figure says what it means.** A tile has its number, a plain label, and one short line on why it matters.
4. **Every table has a one-line lead-in** saying what the list is and what to do with it.
5. **Numbers in words a reader can act on**: "3 days late", "due in 2 days", "41 days late", not timestamps or scores out
   of context.

First-mention explanations (the term stays; the explanation follows it once per report, English and Bahasa Melayu).
The layouts below are written in the plain explanations to show the meaning; the PDF text uses the term first.

| Term (kept) | Explanation on first mention |

|---|---|
| P1 Compromise | Priority 1: possible break-in |
| P2 Exploited | Priority 2: flaw attackers are using now |
| P3 Fix | Priority 3: security fix to apply |
| P4 Review | Priority 4: change to review |
| Critical threats (P1 + P2) | Critical threats (possible break-ins and flaws attackers are using) |
| Most urgent | Most urgent (break-ins, or attacked flaws reachable from the internet) |
| SLA, past SLA | Fix deadline, past its deadline |
| SLA attainment | Fixes done by their deadline (of those that fell due) |
| MTTR, median time to resolve | Typical time to fix |
| Posture score | Security score (out of 100) |
| Exposure / On time / Coverage | How exposed we are / How well we keep deadlines / How much we can see |
| CISA KEV | List of flaws known to be used by attackers (US CISA) |
| MyCERT advisory | MyCERT warning (Malaysia's national response team) |
| Threat-intel match | Warning sign seen on our device (to check, not proof of attack) |
| Internet-facing | Reachable from the internet |
| Asset | Device |
| SBOM, SBOM coverage | Software list, computers whose software we can check |
| Vulnerable package | Software with a known flaw |
| Agent | UMEagleEye agent (software on the device that reports to us) |
| Security baseline | Security settings check |
| EPSS, CVSS, CVE id | Weekly and Monthly appendix only, explained once ("chance of attack", "severity rating") |
| Advisory | AI fix guide |
| RMiT / PDPA / ISO 27001 | Full name once: Bank Negara RMiT, Personal Data Protection Act, ISO 27001 security standard |

## 9. The three layouts

Tiles show a number, a plain label, one line on why it matters, and, where a previous period exists, an arrow with the
change (green better, red worse).

### 9.1 Executive briefing (1 to 2 pages, plain words only)

```
Header band
  Executive security briefing for <organisation>
  Situation as of 31 December 2026, compared with 30 days earlier

Situation box
  Situation: critical
  We have 2 critical threats: 1 possible break-in and 1 flaw attackers are using, on a server reachable from the internet.
  82 security fixes are past their deadline.

Four tiles
  Security score: 49 out of 100, up 3 in 30 days.
  Critical threats: 2, of which 1 is most urgent.
  Fixes past their deadline: 82, of which 77 have no one assigned.
  Fixes done on time: 64%, down 5 points in 30 days.

1. Top 3 risks
   Lead-in: the three things most likely to hurt us, worst first.
   Each risk as points:
     - What could happen: an attacker may already be inside.
     - Where: FIN-SRV-01.
     - Deadline: 3 days late.
     - Handled by: no one yet.

2. Decisions needed from you (only those that apply)
   - Assign someone to the 2 critical threats that no one is handling.
   - Approve an urgent change window to fix 1 attacked flaw on a device reachable from the internet.
   - Support the team on 82 late fixes: at the current pace the backlog clears in about N weeks.
   - Require the UMEagleEye agent on 14 devices whose software we cannot check.

3. Is it getting better? (page 2)
   - Security score over the last 30 days, as a line.
   - How exposed we are: 40. How well we keep deadlines: 51. How much we can see: 56. One bar and one sentence each.
   - In 30 days, 120 new problems were found and 98 were fixed, so the backlog grew by 22.

4. Compliance at a glance
   - Bank Negara RMiT: 3 points need attention.
   - Personal Data Protection Act: 1 point needs attention.
   - ISO 27001 security standard: 2 points need attention.
   - The titles of those points, up to 5.
   Closing line: the Weekly and Monthly reports hold the details; the Dashboard shows the live figures.
```

Situation levels (aligned with the Dashboard): critical when a possible break-in is open, or an attacked flaw sits on a
device reachable from the internet (Most urgent above 0); elevated when an attacked flaw is open or fixes are past their
deadline; stable otherwise.

### 9.2 Weekly summary (3 to 4 pages)

```
Header band
  Weekly security summary for <organisation>
  Week of 22 to 28 December 2026 (week 52), with open work as of <generated>

Situation box (one sentence, as the Executive's)

Six tiles (the week, against the week before)
  Possible break-ins open (Priority 1)        Flaws attackers are using, open (Priority 2)
  Fixes past their deadline                    New problems found this week
  Problems fixed this week                     Fixes done by their deadline (%)

1. Act now
   Lead-in: every open Priority 1 and 2 problem, worst first, as listed on the Alerts page.
   Table: number, what to do, device, why it matters (attackers are using it, warning sign seen, reachable from the
   internet), deadline, handled by (username or "no one yet").

2. Late fixes by person
   Lead-in: who holds the late fixes; the "no one yet" row needs an owner first.
   Table: handled by, late fixes, of which Priority 1, 2 and 3, the oldest one's days late.
   Then the 10 longest-late fixes by name, with who handles each and how many days late.

3. Due in the next 7 days
   Lead-in: fixes that become late this week if no one acts. Count, then the 10 nearest.

4. What changed this week
   - New devices found: N. New open ports: N. Device identity changes: N.
   - New flaws attackers are using: N. New warning signs on our devices: N. MyCERT warnings that concern us: N.
   - The backlog: 40 new problems, 31 fixed, so it grew by 9.

5. This week against last week
   Table: measure, this week, last week, change. Rows: open problems, critical threats, fixes past their deadline,
   changes to review past their deadline, new problems, problems fixed, fixes done by their deadline (%), typical time
   to fix, open flaws attackers are using, MyCERT warnings that concern us, devices, security score, security settings
   check (%).

6. Software with known flaws (as the SBOM page)
   - Software flaws attackers are using: N. Software fixes past their deadline: N.
   - Top 5 upgrades: software, version to upgrade to, computers affected.
   - Computers whose software we can check: N of M.

7. Warning signs (as the Threat intel page)
   - Warning signs open: N. Past their deadline: N. Handled by no one: N.
   - Warning sources working: MyCERT, CISA list, ThreatFox, each with its last good update.

Appendix: changes to review (Priority 4) past their deadline, by kind (new devices, other changes), kept apart from fixes.
```

### 9.3 Monthly report (4 to 6 pages)

```
Header band
  Monthly security report for <organisation>
  November 2026, with open work as of <generated>

Situation box (one sentence)

Scorecard (each row: this month, guide target, against last month, one sentence)
  - Security score at month end: 49 out of 100. Guide: 80. Up 3.
  - Critical threats at month end: 2. Guide: 0. Down 1.
  - Fixes past their deadline at month end: 82. Guide: 0. Up 9.
  - Fixes done by their deadline, of those that fell due: 71%. Guide: 95%. Down 4 points.
  - Problems fixed on time: 64%. Down 5 points.
  - Typical time to fix: 3.2 days. Up 0.4 days.

1. Trends
   - Security score by day.
   - New problems against problems fixed, by week.
   - Open problems by priority at the end of each week.

2. Deadlines by priority (as the SLA performance page, for the month)
   Lead-in: how well each priority met its fix deadline this month.
   Table: priority, fell due, met, share met, typical time to fix, late now (up to 30 days, 31 to 90, over 90 days).

3. Where the risk sits
   - The 10 devices with the most serious open problems: critical threats, fixes, reachable from the internet, how many
     people handle them.
   - Flaws attackers are using, by kind (software, Windows updates, services, MyCERT warnings).

4. Devices and how much we can see
   - Devices in use: N (N added, N removed). Confirmed as ours: N. With a device type: N. Seen in the last 7 days: N.
   - UMEagleEye agents online: N of M. Computers whose software we can check: N of M.
   - Devices with no owner recorded: N. Not seen for 30 days: N. Security settings check: N%.

5. Software with known flaws
   - New this month: N. Fixed this month: N. Flaws attackers are using: N.
   - Top 10 software to upgrade, by computers affected.

6. Warning signs
   - MyCERT warnings published this month: N, of which N concern our devices.
   - Warning signs on our devices: N new, N closed.

7. Compliance (every point, as the Frameworks page)
   Bank Negara RMiT, Personal Data Protection Act, ISO 27001 security standard.

8. The 10 longest-late fixes, by name, with who handles each and how many days late.

Appendix: how the figures are made (the security score formula, the fix deadlines in force), and the technical names
behind the plain words (CVE id, CVSS severity rating, EPSS chance of attack).
```

## 10. Data per report (the payload)

`/reports/data?type=executive|weekly|monthly&lang=&tenant_id=` returns a common part and only its type's part:

- Common: organisation, period (start, end, label), generated_at, language, verdict, posture (v2 now and at period
  start, parts), tiers (by_tier, by_tier_unassigned), fixes / reviews past SLA, critical threats and most urgent, SLA
  policy in force.
- Executive: top 3 risks (priority actions, business wording), decisions, posture history (30 days), opened vs fixed
  (30 days), framework attention counts and titles.
- Weekly: act-now list (P1, P2), past SLA by owner and the 10 longest, due in 7 days, week changes, week vs week, SBOM
  summary, threat-intel summary, P4 reviews by kind.
- Monthly: scorecard (this month and last), trends (daily posture, weekly opened / resolved / open by tier), SLA
  performance by priority for the month with age bands, hotspots, coverage, vulnerability management, threat intel,
  frameworks (all rows), top 10 past SLA.

Where a page already has the figure, the report calls the same service (extracting it from the route into
`services/` where it lives in a route today, for example the Alerts `stats/summary` counts and the SBOM / threat-intel
summaries). The week figures come from the recorded weeks (`services/weekly.ts`); the month figures from the same
SQL with month bounds (`computeWeeks` generalised to any start and end).

## 11. Reports page

- Type picker (Executive briefing, Weekly summary, Monthly report) with one line under it saying who it is for and what
  period it covers; the picked type generates only its report.
- Superadmin: the organisation picker also chooses whose report is generated (empty: all organisations).
- The list shows the type and the period covered (today's readable titles stay).

## 12. Validation (staging first)

- Unit tests: the verdict levels, decisions, age bands, SLA attainment (denominator includes still-open late alerts),
  period bounds in Malaysia time (week, month, month across a year end).
- D1 tests: each type's payload against the page figures it names, on the seeded world.
- PDF tests: each type builds in EN and BM without overflow; the Executive is at most 2 pages on the seeded world.
- Queue path: a scheduled Weekly and Monthly still build (consumer test).
- Staging script: for lh network, jo network and KGTEST-Alpha, every report figure against its page (as
  `final-check.mjs`), and a generated PDF of each type looked at page by page.
- Full suite, then staging deploy, then the user's review; prod only after approval.

## 13. Decisions after the builder check (31 Dec 2026)

Calls made (the designer's, with the reason; the user may overrule):

1. **State figures vs period figures.** Two kinds of figure, labelled as such:
   - *State* (open P1 / P2, critical threats, fixes past SLA, coverage): **as of generation**, labelled "now". They equal
     the live pages. They carry no arrow, except the posture score, which is v2 recomputed at both ends (`postureHistory`).
   - *Period* (new, resolved, resolved on time, SLA attainment, median time to fix): over the closed period (§5), with an
     arrow against the period before it.
   A scheduled run (00:00 Malaysia time, Monday or the 1st) makes "now" and "period end" the same instant, so the
   scheduled reports read as period-end reports.
2. **Week-vs-week table.** Its rows follow §6: "SLA breached" becomes two rows, fixes past SLA (P1 to P3) and reviews
   past SLA (P4), and the posture row is v2. The two weeks shown are computed live with the same SQL as the recorded
   weeks (`computeWeeks`, extended with a fixes-only count and the v2 score), not read from old `weekly_snapshots` rows,
   so nothing stored on the shared D1 is rewritten.
3. **Period figures and the "equals its page" rule.** As-of-now figures equal their page. Period figures use the same
   service and SQL as their page with the period's bounds (`slaPerformance` and `fixTime` take any start and end); no page
   gains a calendar-month option in this work.
4. **Where a generated report is stored.** A superadmin who picks an organisation makes that organisation's report: it is
   stored and listed under that organisation, visible to its admins as if they had made it. A report for all
   organisations is stored under `global` and listed to the superadmin only (today it is uploaded and never listed). A
   manual Monthly still counts as a Monthly report for the Frameworks page, as today.
5. **All-organisations Weekly.** Allowed; it has no week-vs-week table (recorded weeks are per organisation) and says so.

Decided by the user (31 Dec 2026):

6. **Scorecard targets are fixed guide values, labelled "guide"**, the same for every organisation and stored nowhere:
   posture score 80 (the Dashboard's "Good" band), critical threats 0, fixes past SLA 0, SLA attainment 95%. Rows with
   no sensible guide (resolved on time, median time to fix) show no target. The label keeps an auditor from reading them
   as the organisation's agreed targets.
7. **People in reports: the alert handler's username only.** Every Owner column (actions, act-now list, past SLA by
   owner, top 10 past SLA, top risks) shows the owner rule's user (alert assignee, else its advisory's) as a username,
   or "unassigned". Device owner names (`assets.owner`) leave all three reports, including the hotspots table, which
   shows the alert owners' count instead (for example "2 handlers" or "unassigned"). No email address anywhere.

## 14. Left to the builder

- Exact wording of sentences and decisions (EN and BM), within the rules above.
- How the small charts are drawn with jsPDF primitives (lines and bars), and page breaks.
- Which existing route code is moved into services to be shared, as long as the pages' figures do not change.
- Thresholds that turn a figure into a decision line (for example how many late fixes call for "back the team").
