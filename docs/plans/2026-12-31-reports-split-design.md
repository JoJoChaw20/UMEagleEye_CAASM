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

Non-goals
- No new data collection, no new feeds, no email delivery, no change to the schedules (Weekly every Monday, Monthly on
  the 1st, 00:00 Malaysia time).
- No new PDF engine: jsPDF stays, in the browser (Generate) and in the report queue (scheduled), sharing one module.

Anti-goals (a failure even if it works)
- A report figure that differs from the page it names.
- Personal data beyond a username (PDPA): no email addresses, no device owner names sent anywhere new.
- An Executive briefing over 2 pages, or with CVE ids, EPSS or CVSS in it (those stay in the Weekly and Monthly).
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
2. **Scorecard tiles**: value, guide target (§12), arrow against the last period, one line of commentary (monthly SOC templates).
3. **SLA attainment counts what fell due**: of the alerts whose deadline fell in the period, the share fixed by it;
   still-open late ones stay in the denominator, so a growing backlog cannot flatter it. Monthly only, beside today's
   "resolved on time" (which stays, labelled as what it is).
4. **Overdue backlog by age band**: fixes past SLA by 0 to 30, 31 to 90, over 90 days late, per priority.
5. **Named breach list**: every fix past SLA by name, with owner and days late (Weekly: by owner; Monthly: the top 10).
6. **Coverage with freshness**: devices covered *and* seen in the last 7 days (posture coverage parts), not coverage alone.

## 8. The three layouts

Tiles show a value, its label and, where a previous period exists, an arrow with the change (green better, red worse).

### 8.1 Executive briefing (1 to 2 pages)

```
┌ UMEagleEye CAASM · Executive security briefing · <organisation> · as of 31 Dec 2026 ┐
│ SITUATION: CRITICAL                                                                │
│ 2 critical threats: 1 possible compromise and 1 exploited flaw on an internet-     │
│ facing server. 82 security fixes are past their deadline.                         │
└────────────────────────────────────────────────────────────────────────────────────┘
[Posture 49/100 ▲3] [Critical threats 2 · most urgent 1] [Fixes past SLA 82 · 77 unassigned] [Fixed on time 64% ▼5]

1. Top risks (3, business words)
   # | Risk (what could happen)            | Where (asset, function) | Due        | Owner
   1 | Attacker may already be inside       | FIN-SRV-01 (finance)    | 3 days late| unassigned
   ...
2. Decisions needed from you (only the ones that apply)
   ● Assign an owner to 2 critical threats nobody owns
   ● Approve an emergency change window: 1 exploited flaw on an internet-facing device
   ● Back the team on 82 late fixes: at this rate the backlog clears in N weeks
   ● Mandate the agent on 14 devices we cannot check for vulnerable software
3. Is it getting better? (page 2)
   Posture line, last 30 days · Exposure 40 · On time 51 · Coverage 56 (one bar each, one line why)
   Opened 120 vs fixed 98 in 30 days (backlog grew by 22)
4. Compliance at a glance
   RMiT: 3 need attention · PDPA: 1 · ISO 27001: 2 (titles of those needing attention, up to 5)
   Footnote: details in the Weekly and Monthly reports; live figures on the Dashboard.
```

Verdict levels (aligned with the Dashboard): Critical when any P1 is open or a P2 sits on an internet-facing device
(Most urgent > 0); Elevated when any P2 is open or fixes are past SLA; Stable otherwise.

### 8.2 Weekly summary (3 to 4 pages)

```
Header: Weekly security summary · week 52 (22 to 28 Dec 2026) · as of <generated>
Verdict box (as the Executive's, one sentence)
[Open P1 ▲] [Open P2] [Fixes past SLA ▲] [New alerts] [Resolved] [Resolved on time %]   (vs the week before)

1. Act now: every open P1 and P2 (up to 15), as the Alerts P1 / P2 lists
   # | Action | Asset | Why (KEV, threat intel, internet-facing...) | Due | Owner
2. Fixes past SLA by owner                        3. Due in the next 7 days (count + top 10)
   Owner      | Late | P1 | P2 | P3 | Oldest
   unassigned | 77   | 0  | 1  | 76 | 41 days
   alice      | 5    | ...
   then the 10 longest overdue by name (owner, days late)
4. What changed this week
   [New devices] [Ports opened] [Identity changes] [New exploited] [Threat-intel matches] [MyCERT touching us]
   Backlog: opened 40, closed 31 (grew by 9)
5. Week vs week (today's table, unchanged: open, P1-P2, SLA breached, new, resolved, on time, MTTR, KEV, MyCERT,
   devices, posture, baseline)
6. Vulnerable software (as the SBOM page): exploited packages, package fixes past SLA, top 5 packages to upgrade
   (package, fix-to version, computers), SBOM coverage
7. Threat intel (as the Threat intel page): matches open / past SLA / unassigned; feed health (last good run per feed)
Appendix: reviews past SLA (P4) by kind (new devices, changes), kept apart from fixes
```

### 8.3 Monthly report (4 to 6 pages)

```
Header: Monthly security report · November 2026 · as of <generated>
Verdict box
Scorecard: value · guide target · vs last month · one line
   Posture score (month end)        49 / guide 80    ▲3
   Critical threats (month end)      2 / guide 0     ▼1
   Fixes past SLA (month end)       82 / guide 0     ▲9
   SLA attainment (fell due)       71% / guide 95%   ▼4
   Resolved on time                64% / –           ▼5
   Median time to fix             3.2 d / –          ▲0.4

1. Trends: posture score by day; opened vs resolved by week; open by priority at each week end
2. SLA performance by priority (as the SLA performance page, for the month)
   Priority | Fell due | Met | Attainment | Median time to fix | Late now by age band (0-30 / 31-90 / >90)
3. Where the risk sits: top 10 assets (critical threats, fixes, internet-facing, alert handlers); exploited (P2) by kind
4. Assets and coverage (with freshness): devices in service (added / removed), in My Assets, typed, seen in 7 days,
   agents online, SBOM coverage, no owner, not seen 30 days, security baseline %
5. Vulnerability management: package alerts opened / closed, exploited packages, top 10 packages by computers affected
6. Threat intel: MyCERT advisories published / touching us, matches opened / closed
7. Compliance: RMiT, PDPA, ISO 27001, every row (today's tables, unchanged)
8. Top 10 fixes past SLA by name (owner, days late)
Appendix: how the figures are made (posture formula, SLA targets in force), the old appendix A to C as needed
```

## 9. Data per report (the payload)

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

## 10. Reports page

- Type picker (Executive briefing, Weekly summary, Monthly report) with one line under it saying who it is for and what
  period it covers; the picked type generates only its report.
- Superadmin: the organisation picker also chooses whose report is generated (empty: all organisations).
- The list shows the type and the period covered (today's readable titles stay).

## 11. Validation (staging first)

- Unit tests: the verdict levels, decisions, age bands, SLA attainment (denominator includes still-open late alerts),
  period bounds in Malaysia time (week, month, month across a year end).
- D1 tests: each type's payload against the page figures it names, on the seeded world.
- PDF tests: each type builds in EN and BM without overflow; the Executive is at most 2 pages on the seeded world.
- Queue path: a scheduled Weekly and Monthly still build (consumer test).
- Staging script: for lh network, jo network and KGTEST-Alpha, every report figure against its page (as
  `final-check.mjs`), and a generated PDF of each type looked at page by page.
- Full suite, then staging deploy, then the user's review; prod only after approval.

## 12. Decisions after the builder check (31 Dec 2026)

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

## 13. Left to the builder

- Exact wording of sentences and decisions (EN and BM), within the rules above.
- How the small charts are drawn with jsPDF primitives (lines and bars), and page breaks.
- Which existing route code is moved into services to be shared, as long as the pages' figures do not change.
- Thresholds that turn a figure into a decision line (for example how many late fixes call for "back the team").
