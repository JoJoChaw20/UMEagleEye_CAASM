# Plan A: playbooks and the knowledge graph learn from scan results (design)

Date: 2027-01-01. Status: awaiting approval. Built on staging first.

## Why

The owner wants the playbooks and the knowledge to keep themselves up to date from new scan results and critical
issues, and to learn from what happened. The data side already follows scans (daily CISA KEV, EPSS, MyCERT,
ThreatFox, malicious packages; alerts close and reopen with scans; the knowledge graph syncs about 2 minutes after a
change). What is missing is learning from outcomes: a playbook run records `closed` / `still_detected` /
`nothing_to_close`, and nothing reads it.

## Goals

1. **Starts by itself.** When a scan closes an alert whose advisory is still open, the matching verification
   playbook starts without anyone clicking. The approval step (password + MFA) stays; nothing closes without a person.
2. **A failed fix is more urgent.** A run that ends `still_detected` marks the alert "fix didn't work", raises it
   within its tier, and tells the tenant in the app.
3. **Problems that come back.** A problem closed by a playbook that is found again within 90 days is marked
   "came back" on the run, raised like a failed fix, and the tenant is told.
4. **Score per playbook.** Per tenant, per playbook, over 30 and 90 days: runs, closed first time, still there,
   median days from start to close, came back. Shown on the Advisories page; the platform superadmin sees totals
   across tenants only (counts, no names: COUNTS_ONLY_RULE).
5. **The chatbot remembers fixes.** Playbook runs become per-tenant knowledge-graph nodes (fix history) linked to the
   device and the alert, and a chat tool gives the playbook scores. "Has this been fixed before?" gets an answer from
   the tenant's own history.

## Non-goals and anti-goals

- No AI writes or changes playbooks or knowledge (that is Plan B, with review; Plan C is rejected).
- No new playbook types; the three verification playbooks stay as they are.
- No change to who may approve or close.
- Anti-goal: an advisory closed without a person's approval, or a tenant seeing another tenant's history.
- Anti-goal: flooding devices with rescans (auto-start respects the existing cap of 10 active runs per tenant).

## Constraints

- Staging has no crons: everything must also run from the existing after-write queue job (kg_sync consumer) so it
  works on staging; on prod also from the 6-hourly cron.
- D1 rules from the repo (no `inArray`/`asc`/`desc(`, batch via `rawStatement`), tenant scoping on every statement,
  audit record for each automatic start (`user_id` NULL, the audit table allows it).
- One migration (0008): new columns on `playbook_runs` and the knowledge-graph outbox triggers for it.

## Approaches considered

1. **One "learning sweep" per tenant (chosen).** A single function looks at the tenant's advisories, alerts and runs
   and does goals 1-3 in one pass. It runs from the after-write queue job and the 6-hourly cron. Keeps the scan code
   untouched; a missed pass is caught by the next one.
2. **Hooks inside every scan path** (packages, ports, patches, drift). Reacts instantly, but touches four places and
   every new scan type must remember it. Rejected: more risk to working code.
3. **Compute everything at read time** (no stored "came back"). No migration, but history is lost once a problem is
   fixed again, and nothing can start runs or raise priority. Rejected.

## Design

- **Sweep** `learnFromScans(db, queue, tenantId)`:
  - Auto-start: active advisory (`open`/`acknowledged`/`in_progress`) whose alert is now `resolved` by a scan, of a
    type a playbook can verify, with no earlier run for that advisory; highest priority first, within the cap.
    `started_by` NULL, context "Started automatically: the last scan no longer found the problem."
  - Came back: runs with outcome `closed` in the last 90 days, not yet marked, where the same problem is open again
    (`sameProblemOpen`) get `resurfaced_at` set once.
  - Failed fix / came back raise the alert: a flag in the alert's details (`fix_failed_at` / `resurfaced_at`), read by
    `alertRank` and its SQL twin `priority.ts` as a score bump within the tier (tests keep the two in step).
  - In-app notice to the tenant for each failed fix or problem that came back.
- **Migration 0008:** `playbook_runs.resurfaced_at`, `playbook_runs.auto_started` (0/1); outbox triggers so runs reach
  the knowledge graph.
- **Knowledge graph:** `playbook_runs` added to the sync sources as a tenant node ("Fix check: verify-package-cve on
  host-x, closed 2026-12-20, came back 2027-01-05") with edges to the device and the alert.
- **API:** `GET /playbooks/stats?days=30|90` (tenant scope; platform superadmin totals only).
- **UI:** a "Playbook results" card on the Advisories page; the run panel shows "Started automatically", "Fix didn't
  work" and "Came back" labels.
- **Chat:** tool `get_playbook_results` (counts) and the new graph nodes found by existing search; product help entry
  explaining auto-start, failed fix and came back.

## Left to the builder

Exact score bump size (suggest +15, capped at 100), notice wording, card layout, node text.

## After Plan A (agreed order)

Plan B: log what the chatbot could not answer plus thumbs up/down (search words only, 90 days), weekly AI drafts with
cited trusted sources approved by the platform superadmin, monthly ATT&CK/CWE refresh, and a live lookup from
official sources only (NVD, CISA KEV, MITRE) when the knowledge base has nothing, labelled as unreviewed and saved
as a draft.
