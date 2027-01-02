# Knowledge grows with the data: priorities in the graph, learning ahead (design)

Date: 2 January 2027. Approved in conversation ("yes ... can immediately?").

## Why

The user: the chatbot must keep expanding its knowledge graph and knowledge base from scanned assets, detected SBOMs, raised alerts and opened advisories. It must learn by itself so it can answer engineers solving advisories, and give the overview of current issues: which are P1, why P1, what to prioritise. Updates should be immediate, not every 6 hours.

## What already works (kept)

- **Graph sync is near-immediate.** Triggers (migration 0029) log every changed row in `kg_outbox`. A write sends a debounced queue message (`signalKgSync`, 30 s delay, 120 s window). The chatbot drains what is outstanding before it answers (agent.ts:1175). The 6-hourly cron is only a safety net. Agent uploads use a 30-minute window; the pre-answer drain covers them.
- Advisory solving: advisory context, live CVE facts (NVD, OSV, KEV, EPSS), knowledge base, playbook learning (Plan A).
- Overview: P1-P4 counts, `top_priorities` with device, due date and what is wrong, `tiers_explained` (kg/overview.ts).
- Knowledge base: learns verbatim official text from unanswered questions (2027-01-01-learning-knowledge-design.md and the no-review change).

## Gaps

1. Alert and advisory graph nodes carry no priority: no tier, score, due date or reason (kg/extract.ts has no tier code). "Why is this P1?" works only for the overview's top few.
2. The knowledge base learns only from unanswered questions, never ahead from CVEs, CWEs or ATT&CK techniques that appear in the data.

## Goals

1. **Priority facts on every alert and advisory node.** Event nodes get, in body and props: `priority` (P1-P4), `tier` (Compromise, Exploited, Fix, Review), `priorityScore` (0-100), `due` (resolution SLA due, ISO), and `why` (plain reason lines). Advisory nodes get the same from their alert. Computed at sync with the pure functions in lib/alertRank.ts (`tierOf`, `rankScore`, `slaKeyOf`, `dueOf`) and the tenant's SLA policy (`slaPolicy`), so the chat matches the Alerts page. A new pure `priorityReasons(input): string[]` in lib/alertRank.ts gives the reasons, one per rule that fired. Examples:
   - "Threat intelligence matched on this device (P1 rule)"
   - "CVE is on CISA's Known Exploited list"
   - "Device is internet-facing"
   - "Asset criticality 9/10"
   - "AI triage: unlikely exploitable on this host (lowered to P4)"
   - "A fix check failed before (+15)"
   - "Risky port 3389 open"

   alertRank.test.ts checks `priorityReasons` against `tierOf` for every tier rule.
2. **The chat can list and explain priorities.**
   - `count_nodes` and `search_graph` can filter events by `priority` (the new prop is in STATISTIC_FIELDS).
   - `top_priorities` items gain `why`.
   - The system prompt tells the model to answer "why P1" from `why` and `tiers_explained`, citing the node.
3. **Learning ahead, near-immediately.**
   - When a sync writes event or advisory nodes, it collects the CVE ids, CWE ids and ATT&CK technique ids they mention.
   - It keeps those with no curated entry and no learned entry, and notes each as a gap: `kb_gaps.source = 'data'`, phrase = the id, `source_url` = its official page.
     - CVE: `https://nvd.nist.gov/vuln/detail/<id>`
     - CWE: `https://cwe.mitre.org/data/definitions/<n>.html`
     - Technique: `https://attack.mitre.org/techniques/<T####>/<###>/`
   - Priority order: P1, then P2, then the rest.
   - It then sends one debounced queue message `{type:'kb_learn_data'}` with a 600 s delay. The KV key `kb_learn_data_signal` with a 600 s TTL debounces it.
   - The consumer runs `learnFromGaps` under the existing `withLearnLock`, limited to data gaps, up to 5 per message, P1/P2 first.
   - The gap has a `source_url`, so no model call is made.
   - All existing rules apply: official domains, verbatim text, length caps, unsafe-text check, entry checks, redirect checks, 28-day retry wait, 90-day block after a removal.
   - The weekly run still handles question gaps.
4. **Privacy.** Only public ids and official URLs leave the Worker, never host names, IPs or tenant names. Learned entries are shared across tenants; they hold only public official text. `kb_gaps.tenant_id` for a data gap is NULL.

## Non-goals

- No change to sync timing beyond what exists, and no change to the agent 30-minute window (queue-cost reason in sync.ts:10-13).
- No model-written knowledge. Learning stays verbatim official text.

## Approaches

1. **Compute priority at sync and store it on the node; learn ahead from the sync (picked).** One source of truth (alertRank.ts). The chat reads facts instead of recomputing. The queue keeps learning near-immediate without a new cron.
2. **Compute priority at answer time in a tool.** Extra SQL per question, and counts and search cannot filter by priority. Rejected.
3. **Daily cron for learning ahead.** Simpler, but up to a day late. The user asked for immediate. Rejected.

## Corrections from planning (2 January 2027)

- `nvd.nist.gov/vuln/detail/<id>` is now a JavaScript page with no text in its HTML. A CVE's text comes from the NVD API's English description (`services.nvd.nist.gov/rest/json/cves/2.0?cveId=`), still verbatim official text, citing the detail page. The same fault makes today's question gaps linked to NVD pages fail; they use the same API path.
- Bare ids need a per-kind excerpt (the CWE Description block, the ATT&CK description body, the NVD description) instead of phrase-word matching.
- `kb_gaps` gains `source` and `tier` columns in migration 0012; a data gap stores no tenant.
- Staleness uses D1 triggers to re-queue open events and active advisories when a tenant's SLA policy, an asset's internet-facing flag or criticality, or the advisory's alert changes.
- The chat follows `lib/priority.ts` (the Alerts page). It ignores `internet_facing_override`, unlike the asset page; that mismatch predates this work and is left for a separate fix.

## Staleness

`due` is stored, and "overdue" is judged against today's date (the system prompt already carries it). The tier changes only when the alert's details change (KEV flag, AI triage, fix check), and each change goes through the outbox, so the node is rewritten. A tenant SLA-policy change must mark that tenant's open events for re-sync (one UPDATE touching `kg_outbox` rows for them) so `due` follows. The builder checks where the SLA policy is saved and adds that.

## Tests

- `priorityReasons` for each tier rule, and that it agrees with `tierOf`.
- Event and advisory extract: the new props and body lines, with tenant SLA policy applied.
- count_nodes by priority; `top_priorities` carries `why`.
- Sync notes data gaps only for ids with no curated or learned entry; P1/P2 ordered first; no host names in a gap; one queue message per 600 s window.
- The consumer learns data gaps with no model call; the lock is respected.
- The RBAC rules (2027-01-02-chatbot-rbac-scope-design.md) apply: the priority facts sit on event and advisory nodes, so they need alert.view and advisory.view.
