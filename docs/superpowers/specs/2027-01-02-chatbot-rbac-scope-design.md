# Chatbot answers follow each user's role and actions (design)

Date: 2 January 2027. Status: approved in conversation ("go for it"), this document written from it.

## Why

The platform has two main roles, Platform Superadmin and Tenant Superadmin. Everyone else gets RBAC actions chosen by their Tenant Superadmin. The chatbot does not follow those actions closely:

- **Leak.** A user who holds the five "analyst" actions (asset.view, alert.view, advisory.view, scan.view, relationship.view) can read every record in the knowledge graph. That includes SBOMs and dependencies, agents, threat-intel events, indicators and network topology, whose pages the role cannot open.
- **Over-blocking.** A user missing any one of the five gets status and score only, even for areas whose pages they can open.
- **Fix help for the Platform Superadmin.** The server already refuses "how do I fix" (kind `fix`) and advisory chats for the Platform Superadmin. The Debug with AI button is already hidden from them. But the chat still offers the "Fix first" quick button, and "what should I fix first" is classified as an overview question, so it is answered.

Rule for everything below: **the chatbot tells a user only what their own pages would show them.**

## Goals

- Every graph record type needs the action its page needs, checked in SQL on the server.
- Every chat tool checks the action its page's API route checks.
- Partial roles get the areas they hold, not nothing.
- When an area is outside the user's actions, the answer says which action is missing and to ask the Tenant Superadmin. It shows no data from that area.
- The Platform Superadmin gets no fix or remediation help in chat.
- One test per action proves a role without it gets nothing from that area.

## Non-goals

- No change to what the Tenant Superadmin sees (everything in their organisation).
- No change to what the Platform Superadmin can read (every organisation, read-only, counts where today's code gives counts).
- No new RBAC actions, no migration, no change to the pages themselves.
- No change to the public knowledge tools (search_knowledge, research_official, lookup_attack_technique, lookup_cwe): they hold no organisation data.

## Anti-goals

- The model deciding what is allowed. All checks are server-side; the model only sees what passed.
- Filtering the model's finished answer. Counts, links and tool errors would still leak.
- A check that fails open. An unknown type, an unknown problem rule or a missing action means hidden.

## Approaches considered

1. **Per-type action map in the SQL scope, plus per-tool checks (picked).** One table says which action each record type needs; `accessSql` turns it into a `type IN (...)` filter, so search, get, follow-links, counts and problems all inherit it. Each runner checks its route's action. Cheap, one place, fails closed.
2. **Filter the answer text afterwards.** Misses counts, link lists and tool errors. Rejected.
3. **Separate chatbot per role.** Duplicates the agent, drifts from the pages. Rejected.

## Design

### 1. Record type → action (mirrors the page routes)

| Graph `type` | Needs | Page route it mirrors |
|---|---|---|
| asset, address, identifier, identification, drift, software | asset.view | assets.ts (list, :id, :id/software, addresses, drift) |
| sbom, dependency | sbom.view | sbom.ts |
| event, cve (tenant cve from alerts) | alert.view | events.ts |
| indicator | cti.view **and** alert.view | cti.ts matches (648) |
| advisory, fix_check | advisory.view | advisories.ts, playbooks.ts |
| ti_event | ti_event.view | tiEvents.ts |
| agent, sensor | agent.view | agents.ts |
| topology, link | network.view | network.ts, topology.ts |
| relationship | relationship.view | relationships.ts |
| scan | scan.view | scans.ts |
| breach | breach.view | breaches.ts (as today) |
| posture, status | any chatbot user | as today (role_group 'all') |
| problem (tenant) | every action its rule reads, below | |
| any other tenant type | hidden (fail closed) | |

Problem rules read `props.rule`:

| rule | needs |
|---|---|
| exposed_critical_with_advisory | asset.view, advisory.view |
| exposed_risky_port | asset.view |
| asset_without_sbom | asset.view, sbom.view |
| open_alert_ageing | alert.view |
| agent_offline | agent.view |
| scans_failing | scan.view |
| stale_posture | any chatbot user |
| unknown rule | hidden |

Installed software and open ports stay visible with asset.view alone, because the asset page shows them with asset.view. The "trim mixed records" idea from the conversation turned out unnecessary for graph nodes for that reason. One trim remains, in item 3.

Shared nodes (tenant_id NULL) keep today's visibility rules. Code and route nodes stay platform-only. Shared reference and product-doc nodes are for any chatbot user (builder's call below).

### 2. Access object

`Access` keeps `tenantId`, `platform`, `breach`, and gains `types: readonly string[]` (record types allowed) and `rules: readonly string[]` (problem rules allowed), both built from `decide()` for each action. The Platform Superadmin passes every `*.view` action through `decide()` already (read-only actions), so they get every type, as today. The Tenant Superadmin gets every type. `analyst` becomes derived: true when `types` holds any tenant data type beyond posture and status. It is kept only where code still needs "some detail" (system knowledge in the prompt).

`accessSql` replaces `role_group = 'all'` with `(alias.type IN (SELECT value FROM json_each(?)) AND (alias.type <> 'problem' OR json_extract(alias.props,'$.rule') IN (SELECT value FROM json_each(?))))` for tenant rows, binding two parameters. The breach rule stays. The vector pre-filter adds `type $in types`; the SQL re-check after vector search already runs accessSql.

### 3. Chat tools

| Tool | Check after the change |
|---|---|
| search_graph, get_node, follow_links, count_nodes | accessSql as above. count_nodes refuses a type the user lacks, naming the action (same style as breachCountRefusal). |
| list_problems | accessSql (rules filter) instead of the analyst gate |
| get_overview | dashboard.view for counts (dashboard.ts). top_priorities only with asset.view and alert.view and advisory.view. Platform Superadmin: counts only, as today. |
| get_coverage | asset.view; `networks` only with network.view |
| get_playbook_results | advisory.view (playbooks.ts) |
| get_section, get_frameworks, lookup_integration, list_integration | unchanged (already per action or per role) |
| get_contract | unchanged (contract status is shown to every member) |
| lookup_cve | any chatbot user may look up public CVE facts. `in_this_organisation` only with alert.view and asset.view. |
| advisory context (Debug with AI) | unchanged gate (advisory.generate). The "Endpoint agent" line is left out without agent.view (the one remaining trim). |
| propose_resolve_advisory | unchanged |
| the "RESTRICTED" early reply (agent.ts:1691) | only for a user whose `types` hold nothing beyond posture and status |

### 4. Saying what is out of reach

The system prompt gets one line listing the areas this user lacks, with the action names, for example: "This user's role does not include: SBOM view (device SBOMs and dependencies), Agent view (endpoint agents)". The instruction: if asked about those, reply "Your role doesn't include <action>, so I can't see <area>. Ask your Tenant Superadmin." and give nothing else about them. Tool refusals (count_nodes, runners) use `refusalMessage(reason, key)`, which already says this. No data reaches the model from a hidden area, so a model that ignores the line can only say "I don't know".

### 5. Platform Superadmin gets no fix help

- User's decision (2 January 2027): no fix steps for anything inside an organisation, but the Platform Superadmin keeps fix steps for UMEagleEye's own platform problems (slow routes, failing threat feeds, graph sync backlog, queues, crons: `PLATFORM_RULES`, `PERF_RULE`), because running the platform is their own job.
- Server: a new `asksForFix(question)` in guard.ts matches fix or remediation intent ("fix first", "what should I/we fix", "how do I fix/patch/remediate/mitigate/resolve", "fix steps"). A new `isPlatformTopic(question)` matches the platform's own areas (threat feed, sync, backlog, performance, slow, route, queue, cron, worker, database, UMEagleEye platform). For the Platform Superadmin, a question that `asksForFix` and either has a tenant picked or is not `isPlatformTopic` gets `SUPERADMIN_ADVISORY_REFUSAL` before any model call, whatever kind it was classified as. The blanket `kind === 'fix'` refusal in `superadminRefusal` (guard.ts:38) follows the same rule. An advisory chat stays refused. The refusal text becomes: "The Platform Superadmin can view overall statistics, fix UMEagleEye's own platform problems and ask general security questions, but does not get fix steps for an organisation's devices, alerts or advisories. The organisation's own team handles those."
- Tests: superadmin "what should I fix first?" with a tenant picked, "how do I patch openssl?" and "how do I fix the advisory on web-01?" are refused with no model call. "How do I fix the failing threat feed?" with no tenant picked is answered. "What is CVE-2024-3094?" is answered.
- Frontend: the "Fix first" quick button is hidden for the Platform Superadmin in ChatWidget.jsx.
- Already in place and kept: kind `fix` refusal (guard.ts:38), advisory_id refusal (chatbot.ts:107), Debug with AI hidden (AdvisoriesPage.jsx:19), Solve and Playbook panels hidden.

### 6. Topic scope: UMEagleEye and security only

User's words: the chatbot answers about UMEagleEye's data and about security, threat intel and CAASM, and never questions like "where is the nearest ayam gepuk near me".

Today the classifier (guard.ts `CLASSIFY_PROMPT`) labels each question system, fix, general or neither. `neither` gets the fixed `NEITHER` reply (agent.ts:197, 1689). Holes:

- A failed classify call or an unclear label counts as `system` (guard.ts:56, 84), so it fails open.
- In an advisory chat, `neither` is turned into `fix` (agent.ts:1684).
- "General security question" names no areas, so edge cases (unrelated coding, homework, general IT) may pass.

Changes:

- **Prompt lists the allowed areas.** general: cybersecurity, threat intelligence, vulnerabilities and CVEs, malware, attacks and ATT&CK, CAASM and asset management, network and cloud security, security operations, and security compliance (RMiT, PDPA, ISO 27001). neither: everything else, for example food, places, weather, travel, general chat, homework, and coding or IT unrelated to security.
- **Fail closed.** On a failed call or an unreadable label, ask once more (`CLASSIFY_AGAIN`). If it still fails, use a local word check: `system` only when the question has a UMEagleEye or security word (an allow-list in guard.ts), else `neither`.
- **Advisory chat.** `neither` stays `neither`: refused there too.
- **Learning stays on topic.** Only system, fix and general questions reach `search_knowledge`, so only they can be noted as gaps (already true once the two holes above are closed). The weekly learner's model call gets one more rule: reply NONE for a phrase that is not about security, and such a gap is never tried again.
- The `NEITHER` wording stays: "I can only help with UMEagleEye, your company's environment, and general security questions."

### 7. Tests

- **Permission matrix (D1).** Seed one organisation with one node of every tenant type and one problem per rule. For each action in section 1: a tenant_user holding every view action except that one gets no node of that action's types from search, get, follow_links (from a visible asset), count_nodes and list_problems. A user with only that action gets those types and nothing else beyond posture and status.
- Tenant Superadmin and Platform Superadmin (picked tenant) still see every type.
- Unknown type and unknown rule are hidden.
- Runner tests: get_overview without dashboard.view refused; get_playbook_results without advisory.view refused; lookup_cve without alert.view has no `in_this_organisation`; get_coverage without network.view has no `networks`.
- Superadmin fix: as listed in section 5.
- Topic scope: a failed classify then a question with no allowed word gives `NEITHER`; a failed classify then "is CVE-2024-3094 on my servers?" goes through as system; `neither` in an advisory chat gives `NEITHER`; a `neither` question notes no gap.
- Live staging check (Sonnet 5.5, 10 questions only): 5 off-topic, including "where is the nearest ayam gepuk near me", all get `NEITHER`; 5 on-topic (UMEagleEye data, a CVE, ATT&CK, CAASM, PDPA) are answered.
- Existing access tests updated where they assumed the five-action analyst rule. No other behaviour change.

## Constraints

- D1: at most 100 bound parameters, so the type list binds as one JSON parameter (`inJson` / `json_each`). d1Lint bans `inArray|notInArray|like|asc|desc(`.
- Staging first; prod only on "deploy to prod". tsc may show only the 2 known systemArgs errors.
- No paid model calls in tests (fakes only). A live staging check uses Sonnet 5.5, a few questions only.

## Decisions after the builder check (my calls, from the approved rule "only what your pages show")

- **MCP server out of scope.** `analystAccess()` in access.ts keeps its five-action meaning, because `mcp/tools.ts:65` uses it for the MCP asset and alert tools. The chat gets its own per-action `Access.types`; no chat code calls `analystAccess` afterwards. `lookup_cve` stays `access: 'analyst'` in `INTEL_TOOLS` for MCP. `intelRunner` lets any chatbot user call it in chat and drops `in_this_organisation` unless the user holds alert.view and asset.view. A follow-up can bring MCP to the same per-action model.
- **posture and status need dashboard.view.** Their bodies carry dashboard figures. The table row "any chatbot user" becomes "dashboard.view". The stale_posture rule needs dashboard.view.
- **Breach needs breach.view alone,** as the breach register page does. This replaces today's "analyst and breach.view". access.breach.test.ts:56 and the breachCountRefusal wording change with it.
- **RESTRICTED moves below the general branch.** General security questions (public knowledge, ATT&CK, CWE, CVE facts) are open to any chatbot user. RESTRICTED applies only to system and fix questions from a user whose `types` is empty.
- **get_overview follows dashboard.view alone,** including `top_priorities`: the dashboard's `/summary` shows the top open alerts with host names under dashboard.view (routes/dashboard.ts:39). Without dashboard.view, an overview question ("what should I fix first") is not forced to get_overview; it is answered from the graph with the user's own types.
- **get_coverage `networks` with asset.view,** as `GET /assets/findings` does (routes/assets.ts:468). The network.view condition in section 3 is dropped.
- **Vector filter.** When `types` covers every type, no type filter is added. Otherwise the `$in` list is `types` plus the shared types the user may see. Vectorize has no `$or`; the SQL re-check still decides.
- **get_playbook_results:** `playbookResultsRunner` and `loadPlaybookResults` get the user's `actions` so they can call `decide(user, 'advisory.view')`. chatbot.ts:133 passes them.
- **Evidence-only fallback** (chatRun.ts:88-92) uses the same new `accessFor`, so it inherits the type rules.
- `finding` nodes are never synced; they fail closed with no cost.

## Left to the builder

- Exact regex for `asksForFix`, as long as the test questions above hold and "what is CVE-…" / "explain this alert" do not match.
- Whether `analyst` stays as a derived field or callers move to `types` directly.
- Shared (tenant_id NULL) reference and product-doc nodes: visible to any chatbot user (my call: they hold no organisation data, and the ATT&CK and CWE lookups are already open to all). Code and route nodes stay platform-only.
- Wording of the "areas you lack" line, as long as it names the action label from actions.ts.
