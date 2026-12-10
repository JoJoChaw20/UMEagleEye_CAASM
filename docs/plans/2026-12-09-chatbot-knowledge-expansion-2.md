# Chatbot knowledge expansion 2 — design

Date: 9 Dec 2026. Status: approved by the user on 9 Dec 2026 (scope below). Implementation plan:
`docs/plans/2026-12-09-chatbot-knowledge-expansion-2-implementation.md`.

## Intent

Three gaps remain after the 8 Dec expansion:

1. The knowledge base has no entries, or only one, on topics that customers ask about often: ransomware,
   backups, phishing, email authentication, Active Directory and Entra ID, containers, zero trust, VPN,
   wireless, SIEM, OT/ICS, API security, Log4j, risk exceptions and asset criticality.
2. The graph does not hold the PDPA breach register, or the evidence behind a device's identification.
   It only holds the identification summary (type, maker, model, OS, confidence) on the asset node.
3. The live integration tool reads ONE resource. "Which EC2 instances in my AWS are public" and
   "list my Azure VMs" cannot be answered live.

## Scope

In scope:

- About 40 new KB entries (`kb-193` to `kb-232`), each written from an official page that the builder
  fetched and read.
- Two new graph node types, fed by migration 0063:
  - `breach`: one node per `breach_register` row. Only users who hold `breach.view` can see it.
  - `identification`: one node per asset. It holds the evidence list and the classifier hint.
- One new live tool, `list_integration`, in the chat and in the MCP server.
- About 12 new questions in the scratch checker `intel.mjs`.

Not in scope:

- **CVE findings (`cve_findings`) in the graph. The teammate owns this work.** Their uncommitted
  `extractCveFinding` in `workers/src/kg/extract.ts` adds it, with keys `finding:<finding_id>` and
  `cve:<tenant_id>:<CVE-ID>`, and edges to `asset:<asset_id>` and `event:<event_id>`. This plan adds
  no CVE source, trigger or extractor. Its new nodes link only to `asset:<asset_id>` and
  `event:<event_id>`, the same keys the teammate uses, so the two pieces of work fit together.
- Any edit to the teammate's uncommitted files: `workers/src/kg/extract.ts`,
  `workers/src/kg/retrieve.ts` and `workers/src/kg/retrieve.reliability.test.ts`.
- Writes to any cloud resource. All live tools are read-only.
- Applying migration 0063. A person applies it by hand, on staging only, after the user and the
  teammate confirm.

## Approaches chosen

### Knowledge base

The KB gets new entries only. No existing entry, rule or test changes.

`entryProblems` already enforces the rules: an id matching `kb-NNN`, tags in `[a-z0-9.+-]`, guidance
of at most 900 characters (`GUIDANCE_MAX`), an https source on a host in `ALLOWED_SOURCE_HOSTS`, and
a reviewed date.

The plan may add four official documentation hosts to `ALLOWED_SOURCE_HOSTS`, at the end of the
list: `kubernetes.io`, `docs.docker.com`, `www.postgresql.org` and `dev.mysql.com`. A host is added
only when an entry uses it.

The work is done in four batches of 10, grouped by topic. Each batch lists the official pages the
builder must fetch.

Some topics already have entries: databases (3), EDR (2), logging (8), end-of-life (2), CVSS (2),
EPSS (1) and ATT&CK (7). For those topics the builder first reads the existing entries and writes
only what they lack.

Ranking risk: `scoredKnowledge` keeps the knowledge-base order when two scores tie. So a new entry
can push an existing one out of a top-N list only when it scores strictly higher. The full existing
suite (for example `kb-081`..`kb-089` in the top 4) is the guard. A batch that breaks an existing
test changes its new entries (tags and title words), never the test.

### Breach register in the graph, behind the same role limit as the page

**Who may see it.** The page (`routes/breaches.ts`) requires `breach.view` for GET and `breach.edit`
for changes. Through `decide()` this means:

- the Tenant Superadmin: always;
- a tenant user: only when granted `breach.view`;
- the Platform Superadmin: read-only, which `.view` actions allow.

The graph's access filter today knows only `analyst`, built from five view actions, and `breach.view`
is not one of them. So an analyst without `breach.view` would see breach nodes.

**Chosen design.** `Access` gets an optional `breach` flag, set from `decide(user, 'breach.view').ok`.
`accessSql()` adds `AND n.type <> 'breach'` unless `a.breach` is true. The flag is optional and
fails closed: an `Access` built anywhere without it (tests, the teammate's code) hides breaches.

`accessSql` is the one filter every graph read goes through:

- the keyword and vector search;
- `getNode` and `followLinks` (both apply it to the neighbour node);
- `countNodes`;
- `list_problems`;
- the evidence-only path (`chatRun.ts`, through `accessFor`).

So no new filter is needed in `retrieve.ts`.

`count_nodes` with `type: 'breach'` for a user without `breach.view` returns a refusal, not 0. A zero
can be cited as "no breaches", which would be a false all-clear.

**Rejected alternatives:**

- A new `role_group` value. `RoleGroup` is typed in the teammate's `extract.ts`. Also, `accessSql`
  lets an analyst see every role group, so a new value would leak unless `accessSql` changed anyway.
- Counts only (the 8 Dec rule). The user has now approved putting breach records in the graph.

**What a breach node holds.** The node holds the facts the page lists, without the long narratives:

| Group | Fields |
|---|---|
| Entry | title, `aware_at`, `occurred_at` |
| Data affected | sensitive flag, people affected, records affected, data types, system involved |
| Harm | harm criteria that apply (`harmCriteriaOf`) |
| Commissioner notice | required, due by, notified at |
| Notice to the people affected | required, due by, notified at |
| Other | whether a no-notice reason is recorded (yes or no only), keep-until date |
| Links | the linked device and alert |

Left out: `root_cause`, `consequences`, `chronology`, `containment`, the `no_notice_reason` text,
`commissioner_ref` and `created_by`. This is decision D2 below.

The node stores due dates, not "overdue" or "due" states. A state would go stale between syncs.

**Embedding.** Breach nodes are not embedded: `breach` is not added to `EMBEDDED_TYPES`. So no breach
text goes to Workers AI. Keyword search and `count_nodes` still find breaches.

Node shape:

- key `breach:<breach_id>`, type `breach`, `roleGroup` `analyst`;
- edge `BREACH_ON` to `asset:<asset_id>`;
- edge `BREACH_FOR` to `event:<event_id>`.

### Identification evidence in the graph

`withAssetExtras` (8 Dec) already runs `identify()` on every asset and stores
`props.identified = { type, vendor, model, os, confidence }`. It does not store:

- `Identification.evidence[]`: field, value, confidence, source and detail. Examples: "its UPnP
  description", "Recog: web page title", "the MAC manufacturer";
- `open` (the fields that are still unknown);
- the `ai` marker (a field the AI filled, always Low);
- `assets.device_type_hint`: the classifier v2 rule, label, confidence, auto flag and evidence text;
- whether the type was set by hand or by a scan (`device_type_source`), stated as a fact.

**Chosen design.** A separate `identification` node per asset:

- key `identification:<asset_id>`;
- edge `IDENTIFIES` to `asset:<asset_id>`;
- built from its own sync source, `asset_identification` (pk `asset_id`).

The asset node, its body and its embedding do not change. A device deletion removes the node through
the normal path: the read finds no row, so the drain deletes `identification:<asset_id>`.

The node is not embedded. "How was web-01 identified" is found by keyword search on the hostname
and the words "identified" and "evidence", and by `follow_links` from the asset.

**Rejected alternatives:**

- Adding the evidence to the asset node body. This would change every asset's text, so every asset
  would be embedded again during backfill. It would also make the body longer than the embedded
  1,500 characters and change what the existing extractor tests see.
- A second node emitted by the `assets` source. When an asset is deleted, the drain deletes only
  `asset:<id>`, so the second node would be left behind.

### Live integration listing ("like MCP")

**Chosen design.** One new tool, `list_integration`. Its arguments are `{ integration:
'azure'|'aws'|'snipeit', filter?: 'all'|'running'|'stopped'|'public' }`. It lists up to 25 resources
from the tenant's own enabled integration of that kind.

The tool follows `lookup_integration` exactly:

- Tenant Superadmin only, checked in the runner. The route wires no runner for other roles, so they
  are not offered the tool and spend no budget on it.
- The tenant comes from the signed-in user. A picked tenant is never used.
- The same per-tenant limit: 10 live calls per 60 s, counted together with `lookup_integration`.
- A fixed cost, taken before the run.
- No secret, settings or token in the result.

The model sends no free text: the arguments are enums only, so nothing is injected into the KQL, the
EC2 filters or the Snipe-IT URL.

**What "public" means.** It means the resource has a public IP address. Security groups and NSGs are
not checked, and the result says so in `public_means`.

**Incomplete lists.** The result has `complete: false` when any of these happen:

- an AWS region was not read (more than 4 regions, or access denied);
- a page had more results;
- Snipe-IT's total is larger than the page.

A `note` then tells the model not to claim that none exist.

**Cost.** `LIVE_LIST_SUBREQUESTS = 7`. The worst case is AWS:

| Call | Subrequests |
|---|---|
| Integration rows | 1 |
| STS | 1 |
| DescribeInstances, 4 regions | 4 |
| Margin | 1 |
| **Total** | **7** |

Azure costs at most 5: the rows, the token and 3 Resource Graph pages. Snipe-IT costs 2.

If a chat calls both live tools, the two cost 8 + 7 = 15 of the 45 (`CHAT_SUBREQUESTS`). The existing
budget counter (`fits`) refuses a call that does not fit, so the answer is still written.

**MCP.** The MCP server gets the same tool in `mcp/knowledge.ts`, next to `lookup_integration`, with
`access: 'analyst'`. The runner refuses every role except the Tenant Superadmin before any database or
cloud call.

**Rejected alternatives:**

- Free-text KQL or EC2 filters from the model. This is an injection risk, and an unbounded cost.
- Reading the synced `source_records` instead. That is already the graph's job (`count_nodes`); the
  user asked for live data.
- Widening `lookup_integration` itself. It would change an existing tool's contract and its tests.

## Cost of the graph backfill (Workers AI)

Migration 0063 queues work in `kg_outbox`:

- one `asset_identification` row per asset, across all tenants on the shared staging database;
- one `breach_register` row per breach.

Neither `identification` nor `breach` is in `EMBEDDED_TYPES`. So `embedChanged` finds nothing to
embed: no Workers AI call, no extra database read, **0 neurons**.

The asset nodes are not queued again, so the asset embeddings are untouched.

The drain cost is the usual one: the queue job claims 500 rows a drain, and a chat claims 100 for its
own tenant first.

If someone later adds either type to `EMBEDDED_TYPES`, the cost is about this:

`nodes × average tokens per node (title + body, cut at 1,500 characters) × the neurons per million
input tokens for @cf/baai/bge-base-en-v1.5`

Take the rate from https://developers.cloudflare.com/workers-ai/platform/pricing/ at that time.
Check the result against the free 10,000 neurons a day. The chat's own cap
(`WA_DAILY_NEURONS_CAP` = 7000) shares that allowance.

The staging verification script prints the node counts this formula needs.

## Risks

| Risk | Mitigation |
|---|---|
| A breach node reaches a user without `breach.view` through a path that builds its own `Access`. | `breach` is optional and fails closed. Tests pin `accessSql` for a literal `Access` without the flag. `countRefusal` refuses `breach`. |
| Identification evidence contains a secret, such as a token in a web page title or an SNMP description. | `clip()` keeps a field whole when it contains a secret, and `safeDelta` then blocks the node. A test pins `blocked === 1`. |
| New KB entries displace existing top-N results. | The existing suite runs after each batch. Only new entries are tuned. |
| The shared staging database runs 0062 and 0063 together. `db:migrate:staging` applies every pending migration. | The verification script reports whether 0062's triggers exist. The user decides (D3). |
| The AWS public-IP field or filter is not what the API returns. | The builder reads the EC2 `DescribeInstances` API reference before coding. The parser has a fixture test. The `public` filter runs on the client by default. |
| The Azure Resource Graph `join` is not supported as written. | The builder reads Microsoft Learn's Resource Graph join documentation first. Without join, the plan falls back to a second query of `publicipaddresses` by id (cost 5, still ≤ 7). |
| The teammate's `retrieve.ts` builds `Access` by hand. | Breaches then stay hidden, which is the safe failure. |

## Decisions for the user

- **D1:** CVE findings in the graph stay with the teammate. Decided on 9 Dec: out of scope here.
- **D2:** The breach node leaves out the free-text narratives: root cause, consequences, chronology,
  containment and the no-notice reason. With them, "what caused breach X" can be answered. Without
  them, less personal detail enters the graph. Default: leave them out.
- **D3:** Apply 0063 alone, or 0062 and 0063 together, if 0062 has not been applied to staging yet.
  Who confirms: the user and the teammate.
- **D4:** Whether the measurement run may spend the lecturer's OpenRouter credit. Per the 9 Dec
  instruction it would use Sonnet 5.5. It also needs a staging deploy.

## Left to the builder

- Fetching and reading every KB source page, and writing each entry from that page only.
- Reading the EC2 `DescribeInstances` API reference (public IPv4 element and filters) and Microsoft
  Learn's Resource Graph join documentation before writing the list functions.
- The exact wording of node bodies and tool descriptions, within the fields and limits pinned in the
  plan.
