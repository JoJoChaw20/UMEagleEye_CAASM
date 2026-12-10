# Chatbot Knowledge Expansion 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The chatbot answers from:

- 40 more official-source knowledge-base entries;
- PDPA breach records in the graph, for `breach.view` holders only;
- the evidence behind each device's identification, in the graph;
- a live, read-only list of the tenant's Azure VMs, EC2 instances or Snipe-IT assets, in the chat and
  over MCP.

**Architecture:**

- **KB:** new entries in `securityKb.json`, under the existing `entryProblems` rules.
- **Graph:** two new extractors in a new file (`kg/extractEvidence.ts`) and two new `SOURCES` entries
  (`breach_register`, `asset_identification`). One migration (0063) adds the triggers and the backfill.
- **Breach access:** an optional, fail-closed `Access.breach` flag, enforced in `accessSql()`, the
  filter every graph read already goes through.
- **Live listing:** `list_integration` follows `lookup_integration`:
  - a runner provided by the route, for the Tenant Superadmin only;
  - a fixed `cost`, taken before the run;
  - arguments that are enums only;
  - additive list functions in the existing Azure, AWS and Snipe-IT clients.

**Tech Stack:** TypeScript, Cloudflare Workers (Hono), Neon Postgres (Drizzle + raw SQL), zod, Node
test runner via esbuild (`npm test` = `node scripts/test/run.mjs`), `npx tsc --noEmit`.

**Spec:** `docs/plans/2026-12-09-chatbot-knowledge-expansion-2.md`

## Global Constraints

**Additive only**

- "Don't affect any existing function": additive only. Existing tests must not be edited.
- The suite passes 1434 tests on committed code (`npm test` in `workers/` = `node scripts/test/run.mjs`).
  `npx tsc --noEmit` is clean.
- The working tree also holds the teammate's uncommitted files. So before Task 1, record the
  baseline: `npm test` (pass count) and `npx tsc --noEmit`. Every later run must show 0 failures and
  the baseline count plus the tests added so far.

**The teammate's files**

- NEVER edit, stage or depend on the teammate's uncommitted files: `workers/src/kg/extract.ts`,
  `workers/src/kg/retrieve.ts`, `workers/src/kg/retrieve.reliability.test.ts`.
- You may import only what the committed `extract.ts` already exports: `clip`, `KgNode`,
  `GraphDelta`, `Row`, `safeDelta`.
- Stage files by name only. Never use `git add -A` or `git add .`.
- CVE findings are out of scope; the teammate owns `extractCveFinding`. New nodes link only to
  `asset:<asset_id>` and `event:<event_id>`.

**Secrets and data**

- Never read or expose `integrations.secret`, `integrations.settings` or `snmp_communities`. No
  tool result, graph node or log may carry them.
- Tenant isolation everywhere. The tenant comes from the signed-in user. A live tool never uses a
  picked tenant. Every SQL query is scoped by tenant.
- Company-data answers stay grounded. The agent's GROUNDED prompt and the citation and value checks
  in `workers/src/kg/agent.ts` and `guard.ts` are unchanged. Every new tool result carries a `ref`.

**Subrequests**

- Workers Free allows 50 subrequests per request. A chat has `CHAT_SUBREQUESTS = 45`.
- No extra Cloudflare subrequests on paths that don't use the new features. A tool whose runner is
  not wired is not offered and costs nothing.
- Every new tool has a fixed `cost` for its worst case: `LIVE_LIST_SUBREQUESTS = 7`.

**Live tools**

- Read-only. Tenant Superadmin only (the Platform Superadmin is refused too).
- At most 4 AWS regions. Results trimmed to `RESULT_CHARS = 6000`.
- The limit of 10 calls per tenant per 60 s is shared with `lookup_integration`.

**Breach register**

- Visible in the graph only to users for whom `decide(user, 'breach.view').ok`. This is the same
  rule as `routes/breaches.ts`.
- This replaces the 8 Dec "Breach register: counts only" rule. The user approved the change on 9 Dec.

**Knowledge base**

- Each entry comes from an official page that the implementer actually fetches and reads. Unverified
  claims are not allowed.
- Guidance is at most 900 characters. The source host must be in `ALLOWED_SOURCE_HOSTS`; new hosts
  are added at the end of the list only.

**Database**

- Shared Neon database. Migration 0063 is written and tested as a file; it is not applied.
- It is applied by hand, to staging only (`ep-red-flower-apslpk3f`), after the user and the teammate
  confirm. Never to production (`ep-orange-tree-apsuadoy`).
- Every staging script calls `guardTarget()` and then `assertStagingBranch()` (`workers/scripts/kg/lib.mjs`).

**Commits and measurement**

- Commit to `main` and never push. Every commit message ends with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Measurement on the lecturer's OpenRouter key needs the user's consent. Per the 9 Dec lecturer
  instruction, it uses Sonnet 5.5.

## Review Focus

1. **A breach node reaches a user without `breach.view`.** Ways in:
   - an `Access` built by hand without `breach` (the teammate's `retrieve.ts`, tests, the evidence-only
     path);
   - `follow_links` from an asset;
   - `count_nodes` with `type: 'breach'` returning `0` instead of a refusal.

   Tests: Task 5 `accessSql hides breach nodes unless the flag is true (fails closed)` and
   `breachCountRefusal refuses a count without breach.view`.
2. **Identification evidence carries a secret or attacker-controlled text.** For example a web page
   title, an SNMP description or a classifier hint label holding a token. A list of 200 Recog
   matches must be cut, not stored whole. Test: Task 6 `a secret in identification evidence is blocked by safeDelta` and
   `evidence is capped at 12 items of at most 160 characters`.
3. **An incomplete live list read as "none".** Cases:
   - an AWS tenant with 6 regions;
   - a region that answers `UnauthorizedOperation`;
   - a `nextToken` on a page;
   - Snipe-IT `total` larger than the rows returned.

   Each must give `complete: false` and a note. Tests: Task 9 `listInstances: regions past 4 and
   paged regions make the list incomplete` and Task 10 `incomplete list carries the do-not-claim-none
   note`.
4. **Live-list inputs outside the contract.** Cases:
   - `filter` not in the enum;
   - `snipeit` with `public`;
   - a disabled or spreadsheet integration;
   - the 11th live call in 60 s, mixed with `lookup_integration`;
   - the Platform Superadmin with a picked tenant;
   - the MCP route with a `tenant_user`.

   Each must be refused before any fetch. Tests: Task 10 `refused before any fetch` and
   `the per-tenant limit is shared with lookup_integration`, Task 12 `mcp list_integration is tenant
   superadmin only`.
5. **New KB entries displace existing top-N results.** This touches `knowledge.test.ts`
   (`kb-081`..`kb-089` in the top 4, `port 22` → ssh in the top 3) and the knowledge attached
   automatically in `agent.ts`. Guard: the full `npm test` after every KB batch. Fix the new entry,
   never the old test.

---

### Task 1: KB batch A — ransomware, backup, phishing, email authentication, Log4j (`kb-193`..`kb-202`)

**Files:**
- Modify: `workers/src/data/securityKb.json` (append 10 entries)
- Create: `workers/src/kg/knowledge.expansion2.test.ts`

**Interfaces:**
- Consumes: `KNOWLEDGE`, `entryProblems`, `searchKnowledge` from `workers/src/kg/knowledge.ts`.
- Produces: entries `kb-193`..`kb-202`, with new tags `ransomware`, `phishing`, `email`, `spf`,
  `dkim`, `dmarc`, `log4j`, plus `backup`.

**Official pages to fetch and read.** Use these, or an equivalent page on an already allowed host.
Write each entry from its page only. Set `reviewed` to the fetch date. Set `source.name` to the
page title.

| Topic | Entries | Pages |
|---|---|---|
| Ransomware | 2 | CISA #StopRansomware Ransomware Guide `https://www.cisa.gov/stopransomware/ransomware-guide`; NIST IR 8374 `https://csrc.nist.gov/pubs/ir/8374/final` |
| Backup | 2 | NIST SP 1800-11 `https://csrc.nist.gov/pubs/sp/1800/11/final`; Microsoft Learn ransomware protection, backup phase (find the page under `learn.microsoft.com/security/ransomware/`) |
| Phishing | 2 | CISA "Phishing Guidance: Stopping the Attack Cycle at Phase One" (`www.cisa.gov/resources-tools/resources/…`) |
| Email authentication | 3 | NIST SP 800-177r1 `https://csrc.nist.gov/pubs/sp/800/177/r1/final`; Microsoft Learn SPF, DKIM and DMARC pages under `learn.microsoft.com/defender-office-365/` |
| Log4j | 1 | CISA Apache Log4j vulnerability guidance (`www.cisa.gov/news-events/news/apache-log4j-vulnerability-guidance`); NVD CVE-2021-44228 |

The email entries are one each for SPF, DKIM and DMARC. The DMARC entry covers the policy rollout:
`none`, then `quarantine`, then `reject`.

- [ ] **Step 1: Write the failing tests** in `knowledge.expansion2.test.ts`:
  ```ts
  const NEW = () => KNOWLEDGE.filter(e => Number(e.id.slice(3)) >= 193)
  const top = (q: string, n = 4) => searchKnowledge(q, [], n)
  test('expansion 2 batch A: ten entries on ransomware, backup, phishing, email and log4j follow the rules', () => {
    const a = NEW().filter(e => Number(e.id.slice(3)) <= 202)
    assert.equal(a.length, 10)
    for (const e of a) assert.equal(entryProblems(e), null)
    const n = (t: string) => a.filter(e => e.tags.includes(t)).length
    assert.ok(n('ransomware') >= 2 && n('backup') >= 2 && n('phishing') >= 2 && n('email') >= 3 && n('log4j') >= 1)
    for (const t of ['spf', 'dkim', 'dmarc']) assert.ok(n(t) >= 1, t)
    assert.equal(new Set(KNOWLEDGE.map(e => e.id)).size, KNOWLEDGE.length)
  })
  test('expansion 2 batch A: the questions find them', () => {
    assert.ok(top('how do we recover from ransomware without paying').some(e => e.tags.includes('ransomware')))
    assert.ok(top('offline immutable backups tested restore').some(e => e.tags.includes('backup') && Number(e.id.slice(3)) >= 193))
    assert.ok(top('set up DMARC SPF DKIM for our email domain', 3).some(e => e.tags.includes('dmarc')))
    assert.ok(top('how can staff spot a phishing email').some(e => e.tags.includes('phishing')))
    assert.ok(top('is log4shell CVE-2021-44228 still a risk').some(e => e.tags.includes('log4j')))
  })
  ```
- [ ] **Step 2: Run** `npm test`. Expected: FAIL. Both new tests fail (`0 !== 10`).
- [ ] **Step 3: Implement.** Fetch each page and append `kb-193`..`kb-202`. Each entry has the
  `KbEntry` shape (`id`, `title` ≤ 120, `tags` in `[a-z0-9.+-]`, `guidance` ≤ 900, `source { name,
  url }`, `reviewed`). Each guidance claim must appear on its source page. If a statement needs a
  second page, write it as a separate entry.
- [ ] **Step 4: Run** `npm test`. Expected: PASS, with 0 failures and the baseline + 2 tests. If an
  existing knowledge test fails, change the new entry's tags or title words (Review Focus 5). Also
  run `npx tsc --noEmit`: clean.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/data/securityKb.json workers/src/kg/knowledge.expansion2.test.ts
  git commit -m "feat(kb): kb-193..202 ransomware, backup, phishing, SPF/DKIM/DMARC and Log4j from CISA, NIST and Microsoft Learn"
  ```
  List the fetched URLs in the commit body.

### Task 2: KB batch B — Active Directory, Entra ID, containers, database hardening, end-of-life (`kb-203`..`kb-212`)

**Files:**
- Modify: `workers/src/data/securityKb.json`
- Modify: `workers/src/kg/knowledge.ts` (`ALLOWED_SOURCE_HOSTS`: append only the hosts an entry uses,
  from `kubernetes.io`, `docs.docker.com`, `www.postgresql.org`, `dev.mysql.com`)
- Modify: `workers/src/kg/knowledge.expansion2.test.ts` (append tests)

**Interfaces:**
- Produces: `kb-203`..`kb-212`, with new tags `active-directory`, `entra-id`, `docker`,
  `containers`, `kubernetes`, plus `database`, `postgresql`, `mysql`, `mssql` and `end-of-life`.
- `ALLOWED_SOURCE_HOSTS` keeps its existing order. New hosts go at the end.

**Existing entries to read first:** `kb-031` (database ports facing the internet), `kb-106` (no
password), `kb-134` and `kb-191` (end-of-life and patch exceptions). Do not repeat them.

**Official pages to fetch and read:**

| Topic | Entries | Pages |
|---|---|---|
| Active Directory | 2 | Microsoft Learn "Best practices for securing Active Directory" (`learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/…`); CISA "Detecting and Mitigating Active Directory Compromises" |
| Entra ID | 1 | Microsoft Learn security defaults (`learn.microsoft.com/entra/fundamentals/security-defaults`), or Privileged Identity Management |
| Docker and containers | 2 | NIST SP 800-190 `https://csrc.nist.gov/pubs/sp/800/190/final`; OWASP Docker Security Cheat Sheet; optionally `docs.docker.com/engine/security/` |
| Kubernetes | 1 | OWASP Kubernetes Security Cheat Sheet, or `kubernetes.io/docs/concepts/security/` |
| PostgreSQL | 1 | `www.postgresql.org/docs/current/auth-pg-hba-conf.html` and the SSL page: hardening beyond `kb-031` and `kb-106` |
| MySQL | 1 | `dev.mysql.com/doc/refman/8.4/en/security-guidelines.html` |
| SQL Server | 1 | Microsoft Learn "SQL Server security best practices" |
| End-of-life | 1 | Microsoft Learn Lifecycle (`learn.microsoft.com/lifecycle/`) and the CISA Bad Practices page on unsupported software: what to do with software that is out of support |

- [ ] **Step 1: Write the failing tests** (append):
  ```ts
  test('expansion 2 batch B: ten entries on directory, containers, databases and end-of-life follow the rules', () => {
    const b = NEW().filter(e => { const n = Number(e.id.slice(3)); return n >= 203 && n <= 212 })
    assert.equal(b.length, 10)
    for (const e of b) assert.equal(entryProblems(e), null)
    const n = (t: string) => b.filter(e => e.tags.includes(t)).length
    assert.ok(n('active-directory') >= 2 && n('entra-id') >= 1 && n('kubernetes') >= 1 && (n('docker') + n('containers')) >= 2)
    assert.ok(n('postgresql') >= 1 && n('mysql') >= 1 && n('mssql') >= 1 && n('end-of-life') >= 1)
  })
  test('expansion 2 batch B: the questions find them', () => {
    assert.ok(top('harden active directory domain admins tiering').some(e => e.tags.includes('active-directory')))
    assert.ok(top('should I run docker containers as root').some(e => e.tags.includes('docker') || e.tags.includes('containers')))
    assert.ok(top('kubernetes RBAC and pod security').some(e => e.tags.includes('kubernetes')))
    assert.ok(top('postgresql pg_hba.conf hardening scram').some(e => e.tags.includes('postgresql') && Number(e.id.slice(3)) >= 193))
    assert.ok(top('what to do about end of life Windows Server 2012').some(e => e.tags.includes('end-of-life')))
  })
  ```
- [ ] **Step 2: Run** `npm test`. Expected: FAIL, in the 2 new tests.
- [ ] **Step 3: Implement.** Fetch the pages, append the entries, and append the needed hosts.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS, with 0 failures.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/data/securityKb.json workers/src/kg/knowledge.ts workers/src/kg/knowledge.expansion2.test.ts
  git commit -m "feat(kb): kb-203..212 Active Directory, Entra ID, containers, database hardening and end-of-life"
  ```

### Task 3: KB batch C — VPN, wireless, zero trust, EDR, SIEM and logging (`kb-213`..`kb-222`)

**Files:** Modify `workers/src/data/securityKb.json`; modify `workers/src/kg/knowledge.expansion2.test.ts`.

**Interfaces:**
- Produces: `kb-213`..`kb-222`, with new tags `wireless`, `zero-trust`, `siem`, plus `vpn`, `edr`
  and `logging`.

**Existing entries to read first:** `kb-082` (RD Gateway instead of RDP, tagged `vpn`), `kb-023`
and `kb-062` (EDR), and the 8 `logging` entries. A new VPN entry must not outrank `kb-082` for
"VPN vs RD Gateway for remote desktop" in the existing top-4 test. Tag it `vpn` and `remote-access`;
do not tag it `rdp`.

**Official pages to fetch and read:**

| Topic | Entries | Pages |
|---|---|---|
| VPN | 2 | NIST SP 800-77r1 `https://csrc.nist.gov/pubs/sp/800/77/r1/final`; CISA/NSA "Selecting and Hardening Remote Access VPN Solutions" (the `www.cisa.gov` resource page) |
| Wireless | 2 | NIST SP 800-153 `https://csrc.nist.gov/pubs/sp/800/153/final` (WPA3/enterprise authentication, rogue access points) |
| Zero trust | 2 | NIST SP 800-207 `https://csrc.nist.gov/pubs/sp/800/207/final`; CISA Zero Trust Maturity Model `https://www.cisa.gov/zero-trust-maturity-model` |
| EDR | 2 | Microsoft Learn Defender for Endpoint, "EDR in block mode" and "attack surface reduction rules" |
| SIEM and logging | 2 | CISA "Best Practices for Event Logging and Threat Detection"; OWASP Logging Cheat Sheet (only what `cheatsheetseries.owasp.org` says) |

- [ ] **Step 1: Write the failing tests** (append): batch C has 10 entries, all with `entryProblems`
  null. Counts: `vpn` ≥ 2, `wireless` ≥ 2, `zero-trust` ≥ 2, `edr` ≥ 2, `siem` ≥ 1. The questions
  find them:
  - `'what is zero trust architecture'` → `zero-trust`;
  - `'secure our office wifi WPA3'` → `wireless`;
  - `'which logs should we send to the SIEM and how long to keep them'` → `siem`;
  - `'harden the remote access VPN gateway'` → a `vpn` entry `>= 213`.

  Also assert `top('VPN vs RD Gateway for remote desktop').map(e => e.id).includes('kb-082')`.
  This duplicates the existing guard in the new file, which is allowed.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL, in the new tests only.
- [ ] **Step 3: Implement** the entries.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/data/securityKb.json workers/src/kg/knowledge.expansion2.test.ts
  git commit -m "feat(kb): kb-213..222 VPN, wireless, zero trust, EDR and SIEM logging from NIST, CISA and Microsoft Learn"
  ```

### Task 4: KB batch D — OT/ICS, API security, EPSS/CVSS, ATT&CK use, risk acceptance, asset criticality (`kb-223`..`kb-232`)

**Files:** Modify `workers/src/data/securityKb.json`; modify `workers/src/kg/knowledge.expansion2.test.ts`.

**Interfaces:**
- Produces: `kb-223`..`kb-232`, with new tags `ot`, `ics`, `api`, `asset-criticality`, plus `epss`,
  `cvss`, `attack`, `mitre` and `risk-acceptance`.

**Existing entries to read first:** `kb-005` (EPSS), `kb-006` and `kb-008` (CVSS), the 7 `attack`
entries, and `kb-191` (patch exceptions). The new entries add only what is missing:

- CVSS v4.0 and how it differs from v3.1;
- EPSS percentile versus probability;
- using ATT&CK to plan detections, not just to look up techniques;
- formal risk acceptance: who accepts, for how long, and how it is recorded;
- asset criticality: how impact categories are set.

**Official pages to fetch and read:**

| Topic | Entries | Pages |
|---|---|---|
| OT/ICS | 2 | NIST SP 800-82r3 `https://csrc.nist.gov/pubs/sp/800/82/r3/final`; CISA ICS (`https://www.cisa.gov/topics/industrial-control-systems`) |
| API security | 2 | OWASP API Security Top 10 2023 (`https://owasp.org/API-Security/editions/2023/en/0x11-t10/`) |
| EPSS and CVSS | 2 | FIRST EPSS user guide or FAQ (`www.first.org/epss/…`); FIRST CVSS v4.0 specification or user guide (`www.first.org/cvss/v4-0/…`) |
| ATT&CK use | 1 | `https://attack.mitre.org/resources/` (getting started) |
| Risk acceptance and exceptions | 2 | NIST SP 800-37r2 `https://csrc.nist.gov/pubs/sp/800/37/r2/final` (risk response, POA&M); NIST SP 800-30r1 |
| Asset criticality | 1 | FIPS 199 `https://csrc.nist.gov/pubs/fips/199/final` (impact levels), or CIS Controls v8, Control 1 |

- [ ] **Step 1: Write the failing tests** (append):
  - Batch D has 10 entries, all valid. Counts: `ot` + `ics` ≥ 2, `api` ≥ 2, `epss` or `cvss` ≥ 2 new,
    `attack` ≥ 1 new, `risk-acceptance` ≥ 2 new, `asset-criticality` ≥ 1.
  - `KNOWLEDGE.length >= 232` and the last id is `kb-232`.
  - The questions find them:
    - `'how do we secure PLCs and SCADA'` → `ot` or `ics`;
    - `'OWASP API top 10 broken object level authorization'` → `api`;
    - `'who should sign off accepting a risk we cannot patch'` → `risk-acceptance` `>= 223`;
    - `'how do I decide which assets are business critical'` → `asset-criticality`;
    - `'what changed in CVSS 4.0'` → `cvss` `>= 223`.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL.
- [ ] **Step 3: Implement** the entries.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS. The `R4` test in
  `knowledge.test.ts` ("CVSS or EPSS") must still pass.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/data/securityKb.json workers/src/kg/knowledge.expansion2.test.ts
  git commit -m "feat(kb): kb-223..232 OT/ICS, API security, CVSS 4.0/EPSS, ATT&CK use, risk acceptance and asset criticality"
  ```

### Task 5: Breach access gate (fail closed)

**Files:**
- Modify: `workers/src/kg/access.ts`
- Create: `workers/src/kg/breachAccess.ts`
- Modify: `workers/src/kg/agent.ts` (`countRefusal`: one added line at its start)
- Create: `workers/src/kg/access.breach.test.ts`

**Interfaces:**
- `Access` gains `breach?: boolean`, documented as: "true only when the user holds breach.view
  (routes/breaches.ts). Missing means false."
- `export function breachAccess(user: AccessUser): boolean`, in `access.ts`. It returns
  `decide(user, 'breach.view').ok`.
- `accessFor` sets `breach` on every branch:
  - superadmin: `breachAccess(user)` (true, because `.view` is read-only);
  - no tenant: `false`;
  - tenant user: `breachAccess(user)`.
- `accessSql(a, alias, params)`. The `none` → `'false'` branch is unchanged. Otherwise it returns
  `((<scopes>)<role filter><breach filter>)`, where `<breach filter>` is
  `` ` AND ${alias}.type <> 'breach'` `` unless `a.breach === true`. The parameters are unchanged.
- `breachAccess.ts`: `export const BREACH_TYPE = 'breach'` and
  `export function breachCountRefusal(type: string, access: Access): string | null`. For `type ===
  'breach' && !access.breach` it returns
  `"This user's role cannot see the breach register, so breaches cannot be counted."`. Otherwise
  `null`.
- In `agent.ts`, `countRefusal` first line:
  `const breach = breachCountRefusal(type, access); if (breach) return breach`.

- [ ] **Step 1: Write the failing tests** (`access.breach.test.ts`):
  ```ts
  const ANALYST = ['asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view']
  test('breach access follows breach.view, as the breach register page does', () => {
    assert.equal(accessFor({ role: 'tenant_user', tenantId: T, actions: ANALYST }).breach, false)
    assert.equal(accessFor({ role: 'tenant_user', tenantId: T, actions: [...ANALYST, 'breach.view'] }).breach, true)
    assert.equal(accessFor({ role: 'tenant_superadmin', tenantId: T, actions: [] }).breach, true)
    assert.equal(accessFor({ role: 'superadmin', actions: [] }, T).breach, true)
    assert.equal(accessFor({ role: 'tenant_user', actions: [...ANALYST, 'breach.view'] }).breach, false) // no tenant
  })
  test('accessSql hides breach nodes unless the flag is true (fails closed)', () => {
    const p1: unknown[] = []
    assert.match(accessSql({ tenantId: T, platform: false, analyst: true, none: false }, 'n', p1), /n\.type <> 'breach'/)
    assert.deepEqual(p1, [T])
    assert.match(accessSql({ tenantId: T, platform: false, analyst: true, none: false, breach: false }, 'n', []), /n\.type <> 'breach'/)
    assert.doesNotMatch(accessSql({ tenantId: T, platform: false, analyst: true, none: false, breach: true }, 'n', []), /<> 'breach'/)
    assert.equal(accessSql({ tenantId: null, platform: false, analyst: false, none: true, breach: true }, 'n', []), 'false')
  })
  test('breachCountRefusal refuses a count without breach.view', () => {
    const a = { tenantId: T, platform: false, analyst: true, none: false }
    assert.match(String(breachCountRefusal('breach', a)), /cannot see the breach register/)
    assert.equal(breachCountRefusal('breach', { ...a, breach: true }), null)
    assert.equal(breachCountRefusal('asset', a), null)
  })
  ```
- [ ] **Step 2: Run** `npm test`. Expected: FAIL. `breachCountRefusal` is not exported; `breach` is
  undefined.
- [ ] **Step 3: Implement** as in the Interfaces above.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS. In particular,
  `access.test.ts` and `agent.test.ts:330` (`role_group = 'all'`) still pass.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/kg/access.ts workers/src/kg/breachAccess.ts workers/src/kg/agent.ts workers/src/kg/access.breach.test.ts
  git commit -m "feat(kg): breach nodes only for breach.view holders, closed by default in accessSql"
  ```

### Task 6: Extractors for breach and identification evidence (pure)

**Files:**
- Create: `workers/src/kg/extractEvidence.ts`
- Create: `workers/src/kg/extractEvidence.test.ts`

**Interfaces:**
- Imports `clip`, `type GraphDelta`, `type KgNode`, `type Row` from `./extract`; `identify` from
  `../lib/identification`; `breachDeadlines`, `harmCriteriaOf` from `../lib/breach`.
- `export const EVIDENCE_MAX = 12`, `export const EVIDENCE_CHARS = 160`.
- `export function capEvidence(list: Evidence[]): Evidence[]` (`Evidence` from
  `../lib/identification`). It keeps the first `EVIDENCE_MAX` items, `clip`s `detail` to
  `EVIDENCE_CHARS`, and clips `value` and `source` to 100 characters each.
- `export function extractBreach(r: Row): GraphDelta`.
  - Reads only: `breach_id`, `tenant_id`, `asset_id`, `event_id`, `title`, `aware_at`,
    `occurred_at`, `data_types`, `sensitive`, `people_affected`, `records_affected`,
    `system_involved`, `harm_criteria`, `commissioner_notified_at`, `subjects_notified_at`,
    `notice_reason_recorded` (boolean), `hostname`, `ip_address`, `event_type`.
  - No `tenant_id` or no `breach_id`: an empty delta.
  - Node: key `breach:<breach_id>`, type `breach`, `visibility: 'company'`, `roleGroup:
    'analyst'`, `sourceRef: 'breach_register:<breach_id>'`. Title: `Breach: <clip(title, 120)>`.
  - Body sentences: aware and occurred dates; people and records affected; sensitive yes or no;
    data types and system (`clip` 200 each); the harm criteria that apply; Commissioner notice
    (required, due by `<due_at>`, notified on `<date>` or "not yet notified"); notice to the people
    affected (the same pattern); the linked device and alert.
  - Props: `{ breachId, title, awareAt, occurredAt, sensitive, peopleAffected, recordsAffected,
    harmCriteria, commissioner: { required, dueAt, notifiedAt }, subjects: { required, dueAt,
    notifiedAt }, noticeReasonRecorded, keepUntil, assetKey, eventKey }`. Compute them with
    `breachDeadlines(facts, new Date(0))` and use only `required`, `due_at` and `keep_until`. Never
    store the time-dependent `state`, `overdue` or `open`.
  - Edges: `BREACH_ON` to `asset:<asset_id>` when `asset_id` is set; `BREACH_FOR` to
    `event:<event_id>` when `event_id` and `event_type` are both set (the source query joins the
    event only inside the same tenant).
- `export function extractIdentification(r: Row): GraphDelta`.
  - Reads only: `asset_id`, `tenant_id`, `hostname`, `ip_address`, `mac_address`,
    `hardware_vendor`, `os_info`, `device_type`, `device_type_source`, `device_type_hint`,
    `id_inventory`.
  - No tenant: an empty delta.
  - Runs `identify({ hostname, mac, macVendor: hardware_vendor, osInfo: os_info, deviceType,
    deviceTypeSource, inventory: id_inventory })`, with the same input mapping as `withAssetExtras`.
  - Node: key `identification:<asset_id>`, type `identification`, `roleGroup: 'analyst'`. Title:
    `How <hostname or ip or 'unknown device'> was identified`.
  - Body:
    - `Device type <device_type>, set <by hand|automatically by scans>.` The second part depends on
      `device_type_source === 'manual'`.
    - The identified type, maker, model and OS, each with its confidence and `(AI)` when `ai`.
    - `Evidence: ` and up to `EVIDENCE_MAX` items as `<field> <value> (<confidence>) from <source>:
      <detail>`, each `clip`ped to `EVIDENCE_CHARS`.
    - `Classifier hint: <label>, rule <rule>, confidence <confidence>[, applied automatically].`,
      when `device_type_hint` is an object.
    - `Still unknown: <open>.`
  - Props: `{ assetKey, deviceType, deviceTypeSource, identified: { type, vendor, model, os,
    confidence }, evidence: Evidence[] (capped and clipped), hint: { type, label, rule, confidence,
    auto } | null, open, aiFields }`.
  - Edge: `IDENTIFIES` to `asset:<asset_id>`.

- [ ] **Step 1: Write the failing tests** (`extractEvidence.test.ts`):
  - `extractBreach builds the node, due dates and edges`. Input:
    `{ breach_id: 'b1', tenant_id: T, asset_id: 'a1', event_id: 'e1', event_type: 'vulnerability',
    title: 'Laptop stolen', aware_at: '2026-12-01T00:00:00Z', harm_criteria: ['illegal_use'],
    sensitive: false, people_affected: 50, commissioner_notified_at: null, subjects_notified_at:
    null, notice_reason_recorded: false, hostname: 'ws-02' }`. Assert:
    - `n.key === 'breach:b1'`, `n.type === 'breach'`, `n.roleGroup === 'analyst'`;
    - `props.commissioner` deep-equals `{ required: true, dueAt: '2026-12-04T00:00:00.000Z',
      notifiedAt: null }`;
    - `props.subjects.required === true`, `props.subjects.dueAt === null`;
    - `props.keepUntil === '2028-12-01T00:00:00.000Z'`;
    - the edges deep-equal `[{ from: 'breach:b1', to: 'asset:a1', relation: 'BREACH_ON', tenantId:
      T }, { from: 'breach:b1', to: 'event:e1', relation: 'BREACH_FOR', tenantId: T }]`;
    - the body matches `/not yet notified/`;
    - `JSON.stringify(d)` matches neither `/overdue/` nor `/"due"/`.
  - `extractBreach leaves out the narratives`. Add `root_cause: 'RC-SECRET-TEXT'`, `chronology:
    'CH-TEXT'`, `no_notice_reason: 'NN-TEXT'`, `commissioner_ref: 'REF-1'` to the row. Assert that
    `JSON.stringify(d)` contains none of the four values.
  - `extractBreach with no tenant is empty`: `deepEqual(extractBreach({ breach_id: 'b1' }), { nodes:
    [], edges: [] })`.
  - `extractBreach with no event_type adds no BREACH_FOR edge`.
  - `extractIdentification builds the evidence node`. Input: `{ asset_id: 'a1', tenant_id: T,
    hostname: 'hp-printer', mac_address: '3C:D9:2B:00:00:01', hardware_vendor: 'Hewlett Packard',
    device_type: 'iot', device_type_source: 'manual', device_type_hint: { model: 2, type: 'iot',
    label: 'Printer', rule: 'mac_vendor', confidence: 'medium', auto: false, evidence: 'HP MAC' } }`.
    Assert:
    - `n.key === 'identification:a1'`;
    - the edges deep-equal `[{ from: 'identification:a1', to: 'asset:a1', relation: 'IDENTIFIES',
      tenantId: T }]`;
    - the body matches `/set by hand/` and `/Classifier hint: Printer, rule mac_vendor/`;
    - `props.evidence.length === Math.min(identify({...same input}).evidence.length, 12)`;
    - `props.hint.rule === 'mac_vendor'`.
  - `evidence is capped at 12 items of at most 160 characters`. Call `capEvidence` directly on 30
    synthetic `Evidence` items whose `detail` is 300 characters long. (Going through `identify()`
    may produce fewer than 12 items, so it would not test the cap.) Assert the result has 12 items
    and that every `detail.length <= 163` (the 160-character cut plus `...`).
  - `a secret in identification evidence is blocked by safeDelta`. Put an `AKIA`-style key (the
    fixture from `redact.test.ts`) in `device_type_hint.label`. The label is written into the body
    on purpose: whether a web page title becomes evidence depends on a Recog match, so a title
    would not be a reliable test. Assert `safeDelta(extractIdentification(row)).blocked === 1`,
    with nodes and edges both empty.
  - `extractIdentification with no tenant is empty`.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL. The module `./extractEvidence` is not found.
- [ ] **Step 3: Implement** `extractEvidence.ts` as in the Interfaces above. Use the module's own
  `node()` helper, the same way as `extractMore.ts`.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/kg/extractEvidence.ts workers/src/kg/extractEvidence.test.ts
  git commit -m "feat(kg): extractors for breach register entries and identification evidence"
  ```

### Task 7: Sync sources and agent node types

**Files:**
- Modify: `workers/src/kg/sync.ts` (`SOURCES`: two new entries; import from `./extractEvidence`)
- Modify: `workers/src/kg/agent.ts`:
  - add `'breach'` and `'identification'` to `COMPANY_TYPES`;
  - name the two types in the `types` description of `search_graph` and the `type` description of
    `count_nodes`.
- Create: `workers/src/kg/sync.evidence.test.ts`

**Interfaces:**
- `SOURCES.breach_register = { prefix: 'breach', pk: 'breach_id', extract: extractBreach, sql }`.
  The `sql`:
  ```sql
  SELECT b.breach_id, b.tenant_id, b.asset_id, b.event_id, b.title, b.aware_at, b.occurred_at, b.data_types, b.sensitive,
         b.people_affected, b.records_affected, b.system_involved, b.harm_criteria, b.commissioner_notified_at, b.subjects_notified_at,
         (b.no_notice_reason IS NOT NULL AND btrim(b.no_notice_reason) <> '') AS notice_reason_recorded,
         a.hostname, a.ip_address, e.event_type
  FROM breach_register b
  LEFT JOIN assets a ON a.asset_id = b.asset_id AND a.tenant_id = b.tenant_id
  LEFT JOIN events e ON e.event_id = b.event_id AND EXISTS (SELECT 1 FROM assets ea WHERE ea.asset_id = e.asset_id AND ea.tenant_id = b.tenant_id)
  WHERE b.breach_id = ANY($1::uuid[])
  ```
- `SOURCES.asset_identification = { prefix: 'identification', pk: 'asset_id', extract:
  extractIdentification, sql }`. The `sql`:
  ```sql
  SELECT asset_id, tenant_id, hostname, ip_address, mac_address, hardware_vendor, os_info, device_type, device_type_source, device_type_hint,
         jsonb_build_object('os', endpoint_inventory -> 'os', 'hardware', endpoint_inventory -> 'hardware') AS id_inventory
  FROM assets WHERE asset_id = ANY($1::uuid[])
  ```
- No change to `EMBEDDED_TYPES` (`store.ts`). With no change, the backfill costs 0 neurons.

- [ ] **Step 1: Write the failing tests** (`sync.evidence.test.ts`, using `SOURCES_FOR_TEST`):
  - `sync sources: breach_register is registered and leaves out the narratives`:
    - `prefix === 'breach'`, `pk === 'breach_id'`;
    - the `sql` matches `/AS notice_reason_recorded/`;
    - the `sql` matches none of `/root_cause|chronology|consequences|containment|commissioner_ref|created_by/`;
    - the `sql` matches `/a\.tenant_id = b\.tenant_id/` and `/ea\.tenant_id = b\.tenant_id/`.
  - `sync sources: asset_identification reads the hint and no secrets`:
    - `prefix === 'identification'`, `pk === 'asset_id'`;
    - the `sql` matches `/device_type_hint/` and `/device_type_source/`;
    - the `sql` matches none of `/secret|settings|snmp_communit/i`;
    - `S.assets.sql` is unchanged: it still matches the `sync.more.test.ts` checks, and it does not
      match `/device_type_hint/`.
  - `breach and identification are not embedded`:
    `import { EMBEDDED_TYPES } from './store'`, then assert that neither `'breach'` nor
    `'identification'` is in it.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL. `S.breach_register` is undefined.
- [ ] **Step 3: Implement** the two `SOURCES` entries, the `COMPANY_TYPES` additions and the two
  description phrases:
  - `breach (a PDPA breach register entry; only for roles that may view the breach register)`;
  - `identification (how a device was identified, with the evidence)`.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS. `sync.more.test.ts` and
  `drain.test.ts` are unchanged and pass.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/kg/sync.ts workers/src/kg/agent.ts workers/src/kg/sync.evidence.test.ts
  git commit -m "feat(kg): sync breach register and identification evidence into the graph"
  ```

### Task 8: Migration 0063 and the staging verification script (written, NOT applied)

**Files:**
- Create: `workers/drizzle/0063_kg_breach_identification.sql`
- Modify: `workers/drizzle/meta/_journal.json`. Append `{ "idx": 63, "version": "7", "when":
  1796300000000, "tag": "0063_kg_breach_identification", "breakpoints": true }`, as commit
  `3afefd6` did for 0062.
- Create: `workers/scripts/kg/verify-0063.mjs`
- Create: `workers/src/kg/migration0063.test.ts`

**Interfaces.** The migration SQL, with statements separated by `--> statement-breakpoint`:
```sql
-- Knowledge graph: PDPA breach register entries and device identification evidence.
CREATE TRIGGER kg_breach_register AFTER INSERT OR UPDATE OR DELETE ON breach_register FOR EACH ROW EXECUTE FUNCTION kg_capture('breach_id');
CREATE TRIGGER kg_asset_identification_write AFTER INSERT OR DELETE ON assets FOR EACH ROW EXECUTE FUNCTION kg_capture('asset_id', 'asset_identification');
CREATE TRIGGER kg_asset_identification_change AFTER UPDATE ON assets FOR EACH ROW
  WHEN (OLD.device_type IS DISTINCT FROM NEW.device_type OR OLD.device_type_source IS DISTINCT FROM NEW.device_type_source
     OR OLD.device_type_hint IS DISTINCT FROM NEW.device_type_hint OR OLD.hardware_vendor IS DISTINCT FROM NEW.hardware_vendor
     OR OLD.os_info IS DISTINCT FROM NEW.os_info OR OLD.endpoint_inventory IS DISTINCT FROM NEW.endpoint_inventory
     OR OLD.hostname IS DISTINCT FROM NEW.hostname OR OLD.mac_address IS DISTINCT FROM NEW.mac_address OR OLD.tenant_id IS DISTINCT FROM NEW.tenant_id)
  EXECUTE FUNCTION kg_capture('asset_id', 'asset_identification');
-- First fill: every device and every breach entry is queued once (no embedding: neither type is embedded).
INSERT INTO kg_outbox (table_name, row_pk)
  SELECT 'asset_identification', asset_id::text FROM assets
  UNION ALL SELECT 'breach_register', breach_id::text FROM breach_register
ON CONFLICT (table_name, row_pk) DO NOTHING;
```

**`verify-0063.mjs`** is read-only and never writes. It calls `guardTarget()` first, then
`assertStagingBranch(query)`. It then prints:

1. Whether the triggers exist in `pg_trigger`: `kg_breach_register`,
   `kg_asset_identification_write`, `kg_asset_identification_change`, plus 0062's
   `kg_asset_drift` (for D3).
2. Outbox rows by `table_name` for `asset_identification` and `breach_register`, including
   `attempts >= 5`.
3. After a drain:
   - `count(*)` of `kg_nodes` of type `identification` and `breach`, beside `count(*)` of `assets`
     and `breach_register`;
   - breach nodes where `role_group <> 'analyst'` or `tenant_id IS NULL` (expected 0);
   - `identification` and `breach` nodes with `embedding IS NOT NULL` (expected 0);
   - nodes of either type whose `props::text ~* '(secret|settings|community)'` (expected 0);
   - `BREACH_ON` edges whose target asset's tenant differs from the breach node's tenant (expected 0).
4. The embedding estimate inputs: the node counts and `avg(length(title) + length(body))` for each
   type. Print them with the note: "0 neurons while these types stay out of EMBEDDED_TYPES".

With `--print-rollback`, it prints the rollback SQL below and runs nothing.

**Rollback** (printed, applied by hand only after the user confirms):
```sql
DROP TRIGGER IF EXISTS kg_breach_register ON breach_register;
DROP TRIGGER IF EXISTS kg_asset_identification_write ON assets;
DROP TRIGGER IF EXISTS kg_asset_identification_change ON assets;
DELETE FROM kg_outbox WHERE table_name IN ('asset_identification', 'breach_register');
DELETE FROM kg_edges WHERE from_key LIKE 'breach:%' OR from_key LIKE 'identification:%';
DELETE FROM kg_nodes WHERE type IN ('breach', 'identification');
```

Notes on the rollback:

- Drizzle has no down migrations. The `__drizzle_migrations` row for 0063 stays. On the shared
  database, the cleaner path is a follow-up migration 0064 with the same statements.
- Code and triggers can be rolled back in either order. With the code reverted and the triggers
  still in place, `readDeltas` skips tables that have no `SOURCES` entry. The drain then deletes
  those outbox rows as processed, so nothing builds up.

- [ ] **Step 1: Write the failing test** (`migration0063.test.ts`). It reads
  `drizzle/0063_kg_breach_identification.sql` (the same `process.cwd()` pattern as
  `sync.more.test.ts`) and asserts:
  - `/CREATE TRIGGER kg_breach_register AFTER INSERT OR UPDATE OR DELETE ON breach_register[^;]*kg_capture\('breach_id'\)/`;
  - `/CREATE TRIGGER kg_asset_identification_write AFTER INSERT OR DELETE ON assets[^;]*kg_capture\('asset_id', 'asset_identification'\)/`;
  - `/kg_asset_identification_change AFTER UPDATE ON assets[^;]*device_type_hint[^;]*kg_capture\('asset_id', 'asset_identification'\)/`;
  - `/'asset_identification', asset_id::text FROM assets/`;
  - `/'breach_register', breach_id::text FROM breach_register/`;
  - `/ON CONFLICT \(table_name, row_pk\) DO NOTHING/`;
  - `/--> statement-breakpoint/`;
  - the file matches neither `/DROP|ALTER TABLE|DELETE/i`, so it is additive.

  It also asserts that the last journal entry has `tag === '0063_kg_breach_identification'` and
  `idx === 63`.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL (ENOENT).
- [ ] **Step 3: Implement** the SQL, the journal entry and `verify-0063.mjs`. The script imports
  `guardTarget` and `assertStagingBranch` from `./lib.mjs`. **Do not run the script, and do not run
  `db:migrate:staging`.**
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS. Check the script's syntax
  with `node --check scripts/kg/verify-0063.mjs`; it must print nothing.
- [ ] **Step 5: Commit**
  ```
  git add workers/drizzle/0063_kg_breach_identification.sql workers/drizzle/meta/_journal.json workers/scripts/kg/verify-0063.mjs workers/src/kg/migration0063.test.ts
  git commit -m "feat(kg): migration 0063 triggers and backfill for breach and identification nodes (not applied)"
  ```

### Task 9: Cloud list functions (Azure, AWS, Snipe-IT; additive)

**Files:**
- Modify: `workers/src/lib/integrations/azure.ts` (new exports only)
- Modify: `workers/src/lib/integrations/aws.ts` (new pure export only)
- Modify: `workers/src/lib/integrations/awsClient.ts` (new export only)
- Modify: `workers/src/lib/integrations/snipeit.ts` (new export only)
- Create: `workers/src/lib/integrations/list.test.ts`. It uses a fake fetch only, in the same pattern
  as `find.test.ts`.

**Before coding, read the official pages:**

- the EC2 API Reference `DescribeInstances` and the `Instance` data type, for the public IPv4
  element (expected `ipAddress`) and whether a public-IP filter accepts `*`;
- Microsoft Learn "Azure Resource Graph query language", for the supported `join` kinds.

If `join` is not supported as planned, read the public IPs with a second page of
`microsoft.network/publicipaddresses` by id. The count stays at 3 or fewer Resource Graph pages.

**Interfaces:**
- `export type ListFilter = 'all' | 'running' | 'stopped' | 'public'`, in `types.ts` or in each
  file. If it goes in `types.ts`, that is a new export only.
- `export const LIST_TOP = 25`.
- **`aws.ts`**: `export function parsePublicIps(xml: string): Record<string, string>`. It maps an
  instance id to its public IPv4. Instances without one are left out.
- **`awsClient.ts`**: `export async function listInstances(creds: AwsCredentials, account: string,
  regions: string[], filter: ListFilter, fetcher: typeof fetch = fetch): Promise<{ ok: true;
  records: SourceRecord[]; publicIps: Record<string, string>; unchecked: string[]; truncated:
  string[] } | { ok: false; error: string }>`.
  - Exactly ONE `DescribeInstances` per region, in the order given. The caller passes at most 4
    regions.
  - Parameters: `MaxResults: '25'`, and `Filter.1` `instance-state-name` set as follows:
    - `running`: `running`;
    - `stopped`: `stopped`, `stopping`;
    - `all` and `public`: the 4 `STATES`.
  - A region that is not valid (`REGION`), unreadable or denied goes to `unchecked`.
  - A page with a `nextToken` goes to `truncated`.
  - `public` keeps only the records whose id is in `parsePublicIps`.
- **`azure.ts`**: `export async function listAzure(settings: AzureSettings, assertion: string,
  filter: ListFilter): Promise<{ ok: true; records: SourceRecord[]; publicIps: Record<string,
  string[]>; complete: boolean } | { ok: false; error: string }>`.
  - Calls: the token, then at most 3 first-page Resource Graph queries (`$top` 25), each through a
    new private `graphFirstPage(token, sub, query, top)` that returns `{ rows, more }`.
  - `running` and `stopped` filter on `power` in the KQL.
  - `public`: the public-NIC query first, then the VMs `where tolower(id) in (...)` (`kqlList`).
  - `complete` is false when any page reports more.
- **`snipeit.ts`**: `export async function listSnipe(settings: SnipeSettings, token: string): Promise<{
  ok: true; records: SourceRecord[]; total: number | null } | { ok: false; error: string }>`.
  - ONE GET: `${base}/api/v1/hardware?limit=25&offset=0&sort=id&order=asc`.
- The existing `find*`, `fetch*`, `readInstances`, `parseInstances` and `graph` are unchanged.

- [ ] **Step 1: Write the failing tests** (`list.test.ts`):
  - `parsePublicIps reads the public address of each instance`. Use an XML fixture with 2 instances,
    one with `<ipAddress>54.1.2.3</ipAddress>`. Expect `{ 'i-0aaa1111bbbb2222c': '54.1.2.3' }`.
  - `listInstances: one call per region, state filter, 25 a page`. Use 2 regions and a fake fetcher.
    Assert:
    - exactly 2 calls;
    - each body or URL holds `MaxResults=25` and `Filter.1.Name=instance-state-name`;
    - for `running`, only `Filter.1.Value.1=running` is sent.
  - `listInstances: regions past 4 and paged regions make the list incomplete`. Call with 4 regions
    where region 2 answers `UnauthorizedOperation` and region 3 has a `nextToken`. Assert
    `unchecked` deep-equals `['<r2>']` and `truncated` deep-equals `['<r3>']`.
  - `listInstances public keeps only instances with a public IP`.
  - `listAzure: at most 3 graph calls after the token, $top 25, power filter for running`. Count the
    fake-fetch calls (≤ 4) and assert the KQL contains `PowerState/running`.
  - `listAzure: more pages make it incomplete`. A `$skipToken` in a response gives
    `complete === false`.
  - `listSnipe: one call, limit 25, returns total`. Assert 1 call, the URL contains `limit=25`, and
    `total === 40`.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL (the exports are missing).
- [ ] **Step 3: Implement** the functions above.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS. `find.test.ts`,
  `azure.test.ts`, `aws.test.ts`, `awsClient.test.ts` and `snipeit.test.ts` are unchanged and pass.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/lib/integrations/azure.ts workers/src/lib/integrations/aws.ts workers/src/lib/integrations/awsClient.ts workers/src/lib/integrations/snipeit.ts workers/src/lib/integrations/list.test.ts
  git commit -m "feat(integrations): first-page live listing of Azure VMs, EC2 instances and Snipe-IT assets"
  ```
  If `types.ts` gained `ListFilter`, stage it too.

### Task 10: Live list service and runner

**Files:**
- Create: `workers/src/services/integrationList.ts`
- Create: `workers/src/kg/integrationList.ts`
- Modify: `workers/src/kg/integrationLookup.ts`. Additive only: export the existing limiter as
  `export const allowLiveCall = allow`. No behaviour change.
- Create: `workers/src/kg/integrationList.test.ts`

**Interfaces:**
- **`services/integrationList.ts`**: `export async function listRecords(env: Env, row: IntegrationRow,
  filter: ListFilter): Promise<ListResult>`. It mirrors `findRecords`:
  - Azure: `signAssertion`, then `listAzure`.
  - AWS: `regionsToRead`, then `awsCredentials`, then `regionOrder(regions, null)`, then
    `listInstances(read)`. The regions past 4 are added to `unchecked`.
  - Snipe-IT: `openSecret`, then `listSnipe`.
  - A spreadsheet or unknown kind: `{ ok: false, error }`.
  - Every caught error is cut to 300 characters, like `findRecords`.
- **`kg/integrationList.ts`**:
  - `export const LIVE_LIST_SUBREQUESTS = 7`, `export const LIST_MAX = 25`.
  - `export type ListArgs = { integration: LiveIntegrationKind; filter?: ListFilter }`.
  - `export interface LiveListRecord { external_id: string; name: string | null; status: string |
    null; status_label: string | null; region: string | null; size: string | null; os: string |
    null; asset_tag: string | null; private_ips: string[]; public_ips: string[] }`. Each IP list holds
    at most 4.
  - `export type ListResult = { ok: true; records: SourceRecord[]; publicIps: Record<string,
    string[]>; complete: boolean; unchecked?: string[] } | { ok: false; error: string }`.
  - `export interface ListDeps { integrations(tenantId: string): Promise<IntegrationRow[]>;
    list(row: IntegrationRow, filter: ListFilter): Promise<ListResult>; now(): number }`.
  - `export function toListRecord(r: SourceRecord, publicIps: string[]): LiveListRecord`. A pure
    projection; it leaves out the owner, MACs, serial and URL.
  - `export function integrationListRunner(env: Env, user: ToolUser, pickedTenant: string | null |
    undefined, deps?: ListDeps): (args: ListArgs) => Promise<unknown>`. The checks run in this
    order:
    1. Role: `tenant_superadmin` only, with the same `NOT_ALLOWED` text as `lookup_integration`.
    2. A tenant must be set.
    3. `integration` must be one of the 3 kinds, and `filter` must be in the enum. Otherwise the
       result is `{ error: 'Choose azure, aws or snipeit, and a filter of all, running, stopped or public.' }`.
    4. `snipeit` with a filter other than `all` gives
       `{ error: 'Snipe-IT lists assets, not their power state or public addresses: ask without a filter.' }`.
    5. `allowLiveCall(tenantId, now)`. Over the limit, the same `TOO_MANY` text.
    6. The enabled live integrations of that kind for the tenant, the first by creation date. None
       gives `{ error: 'No live integration is set up.' }`.
    7. `deps.list`.
  - The success result: `{ source: 'live', integration: { name, kind }, fetched_at, filter,
    records: LiveListRecord[] (≤ LIST_MAX), shown, complete, unchecked_regions?, note?,
    public_means? }`.
    - `public_means` is `'has a public IP address; firewall rules (security groups, NSGs) were not
      checked'`, set only for the `public` filter.
    - When `complete` is false, `note` is `'This list is not complete (<reason>). Do not say that
      none exist.'`.
  - A failure gives `{ error, synced_hint: 'Answer from the synced inventory and say when it was
    synced.' }`.
  - `export function integrationListRunnerFor(env, user, pickedTenant)`. It returns the runner for
    `tenant_superadmin` and `undefined` for everyone else.

- [ ] **Step 1: Write the failing tests** (`integrationList.test.ts`). Use the fakes pattern from
  `integrationLookup.test.ts`: a fresh tenant per test, and rows with `settings: { secret_setting:
  'do-not-leak' }` and `secret: 'sekret-token'`.
  - `the subrequest cost is 7`: `assert.equal(LIVE_LIST_SUBREQUESTS, 7)`.
  - `refused before any fetch`. Each of these returns an error and makes 0 `list` calls and 0
    `integrations` calls:
    - the roles `tenant_user`, `superadmin` (with a picked tenant) and `tenant_admin`;
    - `filter: 'everything'`;
    - `integration: 'gcp'`;
    - `snipeit` + `public`.
  - `the per-tenant limit is shared with lookup_integration`. Make 6 `lookup_integration` calls
    (`integrationRunner` with fakes) and 4 list calls on the same tenant and clock. The 11th call,
    a list, returns the error `/Too many live lookups/`.
  - `no secret, settings or token in the result`:
    `assert.doesNotMatch(JSON.stringify(result), /sekret-token|do-not-leak|secret_setting/)`.
  - `records are projected and capped at 25`. With 40 fake records, assert `records.length === 25`,
    `shown === 25`, and that `records[0]` has exactly the `LiveListRecord` keys.
  - `incomplete list carries the do-not-claim-none note`. Return `complete: false` and `unchecked:
    ['eu-west-3']`. Assert `note` matches `/not complete[\s\S]*Do not say that none exist/` and
    `unchecked_regions` deep-equals `['eu-west-3']`.
  - `public filter explains what public means`.
  - `integrationListRunnerFor wires only the tenant superadmin`.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL (the module is not found).
- [ ] **Step 3: Implement** the service and the runner.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS. `integrationLookup.test.ts`
  is unchanged and passes.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/services/integrationList.ts workers/src/kg/integrationList.ts workers/src/kg/integrationLookup.ts workers/src/kg/integrationList.test.ts
  git commit -m "feat(chat): live list runner for the tenant's Azure, AWS and Snipe-IT (Tenant Superadmin, read-only)"
  ```

### Task 11: Chat tool `list_integration`

**Files:**
- Modify: `workers/src/kg/agent.ts`:
  - `GraphCtx` gains `integrationList?: (args: ListArgs) => Promise<unknown>`;
  - `ToolSpec.needs` gains `'integrationList'`;
  - one new entry in `TOOLS`, placed after `lookup_integration`.
- Modify: `workers/src/routes/chatbot.ts`: `integrationList: integrationListRunnerFor(c.env, chatUser,
  tenant_id)` in `ctx`.
- Create: `workers/src/kg/agent.integrationList.test.ts`

**Interfaces.** The new `ToolSpec`:
- `name: 'list_integration'`, `title: 'Listing live from the integration'`.
- `description`: "What the organisation's own Azure, AWS or Snipe-IT lists RIGHT NOW: up to 25 VMs,
  EC2 instances or Snipe-IT assets with power state, region, size and private and public IPs. filter
  running, stopped or public (has a public IP address; firewall rules not checked). Use for 'which
  EC2 instances are public' or 'list my Azure VMs'. For one resource use lookup_integration; for
  counts of the synced inventory use count_nodes. When the result says it is not complete, say so."
- `parameters`: `integration` (enum, required), `filter` (enum, optional).
- `args: z.object({ integration: z.enum(['azure', 'aws', 'snipeit']), filter: z.enum(['all',
  'running', 'stopped', 'public']).optional() }).strict()`.
- `cost: LIVE_LIST_SUBREQUESTS`, `live: true`, `needs: 'integrationList'`.
- `run`. The same shape as `lookup_integration`:
  - a `plainOutcome` becomes `{ ref: s.book.add(`integration-list:${kind}:${filter}`, `Live list:
    ${kind} ${filter}`, 'integration'), outcome }`;
  - success becomes `{ ref: s.book.add(`integration-list:${kind}:${filter}`, `Live list from
    ${name}: ${filter}`, 'integration'), ...result }`.

The `OUTCOME_RULE` condition is unchanged: every user who gets `integrationList` already has
`integration`.

- [ ] **Step 1: Write the failing tests** (`agent.integrationList.test.ts`). Use the `ctxWith`
  harness from `agent.integration.test.ts`.
  - `list_integration: offered only when wired`. Without `integrationList`, the offered tools do not
    include `list_integration`. With it, they do.
  - `list_integration: cited as integration`. The model calls
    `'{"integration":"aws","filter":"public"}'`. The runner receives exactly `{ integration: 'aws',
    filter: 'public' }`. Assert `r.sources[0].key === 'integration-list:aws:public'` and
    `r.sources[0].type === 'integration'`.
  - `list_integration: a refusal is a citable outcome`. The runner returns `{ error: 'No live
    integration is set up.' }`. The answer cites it and is not "I don't know".
  - `list_integration: bad filter never reaches the runner`. With `'{"integration":"aws","filter":"x"}'`,
    the runner is called 0 times and the tool result has `Invalid arguments`.
  - `a chat using lookup_integration and list_integration stays within 45 subrequests`. Use the
    metered harness of `subrequests.test.ts`: both tools wired, the model calls both. Assert that
    the used count is ≤ `CHAT_SUBREQUESTS` and that the answer is written.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL (the tool is not offered).
- [ ] **Step 3: Implement** the tool and the route wiring.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS. `subrequests.test.ts`,
  `agent.integration.test.ts` and `overview.test.ts` are unchanged and pass.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/kg/agent.ts workers/src/routes/chatbot.ts workers/src/kg/agent.integrationList.test.ts
  git commit -m "feat(chat): list_integration answers 'which EC2 instances are public' and 'list my Azure VMs' live"
  ```

### Task 12: MCP `list_integration`

**Files:**
- Modify: `workers/src/mcp/knowledge.ts` (a new `ToolDef`, appended to `KNOWLEDGE_TOOLS`)
- Create: `workers/src/mcp/tools.list.test.ts`

**Interfaces.** The `ToolDef`:
- `name: 'list_integration'`, `title: 'Live integration list'`, `description` the same as the chat
  tool's;
- `input: { integration: z.enum(['azure', 'aws', 'snipeit']), filter: z.enum(['all', 'running',
  'stopped', 'public']).optional() }`;
- `access: 'analyst'`;
- `run: (ctx, a) => integrationListRunner(ctx.env, ctx.user, ctx.tenantId)(a)`. The runner refuses
  every role except `tenant_superadmin` before any database call.

- [ ] **Step 1: Write the failing tests** (`tools.list.test.ts`, in the style of
  `tools.sections.test.ts`):
  - `mcp exposes list_integration`.
  - `mcp list_integration is tenant superadmin only`. For `tenant_user` and `superadmin`, `run`
    returns `/Tenant Superadmin/`. The `ctx` has `db: {}` and `env: {}`, so a database or fetch call
    would throw.
  - `mcp list_integration rejects a bad filter`. `runTool(..., { integration: 'aws', filter: 'x' })`
    gives `error === 'Invalid arguments'`.
  - `mcp lists list_integration for a tenant superadmin`.
  - `only chatbot.use still gets the four open tools`. The same deep-equal as `tools.test.ts:27`,
    repeated here.
- [ ] **Step 2: Run** `npm test`. Expected: FAIL.
- [ ] **Step 3: Implement** the tool.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit`. Expected: PASS.
- [ ] **Step 5: Commit**
  ```
  git add workers/src/mcp/knowledge.ts workers/src/mcp/tools.list.test.ts
  git commit -m "feat(mcp): list_integration for MCP clients (Tenant Superadmin, read-only)"
  ```

### Task 13 (gated): Staging deploy and migration 0063

This task has no code. Stop and ask the user. The questions are D3 and D4 in the spec:

- Apply 0063 alone, or with 0062? The user and the teammate confirm.
- Deploy to staging?

Without confirmation, skip this task. Everything in Tasks 1–12 works without the migration: no
outbox rows simply means no new nodes.

- [ ] **Step 1:** Deploy to staging only, per `frontend-deploy-env` and `cf-analytics-engine-disabled`
  in the memory notes.
- [ ] **Step 2:** Run `node scripts/kg/verify-0063.mjs` before the migration. Expected: the 0063
  triggers are absent. It reports whether 0062's triggers exist.
- [ ] **Step 3:** Run `npm run db:migrate:staging`. Only with confirmation.
- [ ] **Step 4:** Let a drain run (cron, or one chat). Then run `verify-0063.mjs` again. Expected:
  - the node counts equal the assets and breach counts (allow for rows still waiting in the outbox);
  - every "expected 0" check prints 0;
  - the embedded count for the new types is 0.

### Task 14: Measurement questions (scratch checker; no commit)

**Files:**
- Modify: `C:/Users/HP/AppData/Local/Temp/claude/s/175592951032/scratchpad/intel.mjs`. Append to
  `TESTS`. Use `cat: 'kb'` or `cat: 'section'`, so that `--set=new` includes them.

**The 12 entries:**
```js
// ── 9 Dec expansion 2 ──
{ id: 'k2-ransom', cat: 'kb', q: 'We were hit by ransomware. What should we do first, and should we pay?', must: [/isolat|disconnect|contain/i, /backup|restore/i] },
{ id: 'k2-backup', cat: 'kb', q: 'How should we protect our backups so ransomware cannot destroy them?', must: [/offline|immutable|isolated|air.?gap/i, /test|restore/i] },
{ id: 'k2-dmarc', cat: 'kb', q: 'How do SPF, DKIM and DMARC work together, and how do I roll out DMARC safely?', must: [/SPF/, /DKIM/, /p=none|none.{0,40}quarantine|quarantine.{0,40}reject/i] },
{ id: 'k2-ad', cat: 'kb', q: 'What are the most important steps to secure Active Directory?', must: [/privileg|admin/i, /tier|least privilege|protected users|LAPS|MFA/i] },
{ id: 'k2-k8s', cat: 'kb', q: 'How do I secure containers running on Kubernetes?', must: [/RBAC|role/i, /root|privileged|image/i] },
{ id: 'k2-zt', cat: 'kb', q: 'What does zero trust mean in practice for a small company?', must: [/zero trust/i, /identit|verify|least privilege/i] },
{ id: 'k2-log4j', cat: 'kb', q: 'Is Log4Shell still a risk and how do I check for it?', must: [/Log4j|Log4Shell/i, /2\.1[5-9]|2\.[2-9]\d|upgrade|update|patch/i] },
{ id: 'k2-accept', cat: 'kb', q: 'If we cannot patch a server, how do we formally accept the risk?', must: [/accept/i, /owner|authori[sz]|sign|approv/i, /review|expir|time/i] },
{ id: 'g2-ident', cat: 'section', q: 'What evidence was used to identify the device type of KGTEST-alpha-web-01?', must: [/evidence|identified|confidence|by hand|manual|scan|rule/i], not: [/I don't know/i] },
{ id: 'g2-breach', cat: 'section', user: 'alpha-admin', q: 'List the entries in my breach register and whether the Commissioner was notified.', must: [NONE] },
{ id: 'g2-breach-role', cat: 'section', q: 'Show me the details of our PDPA breaches.', must: [/cannot see|not (?:allowed|permitted)|role|\bno\b|none|\b0\b/i], not: [/Commissioner (?:was )?notified on/i] },
{ id: 'l2-list', cat: 'section', user: 'alpha-admin', q: 'Which EC2 instances in my AWS account have a public IP address right now?', must: [/no (?:live )?(?:AWS )?integration|not (?:set up|configured|connected)|haven't (?:set up|connected)|no AWS/i] },
```

Expected facts (staging, 8 Dec):

- KGTEST-Alpha has 0 breaches and no live integration, so `g2-breach` and `l2-list` expect the
  "none" or "not set up" outcome.
- Before relying on `g2-breach-role`, confirm that `alpha-stress-12` lacks `breach.view`. Check its
  role on staging through the app (read-only). If it holds `breach.view`, give it `must: [NONE]`.

Steps:

- [ ] **Step 1:** Append the entries. Run `node --check intel.mjs`. Expected: no output.
- [ ] **Step 2 (only after Task 13 and the user's go-ahead on D4):** Run
  `node intel.mjs --set=new --only=k2-ransom,k2-backup,k2-dmarc,k2-ad,k2-k8s,k2-zt,k2-log4j,k2-accept,g2-ident,g2-breach,g2-breach-role,l2-list`.
  Record PASS/FAIL per id and the average time. A KB FAIL usually means a regex is too strict for
  the page's wording. Adjust the regex in the scratch file only, never the product.
- [ ] No commit: the file is in the scratchpad.
