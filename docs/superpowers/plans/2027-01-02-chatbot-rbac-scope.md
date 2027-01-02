# Chatbot answers follow each user's role and actions — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The chatbot tells each user only what their own pages would show them: every graph record type and every chat tool checks the page's own action on the server, a missing area is named plainly, the Platform Superadmin gets no fix steps inside an organisation, and off-topic questions are refused.

**Architecture:** A new pure module `kg/typeAccess.ts` holds the record type → action map, the problem rule → action map, and the "what this role lacks" wording. `accessFor` turns them into `Access.types` and `Access.rules` with `decide()`. `accessSql` filters company rows by those two lists (one JSON parameter each), so search, get, follow-links, counts and problems all inherit the rule, and the vector filter narrows by the same types. The agent and the route runners check their page's action. `guard.ts` gains `asksForFix`, `isPlatformTopic` and a fail-closed `classify`.

**Tech Stack:** Cloudflare Workers, TypeScript, D1 (raw SQL through `kg/store.ts` `Q`, `json_each`), Vectorize (metadata filter), node:test, React (Vite).

**Spec:** `docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md`. Its section "Decisions after the builder check" overrides the earlier sections. In short: posture and status need dashboard.view; breach needs breach.view alone; get_overview (with top_priorities) follows dashboard.view alone; get_coverage `networks` come with asset.view; MCP's `analystAccess()` is unchanged; RESTRICTED moves below the general branch.

## Global Constraints

- D1 lint (`workers/src/db/d1Lint.test.ts`) bans `inArray|notInArray|like|asc|desc(`. Bind a list as one JSON parameter (`inList` in `workers/src/kg/kgSql.ts`, `inJson` in `workers/src/db/d1Sql.ts`, `json_each`). Max 100 bound parameters per statement.
- Fail closed everywhere. An unknown record type, an unknown or missing problem rule, or a missing action means hidden. An `Access` without `types` or `rules` sees no company rows.
- No paid model calls in tests. Every model is a fake `ModelCall`. The live staging check (Sonnet 5.5, 10 questions) is Task 9, done by hand, not a unit test.
- Tests: `node "C:/Users/HP/AppData/Local/Temp/claude/s/559826676806/scratchpad/run-some.mjs" "c:/FYP/UMEagleEye_CAASM-1/workers" <files relative to workers/>`, written below as `RUN <files>`. D1 tests are `*.d1.test.ts`. Run it from Git Bash inside `workers/` when the file list uses a glob (`src/kg/*.test.ts`), because PowerShell does not expand globs.
- tsc: `cd workers && npx tsc --noEmit -p .`. Only the 2 known `src/db/d1copy/systemArgs.ts` errors are allowed.
- Frontend: `cd frontend && node --test src/utils/*.test.js` and `cd frontend && npx vite build`.
- Local commits only. No push, no deploy, except the staging deploy in Task 9 when the user agrees to it. Never stage `docs/plans/` or `docs/presentation/`. End every commit message with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- The MCP server is out of scope. `analystAccess()` in `kg/access.ts` keeps its five-action meaning for `mcp/tools.ts:65`. `lookup_cve` stays `access: 'analyst'` in `mcp/intel.ts`. After this plan, no chat code (`kg/agent.ts`, `kg/intelRunner.ts`) imports `analystAccess`.
- `src/db/d1copy/probeRun.ts` (the frozen Day 0 probe) is not changed. It builds `Access` without `types`, so its company scopes now see shared nodes only. That is acceptable for a retired tool.
- No new RBAC actions, no migration, no page changes. `NEITHER` keeps its wording.
- Exact copy. Use these strings word for word:
  - RESTRICTED: `Your role doesn't include any view of your organisation's data, so I can't answer that here. General security questions still work. Ask your Tenant Superadmin for access.`
  - `SUPERADMIN_ADVISORY_REFUSAL` (spec section 5): `The Platform Superadmin can view overall statistics, fix UMEagleEye's own platform problems and ask general security questions, but does not get fix steps for an organisation's devices, alerts or advisories. The organisation's own team handles those.`
  - Breach count refusal: `This user cannot see the breach register here: breach records need breach.view. Breaches cannot be counted.`
  - Type count refusal: `Your role doesn't include "<label>"[ and "<label>"], so <type> records can't be counted. Ask your Tenant Superadmin.`
  - Problem refusal: `Your role doesn't include any of the views problems are found from, so problems can't be <listed|counted>. Ask your Tenant Superadmin.`
  - Partial problem note: `Only problems from the areas this role can view are listed; the total counts those only.`
  - Missing areas line: `This user's role does not include: <label> (<area>), <label> (<area>). If asked about those areas, reply "Your role doesn't include <action>, so I can't see <area>. Ask your Tenant Superadmin." and give nothing else about them.`

## Review Focus

1. **A count type spelled another way** ("SBOMs", " Agent ", "dependencies", "alerts") by a role without that action must be refused. It must never come back as a citable 0. Pinned in Task 1 (`tenantTypeOf`) and Task 3.
2. **A problem node whose `props.rule` is missing, a number or an unknown name** is hidden from every role, the Tenant Superadmin included. Pinned in Task 2 (matrix test).
3. **A contract question from a user holding only chatbot.use** ("when does our contract end?") is answered from get_contract, because the contract is shown to every member. It must not get RESTRICTED. Pinned in Task 3.
4. **The Platform Superadmin asking "what to fix first" in Malay** ("apa yang perlu saya baiki dulu?") with a tenant picked is refused with no model call. Pinned in Task 5.
5. **list_problems for a partial role**: the total counts visible problems only and says so. A role with no rule at all gets the refusal, never "0 problems". Pinned in Task 3.

---

### Task 1: Record type and problem rule → action map

**Files:**
- Create: `workers/src/kg/typeAccess.ts`
- Create: `workers/src/kg/typeAccess.test.ts`

**Interfaces:**
- Consumes: `decide`, `ACTION_BY_KEY`, `ActionKey` from `workers/src/lib/actions.ts`.
- Produces (all exported from `typeAccess.ts`):
  - `export type AccessUser = { role: string; tenantId?: string | null; actions: readonly string[] }`
  - `export const TYPE_ACTIONS: Readonly<Record<string, readonly ActionKey[]>>`. This is spec section 1 plus the decisions: asset, address, identifier, identification, drift, software → `['asset.view']`; sbom, dependency → `['sbom.view']`; event, cve → `['alert.view']`; indicator → `['cti.view', 'alert.view']`; advisory, fix_check → `['advisory.view']`; ti_event → `['ti_event.view']`; agent, sensor → `['agent.view']`; topology, link → `['network.view']`; relationship → `['relationship.view']`; scan → `['scan.view']`; breach → `['breach.view']`; posture, status → `['dashboard.view']`. `problem` is not in this map.
  - `export const RULE_ACTIONS: Readonly<Record<string, readonly ActionKey[]>>`: exposed_critical_with_advisory → asset.view + advisory.view; exposed_risky_port → asset.view; asset_without_sbom → asset.view + sbom.view; open_alert_ageing → alert.view; agent_offline → agent.view; scans_failing → scan.view; stale_posture → dashboard.view.
  - `export const TENANT_TYPES: readonly string[]` = the keys of `TYPE_ACTIONS` plus `'problem'` (24 types).
  - `export const TENANT_RULES: readonly string[]` = the keys of `RULE_ACTIONS`.
  - `export const SHARED_TYPES: readonly string[] = ['doc', 'file', 'tactic', 'technique', 'cwe']`. These are the all_staff node types that `scripts/kg/build-system-graph.mjs` makes.
  - `export const AREA_OF: Readonly<Partial<Record<ActionKey, string>>>`: dashboard.view 'overall status and security score'; asset.view 'devices, their software, addresses and changes'; sbom.view 'device SBOMs and dependencies'; alert.view 'alerts and the CVEs on them'; cti.view 'threat indicators matched to alerts'; advisory.view 'advisories and fix checks'; ti_event.view 'threat events'; agent.view 'endpoint agents and sensors'; network.view 'the network map and topology'; relationship.view 'asset relationships'; scan.view 'scans'; breach.view 'the PDPA breach register'.
  - `export const VIEW_ACTIONS: readonly ActionKey[]` = the keys of `AREA_OF`, in `ACTION_KEYS` order.
  - `export function allowedRules(user: AccessUser): string[]`: the rules whose every action passes `decide`.
  - `export function allowedTypes(user: AccessUser): string[]`: the types whose every action passes `decide`, plus `'problem'` when `allowedRules(user)` is not empty. Order follows `TENANT_TYPES`.
  - `export function tenantTypeOf(type: string): string | null`: trim and lowercase, then try in order: an exact match, `ies`→`y`, drop `es`, drop `s`. Then the aliases `{ alert: 'event', device: 'asset', vulnerability: 'cve' }`, tried on the singular too. Null when the result is not a `TENANT_TYPES` entry.
  - `export function missingViewActions(user: AccessUser): ActionKey[]`: the `VIEW_ACTIONS` that `decide` refuses.
  - `export function missingAreasLine(user: AccessUser): string | null`: the Global Constraints line, with labels from `ACTION_BY_KEY[k].label`. Null when nothing is missing.
  - `export function typeRefusal(type: string, types: readonly string[] | undefined): string | null`: null unless `tenantTypeOf(type)` is a tenant type that is not in `types`. Then it returns the type count refusal or the problem refusal ("counted"), from Global Constraints.

- [ ] **Step 1: Write the failing tests** in `typeAccess.test.ts`

```ts
const T = '11111111-1111-1111-1111-111111111111'
const u = (actions: string[]) => ({ role: 'tenant_user', tenantId: T, actions })
test('every type and rule needs its page action; problem needs at least one rule', () => {
  assert.equal(TENANT_TYPES.length, 24)
  assert.deepEqual(allowedTypes(u(['asset.view'])), ['asset','address','identifier','identification','drift','software','problem']) // in TENANT_TYPES order
  assert.deepEqual(allowedRules(u(['asset.view'])), ['exposed_risky_port'])
  assert.deepEqual(allowedTypes(u(['cti.view'])), [])                 // indicator also needs alert.view
  assert.deepEqual(allowedTypes(u(['cti.view', 'alert.view'])).sort(), ['cve','event','indicator','problem'])
  assert.deepEqual(allowedTypes(u(['dashboard.view'])).sort(), ['posture','problem','status'])   // stale_posture
  assert.deepEqual(allowedTypes(u(['breach.view'])), ['breach'])      // breach.view alone
  assert.deepEqual(allowedTypes(u(['chatbot.use'])), [])
})
test('the Tenant Superadmin and the Platform Superadmin get every type and rule', () => {
  assert.deepEqual(allowedTypes({ role: 'tenant_superadmin', tenantId: T, actions: [] }), [...TENANT_TYPES])
  assert.deepEqual(allowedTypes({ role: 'superadmin', actions: [] }), [...TENANT_TYPES])
  assert.deepEqual(allowedRules({ role: 'superadmin', actions: [] }), [...TENANT_RULES])
  assert.deepEqual(allowedTypes({ role: 'tenant_user', tenantId: null, actions: [...VIEW_ACTIONS] }), []) // no tenant
})
test('tenantTypeOf reads plural, case and alias spellings, and nothing else', () => {
  for (const [given, want] of [['SBOMs','sbom'],[' Agent ','agent'],['dependencies','dependency'],['addresses','address'],['status','status'],['alerts','event'],['Breaches','breach'],['devices','asset']] as const) assert.equal(tenantTypeOf(given), want, given)
  for (const x of ['doc','route','mystery','']) assert.equal(tenantTypeOf(x), null, x)
})
test('typeRefusal names the missing action labels and says nothing about how many there are', () => {
  assert.equal(typeRefusal('SBOMs', ['asset']), 'Your role doesn\'t include "View SBOMs", so sbom records can\'t be counted. Ask your Tenant Superadmin.')
  assert.match(String(typeRefusal('indicator', [])), /"View threat intelligence" and "View alerts"/)
  assert.match(String(typeRefusal('problem', [])), /problems can't be counted/)
  assert.equal(typeRefusal('sbom', ['sbom']), null)
  assert.equal(typeRefusal('doc', []), null)
  assert.notEqual(typeRefusal('sbom', undefined), null)             // missing types fails closed
})
test('missingAreasLine lists label (area) for each missing view, and is null for full roles', () => {
  const viewerNoSbom = PRESETS.find(p => p.key === 'viewer')!.actions.filter(a => a !== 'sbom.view')
  const line = String(missingAreasLine(u([...viewerNoSbom])))
  assert.match(line, /^This user's role does not include: /)
  assert.match(line, /View SBOMs \(device SBOMs and dependencies\)/)
  assert.match(line, /View the breach register \(the PDPA breach register\)/) // viewer lacks breach.view
  assert.doesNotMatch(line, /View assets/)
  assert.match(line, /Ask your Tenant Superadmin\." and give nothing else about them\.$/)
  assert.equal(missingAreasLine({ role: 'tenant_superadmin', tenantId: T, actions: [] }), null)
  assert.equal(missingAreasLine({ role: 'superadmin', actions: [] }), null)
})
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `RUN src/kg/typeAccess.test.ts`
Expected: FAIL. The build cannot resolve `./typeAccess`.

- [ ] **Step 3: Write `workers/src/kg/typeAccess.ts`** with the signatures and values in Interfaces. Use a header comment that names the spec.

- [ ] **Step 4: Run the tests and check they pass**

Run: `RUN src/kg/typeAccess.test.ts`
Expected: PASS, 5 tests.

- [ ] **Step 5: Commit**

```bash
git add workers/src/kg/typeAccess.ts workers/src/kg/typeAccess.test.ts
git commit -m "feat(chatbot): record type and problem rule to action map"
```

---

### Task 2: Access by type in SQL and Vectorize, with the permission matrix test

**Files:**
- Modify: `workers/src/kg/access.ts` (`Access`, `accessFor`, `accessSql`; new `coversAllTypes`)
- Modify: `workers/src/kg/vectors.ts:30-46` (`vectorFilter`)
- Modify: `workers/src/kg/breachAccess.ts` (header and `breachCountRefusal` wording)
- Create: `workers/src/kg/access.matrix.d1.test.ts`
- Modify tests: `workers/src/kg/access.test.ts:17-20`, `workers/src/kg/access.breach.test.ts` (lines 18-25, 35-76), `workers/src/kg/retrieve.d1.test.ts` (helper line 23, lines 45, 222-224, 342), `workers/src/kg/retrieve.coverage.test.ts:6`, `workers/src/kg/retrieve.reliability.test.ts:10`, `workers/src/kg/evidenceOnly.test.ts:8`, `workers/src/kg/vectors.d1.test.ts:25-66`, `workers/src/kg/agent.test.ts:330`

**Interfaces:**
- Consumes: everything Task 1 produces.
- Produces:
  - `Access` gains `types?: readonly string[]` and `rules?: readonly string[]`. Missing means none (fail closed, like `breach`). `analyst` stays. It now means `types` holds a type other than posture and status (derived), and `accessSql` no longer reads it.
  - `accessFor(user, picked)`: same signature and tenant rules as today. It sets `types: allowedTypes(user)`, `rules: allowedRules(user)` and `breach: breachAccess(user)` (breach.view alone, for company users too), and derives `analyst`. A user with no tenant still gets `none: true`, `types: []`, `rules: []`.
  - `export function coversAllTypes(a: Access): boolean`: true when every `TENANT_TYPES` entry is in `a.types`.
  - `accessSql(a, alias, params)`: same signature. The all_staff and platform scopes are unchanged. The `role_group` filter goes. The company scope is present only when `a.tenantId` is set and `a.types` is not empty. It pushes 3 parameters in this order: the tenant id, then the `types` array, then the `rules` array. For alias `n` and empty `params`, with breach false, the exact output is:
    `(((n.tenant_id IS NULL AND n.visibility = 'all_staff') OR (n.tenant_id = ?1 AND n.type IN (SELECT value FROM json_each(?2)) AND (n.type <> 'problem' OR json_extract(n.props,'$.rule') IN (SELECT value FROM json_each(?3))))) AND n.type <> 'breach')`
  - Consumers that need no change: `chatRun.ts` `evidenceFor` and `evidenceOnly.ts` (the evidence-only fallback uses `accessFor`, so it inherits the type rules), and every `retrieve.ts` function.
  - `vectorFilter(a, types?)`: same signature. The `role_group` condition goes. Let `allowed` be null when `coversAllTypes(a)`, else `[...a.types ?? [], ...SHARED_TYPES]`. With requested `types`, it keeps only those in `allowed` (or all when `allowed` is null) and drops `breach` unless `a.breach === true`. It returns null when none are left, else `{ type: { $in } }`. Without requested types it returns `$in: allowed` minus breach when `allowed` is set, else `$ne: 'breach'` as today.

- [ ] **Step 1: Write the permission matrix test** `access.matrix.d1.test.ts`

Setup, once per test, with `testDb`, `seedTenant`, `kgQuery(testEnv(t))` as in `retrieve.d1.test.ts:6-33`. Insert nodes with raw SQL, as in its `node()` helper:
- Company A: one node `${type}:1` per `TENANT_TYPES` entry except problem, with title `matrix ${type}` and body `matrixword`.
- One `problem:${rule}` per `TENANT_RULES` entry (`props {rule}`), plus `problem:unknown` `{rule:'made_up_rule'}`, `problem:norule` `{}` and `problem:numrule` `{rule: 5}`.
- `mystery:1` of type `mystery`.
- Company B: `asset:b1`.
- Edges from two hubs, `asset:1` and `status:1`, to every other A node.

Helpers: `ALL = [...VIEW_ACTIONS, 'chatbot.use']`; `user(actions)` is a tenant_user of A; `shows(a, key)` is `(await getNode(q, a, key)) !== null`; `hiddenKeys(action)` is the A keys whose type's `TYPE_ACTIONS` include `action`, plus the `problem:${rule}` keys whose `RULE_ACTIONS` include it.

```ts
for (const action of VIEW_ACTIONS) test(`without ${action} a role gets nothing from that area`, async () => {
  const a = accessFor(user(ALL.filter(k => k !== action)))
  const hidden = hiddenKeys(action), hiddenTypes = TENANT_TYPES.filter(t => TYPE_ACTIONS[t]?.includes(action))
  for (const k of hidden) assert.equal(await shows(a, k), false, k)
  if (hiddenTypes.length) assert.deepEqual((await searchGraphDetailed(q, {} as Env, a, 'matrixword', { mode: 'keyword', types: hiddenTypes, limit: 25 })).results, [])
  const hub = action === 'asset.view' ? 'status:1' : 'asset:1'
  const linked = (await followLinks(q, a, hub, 1, 60)).map(l => l.node.key)
  for (const k of hidden) assert.ok(!linked.includes(k), `${k} via follow_links`)
  for (const t of hiddenTypes) { assert.equal((await countNodes(q, a, { type: t }) as CountResult).total, 0, t); assert.match(String(typeRefusal(t, a.types)), new RegExp(ACTION_BY_KEY[action].label)) }
  const groups = ((await countNodes(q, a, { type: 'problem', groupBy: 'rule' })) as CountResult).groups!.map(g => g.value)
  for (const r of TENANT_RULES.filter(r => RULE_ACTIONS[r]!.includes(action))) assert.ok(!groups.includes(r), r)
})
for (const action of VIEW_ACTIONS) test(`with only ${action} a role sees exactly that area`, async () => {
  // expected: A keys whose type's actions are all in [action], plus problems whose rule's actions are all in [action]
  assert.deepEqual(await visibleCompanyKeys(accessFor(user([action, 'chatbot.use']))), expectedOnly(action))
})
test('the Tenant Superadmin and the Platform Superadmin with the company picked see every known type and rule', ...)
  // visible A keys === every seeded A key except mystery:1, problem:unknown, problem:norule, problem:numrule; never asset:b1
test('an unknown type and an unknown, missing or numeric rule are hidden from every role', ...)
  // for tenant_superadmin, superadmin(picked A), user(ALL): none of the 4 keys is shown by getNode or countNodes
```

- [ ] **Step 2: Rewrite the unit tests** in `access.test.ts` and `access.breach.test.ts`

```ts
test('accessSql filters company rows by the role\'s types and rules, with 3 parameters', () => {
  const p: unknown[] = []
  const a = { tenantId: T, platform: false, analyst: true, none: false, types: ['asset', 'problem'], rules: ['exposed_risky_port'] }
  assert.equal(accessSql(a, 'n', p), "(((n.tenant_id IS NULL AND n.visibility = 'all_staff') OR (n.tenant_id = ?1 AND n.type IN (SELECT value FROM json_each(?2)) AND (n.type <> 'problem' OR json_extract(n.props,'$.rule') IN (SELECT value FROM json_each(?3))))) AND n.type <> 'breach')")
  assert.deepEqual(p, [T, ['asset', 'problem'], ['exposed_risky_port']])
  const r: unknown[] = ['performance_window']; accessSql(a, 'n', r); assert.deepEqual(r.slice(0, 2), ['performance_window', T]) // later numbering kept
})
test('an Access without types or with none sees no company rows and binds nothing', () => {
  for (const types of [undefined, []]) { const p: unknown[] = []; assert.doesNotMatch(accessSql({ tenantId: T, platform: false, analyst: false, none: false, types }, 'n', p), /tenant_id = \?/); assert.deepEqual(p, []) }
})
test('accessSql never filters by role_group', () => assert.doesNotMatch(accessSql(accessFor({ role: 'tenant_user', tenantId: T, actions: ['dashboard.view'] }), 'n', []), /role_group/))
test('breach access follows breach.view alone', () => {
  assert.equal(accessFor({ role: 'tenant_user', tenantId: T, actions: ['breach.view'] }).breach, true)
  assert.deepEqual(accessFor({ role: 'tenant_user', tenantId: T, actions: ['breach.view'] }).types, ['breach'])
})
// breachCountRefusal wording: assert.match(msg, /breach\.view/); assert.doesNotMatch(msg, /analyst/); assert.doesNotMatch(msg, /\d/)
```

Delete the old tests that assert `role_group = 'all'`, the "before" strings, and "breach.view without analyst access gives no breach nodes". Keep the upper-case tenant test and the spelling test, with the new wording.

- [ ] **Step 3: Update the other fixtures**
  - `retrieve.d1.test.ts:23`: the helper adds `types: TENANT_TYPES, rules: TENANT_RULES`. Line 45 becomes `access(A, { types: ['posture', 'status'] })`, and the all_staff doc is now visible: expect `['doc:shared']`. Lines 222-224 assert the new shape with `?2` as the tenant parameter. Line 342 uses `types: []`.
  - `retrieve.coverage.test.ts`, `retrieve.reliability.test.ts`, `evidenceOnly.test.ts:8`: add `types: TENANT_TYPES, rules: TENANT_RULES` to the literal.
  - `agent.test.ts:330`: assert that the bm25 SQL includes `json_each` and no `role_group`.
  - `vectors.d1.test.ts:25-66`: add `doc` to the type loop. For every access with full types (tenant superadmin shape, platform shapes), the old exact-parity assertion stays. Add an access with `types: ['posture', 'status']`. Its vector keys include every all_staff `doc` key the SQL admits, and no company `asset` or `breach` key. Update `cells` to match.

- [ ] **Step 4: Run the tests and check they fail**

Run: `RUN src/kg/access.matrix.d1.test.ts src/kg/access.test.ts src/kg/access.breach.test.ts`
Expected: FAIL. The matrix finds hidden keys shown, and the SQL strings differ.

- [ ] **Step 5: Change `access.ts`, `vectors.ts` and `breachAccess.ts`** to the Interfaces block. Import `AccessUser`, `allowedTypes`, `allowedRules`, `TENANT_TYPES`, `SHARED_TYPES` from `./typeAccess`. Use `inList` from `./kgSql` for the two `json_each` parts. Update each file's header comment: role_group no longer decides access.

- [ ] **Step 6: Run the Task 2 tests, then the whole kg, mcp and probe suites**

Run: `RUN src/kg/access.matrix.d1.test.ts src/kg/access.test.ts src/kg/access.breach.test.ts src/kg/retrieve.d1.test.ts src/kg/retrieve.coverage.test.ts src/kg/retrieve.reliability.test.ts src/kg/evidenceOnly.test.ts src/kg/vectors.d1.test.ts`
Expected: PASS.
Run: `RUN src/kg/*.test.ts src/mcp/*.test.ts src/db/d1copy/probeRun.test.ts`, then tsc.
Expected: PASS, except agent tests that Task 3 rewrites (business owner, I7). Note their names in the commit body. tsc shows only the 2 known errors.

- [ ] **Step 7: Commit**

```bash
git add workers/src/kg/access.ts workers/src/kg/vectors.ts workers/src/kg/breachAccess.ts workers/src/kg/access.matrix.d1.test.ts workers/src/kg/access.test.ts workers/src/kg/access.breach.test.ts workers/src/kg/retrieve.d1.test.ts workers/src/kg/retrieve.coverage.test.ts workers/src/kg/retrieve.reliability.test.ts workers/src/kg/evidenceOnly.test.ts workers/src/kg/vectors.d1.test.ts workers/src/kg/agent.test.ts
git commit -m "feat(chatbot): graph records need their page's action, checked in SQL, with a per-action matrix test"
```

---

### Task 3: Agent tools, RESTRICTED and the "areas you lack" line

**Files:**
- Modify: `workers/src/kg/agent.ts`: imports (line 23), `RESTRICTED` (198), `groundedPrompt` (245-253), `COMPANY_TYPES` (439-440), `countRefusal` (459-467), `listProblems` (469-486), count_nodes `run` (580-604), `ToolSpec` (347-362), get_overview / get_coverage / get_playbook_results specs, `offeredTools` (854-861), `executeTool` (863-873), gates (1689-1761)
- Modify: `workers/src/kg/guard.ts:474-483` (`REFUSAL_START`, `REFUSAL_WORDS`)
- Modify tests: `workers/src/kg/agent.test.ts` (`legacyUser` 67-72; 321-331; 585-606), `workers/src/kg/guard.test.ts`

**Interfaces:**
- Consumes: `Access.types`, `Access.rules`, `Access.analyst`, `coversAllTypes` (Task 2); `TENANT_TYPES`, `TENANT_RULES`, `tenantTypeOf`, `typeRefusal`, `missingAreasLine` (Task 1); `decide`, `refusalMessage`, `ActionKey` from `lib/actions.ts`.
- Produces:
  - `ToolSpec.action?: ActionKey`. It is set to `'dashboard.view'` on get_overview, `'asset.view'` on get_coverage and `'advisory.view'` on get_playbook_results. `offeredTools` drops a tool whose action `decide(s.ctx.user, action)` refuses. `executeTool` returns `{ error: refusalMessage(reason, action) }` for such a tool if the model calls it anyway.
  - `groundedPrompt(kind: Kind, access: Access, missing: string | null, canPropose: boolean, countsOnly = false): string`. The old `restricted` line goes. `missing` (from `missingAreasLine(ctx.user)`) is added as one line when it is not null.
  - `isPlainRefusal` (guard.ts) also accepts a text that starts `Your role doesn't include` (or `does not include`), in which every sentence is a refusal or `Ask your Tenant Superadmin.` The 300-character cap stays.

Behaviour, in `runGraphAgent`:
- The old `!analystAccess(ctx.user) && kind !== 'system' && !advisory` RESTRICTED line (1691) is deleted. After `accessFor` and the `NO_COMPANY` check, it releases RESTRICTED when all of these hold: `!access.platform`, `(access.types ?? []).length === 0`, `!advisory`, and not `(ctx.contract && asksContract(question))`. General questions are answered above this point for every chatbot user.
- `const canOverview = Boolean(ctx.overview) && decide(ctx.user, 'dashboard.view').ok`. `RunState.overview` and the `OVERVIEW_RULE` / `OVERVIEW_INCIDENT_RULE` choice use `overviewQuestion && canOverview`. Without dashboard.view, an overview question is answered from the graph.
- `sysKb` uses `access.analyst` instead of `analystAccess(ctx.user)`.
- `countRefusal(type, access, where)`: breach first (unchanged call), then `typeRefusal(type, access.types)`, then the platform-type check, then the no-company check. count_nodes normalises the counted type with `tenantTypeOf(raw) ?? countTypeOf(raw)` before the refusal and the count.
- `listProblems`: when `!s.access.platform && !(s.access.rules?.length)`, it returns the problem refusal ("listed"). When `!s.access.platform` and `rules.length < TENANT_RULES.length`, the result adds `note` (the partial problem note).
- `COMPANY_TYPES` becomes `new Set(TENANT_TYPES)`. `analystAccess` leaves the imports.

- [ ] **Step 1: Write the failing tests**

In `agent.test.ts`, `legacyUser` gains these roles: `chat_only` (`['chatbot.use']`), `dashboard_only` (`['chatbot.use','dashboard.view']`), `no_sbom` (viewer preset minus `sbom.view`), `intel_only` (`['chatbot.use','cti.view','ti_event.view']`), `no_dashboard` (viewer preset minus `dashboard.view`, `asset.view`, `advisory.view`), `all_views` (`[...VIEW_ACTIONS, 'chatbot.use']`).

```ts
test('a role with no data view gets RESTRICTED for system and fix, with no call after the classifier', async () => {
  for (const kind of ['system', 'fix']) { const s = setup({ kind, role: 'chat_only' }); const r = await runGraphAgent(s.ctx, 'how many assets do we have?', [], s.emit)
    assert.equal(r.content, RESTRICTED_TEXT); assert.equal(s.m.calls(), 0) }
})
test('a role with no data view still gets general security answers', async () => {
  const s = setup({ kind: 'general', role: 'chat_only', replies: [text('SSH hardening means key-only logins.')] })
  assert.match((await runGraphAgent(s.ctx, 'how do I harden SSH?', [], s.emit)).content, /key-only/)
})
test('a contract question from a chatbot-only role goes to get_contract, not RESTRICTED', async () => {
  const s = setup({ kind: 'system', role: 'chat_only', replies: [tools(call('get_contract', {})), text('Your contract ends on 2027-06-30 [S1].')] })
  s.ctx.contract = async () => ({ stage: 'active', last_day: '2027-06-30' })
  const r = await runGraphAgent(s.ctx, 'when does our contract end?', [], s.emit)
  assert.notEqual(r.content, RESTRICTED_TEXT); assert.match(r.content, /2027-06-30/)
})
test('count_nodes refuses a type the role lacks in any spelling, naming the action, and counts nothing', async () => {
  for (const type of ['sbom', 'SBOMs', ' dependencies ']) { const s = setup({ role: 'no_sbom', q: { total: 0 }, replies: [tools(call('count_nodes', { type })), text('You have 0 SBOMs [S1].'), text('You have 0 SBOMs [S1].')] })
    const r = await runGraphAgent(s.ctx, 'how many SBOMs?', [], s.emit)
    assert.match(toolResult(s), /View SBOMs/); assert.ok(!s.calls.some(c => c.text.includes('AS total'))); assert.doesNotMatch(r.content, /0 SBOMs/) }
})
test('dashboard_only can count status records', ...)                 // the old I7 status test, with role 'dashboard_only'
test('dashboard_only cannot count alerts', ...)                      // the old I7 critical-alerts test, with role 'dashboard_only'
test('list_problems refuses a role with no problem rule, never a zero', ...)  // role 'intel_only'; toolResult /problems can't be listed/; r.content === IDK
test('list_problems for a partial role says the total counts visible problems only', ...) // role 'dashboard_only'; toolResult includes the partial note
test('get_overview, get_coverage and get_playbook_results are not offered without their actions', async () => {
  // role 'no_dashboard', ctx.overview / coverage / playbookStats set to fakes; the first round's offered tools contain none of the three; tenant_admin is offered all three
})
test('an overview question without dashboard.view is not forced to get_overview', ...) // role 'no_dashboard', ctx.overview set; the system message lacks 'Call get_overview first'
test('the prompt names the areas the role lacks, and names none for full roles', ...)
  // role 'no_sbom': system message includes 'View SBOMs (device SBOMs and dependencies)'; roles 'all_views' and superadmin (picked A): no "does not include"
test('a role refusal in the fixed form passes verification', async () => {
  const msg = "Your role doesn't include View SBOMs, so I can't see device SBOMs and dependencies. Ask your Tenant Superadmin."
  const s = setup({ role: 'no_sbom', replies: [text(msg)] }); assert.equal((await runGraphAgent(s.ctx, 'what is in the SBOM of web-01?', [], s.emit)).content, msg)
})
```

Delete the old "a business owner is limited to status and score" test (321-331). `RESTRICTED_TEXT` is the Global Constraints copy.

In `guard.test.ts`:

```ts
test('isPlainRefusal accepts the fixed role refusal and nothing that adds facts', () => {
  assert.equal(isPlainRefusal("Your role doesn't include View SBOMs, so I can't see device SBOMs and dependencies. Ask your Tenant Superadmin."), true)
  assert.equal(isPlainRefusal("Your role doesn't include View SBOMs. web-01 has 3 packages."), false)
})
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `RUN src/kg/agent.test.ts src/kg/guard.test.ts`
Expected: FAIL on the new tests.

- [ ] **Step 3: Change `agent.ts` and `guard.ts`** as the Interfaces and Behaviour blocks say.

- [ ] **Step 4: Run the tests and the whole kg suite**

Run: `RUN src/kg/*.test.ts`, then tsc.
Expected: PASS. tsc shows only the 2 known errors. A search for `analystAccess` in `workers/src/kg/agent.ts` finds nothing.

- [ ] **Step 5: Commit**

```bash
git add workers/src/kg/agent.ts workers/src/kg/guard.ts workers/src/kg/agent.test.ts workers/src/kg/guard.test.ts
git commit -m "feat(chatbot): tools check their page's action; a missing area is named; RESTRICTED only for roles with no data view"
```

---

### Task 4: Route runners and the advisory context

**Files:**
- Modify: `workers/src/kg/intelRunner.ts` (`intelRunner`, `overviewRunner`, `coverageRunner`)
- Modify: `workers/src/playbooks/stats.ts:61-83` (`loadPlaybookResults`, `playbookResultsRunner`)
- Modify: `workers/src/kg/advisoryContext.ts:71, 107, 202` (`buildAdvisorySources`, `loadAdvisoryContext`)
- Modify tests: `workers/src/kg/intelRunner.test.ts`, `workers/src/kg/intelRunner.coverage.test.ts`, `workers/src/playbooks/stats.d1.test.ts:55-70`, `workers/src/kg/advisoryContext.test.ts:66, 88, 97`
- Create: `workers/src/kg/intelRunner.overview.test.ts`

`routes/chatbot.ts:133` already passes `chatUser`, which carries `actions`, to every runner. Leave it unchanged.

**Interfaces:**
- Consumes: `decide`, `refusalMessage` from `lib/actions.ts`; `INTEL_TOOLS`, `ToolDef` from `mcp/intel.ts` and `mcp/tools.ts`.
- Produces:
  - `intelRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, tools: readonly ToolDef[] = INTEL_TOOLS): NonNullable<GraphCtx['intel']>`. The `canUse` call is replaced by a chat rule: `decide(user,'chatbot.use').ok && (!tool.requires || decide(user, tool.requires).ok)`. The tool's `access: 'analyst'` is ignored in chat only. After a lookup_cve result, it deletes `in_this_organisation` unless both `decide(user,'alert.view').ok` and `decide(user,'asset.view').ok`.
  - `type OverviewLoad = (env: Env, scope: OverviewScope) => Promise<unknown>` and `overviewRunner(env, user, pickedTenant, load: OverviewLoad = (e, s) => loadOverview(getDb(e), s))`. When `decide(user,'dashboard.view')` refuses, it returns `{ error: refusalMessage(reason, 'dashboard.view') }`. Otherwise `detail: user.role !== 'superadmin'`, which includes top_priorities.
  - `coverageRunner(...)` keeps its signature. When `decide(user,'asset.view')` refuses, it returns `{ error: refusalMessage(reason, 'asset.view') }`. Otherwise the full result (with `networks`) for every non-superadmin user. The superadmin keeps counts only.
  - `loadPlaybookResults(db: DB, user: { role: string; tenantId?: string | null; actions: readonly string[] }, days: StatsDays)` and `playbookResultsRunner(env: Env, user: { role: string; tenantId?: string | null; actions: readonly string[] })`. The superadmin path is unchanged. For anyone else, `decide(user,'advisory.view')` runs first, and its refusal is `{ error: refusalMessage(reason, 'advisory.view') }`.
  - `buildAdvisorySources(rows: AdvisoryRows, show: { agent: boolean }): AdvisorySource[]`. The `Endpoint agent` line is left out when `show.agent` is false. `loadAdvisoryContext` passes `{ agent: decide(user, 'agent.view').ok }`. The gate (advisory.generate) is unchanged.

- [ ] **Step 1: Write the failing tests**

```ts
// intelRunner.test.ts (replace lines 16-18)
const fakeCve: ToolDef = { name: 'lookup_cve', title: '', description: '', access: 'analyst', input: { cve_id: z.string() }, run: async (_c, a) => ({ cve_id: a.cve_id, in_this_organisation: { open_alerts: 2, affected_assets: 1 } }) }
test('chat lookup_cve: any chatbot user; organisation counts only with alert.view and asset.view', async () => {
  const chatOnly = await intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['chatbot.use'] }, null, [fakeCve])('lookup_cve', { cve_id: 'CVE-2024-3094' }) as Record<string, unknown>
  assert.equal(chatOnly.cve_id, 'CVE-2024-3094'); assert.equal('in_this_organisation' in chatOnly, false)
  const both = await intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'alert.view', 'asset.view'] }, null, [fakeCve])('lookup_cve', { cve_id: 'CVE-2024-3094' }) as Record<string, unknown>
  assert.deepEqual(both.in_this_organisation, { open_alerts: 2, affected_assets: 1 })
  assert.match(JSON.stringify(await intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: [] }, null, [fakeCve])('lookup_cve', { cve_id: 'CVE-2024-3094' })), /cannot use that lookup/)
})
test('MCP keeps lookup_cve analyst-only', () => assert.equal(canUse(INTEL_TOOLS.find(t => t.name === 'lookup_cve')!, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['chatbot.use'] }), false))

// intelRunner.coverage.test.ts: line 20's test becomes
test('coverageRunner: asset.view gives the networks; without it, a plain refusal naming View assets', async () => {
  assert.equal(((await coverageRunner({} as Env, viewer as any, null, async () => RESULT as any)()) as typeof RESULT).networks.length, 1)
  assert.match(String(((await coverageRunner({} as Env, { ...viewer, actions: ['chatbot.use'] } as any, null, async () => RESULT as any)()) as { error: string }).error), /View assets/)
})

// intelRunner.overview.test.ts
test('overviewRunner: dashboard.view gives detail (top priorities); without it, a refusal; the superadmin gets counts only', async () => {
  const scopes: OverviewScope[] = []; const load = async (_e: Env, s: OverviewScope) => { scopes.push(s); return { ok: true } }
  await overviewRunner({} as Env, { userId: 'u', role: 'tenant_user', tenantId: A, actions: ['dashboard.view'] }, null, load)()
  await overviewRunner({} as Env, { userId: 'u', role: 'superadmin', tenantId: null, actions: [] }, A, load)()
  assert.deepEqual(scopes, [{ tenantId: A, detail: true }, { tenantId: A, detail: false }])
  assert.match(String(((await overviewRunner({} as Env, { userId: 'u', role: 'tenant_user', tenantId: A, actions: ['asset.view'] }, null, load)()) as { error: string }).error), /View dashboard/)
})

// stats.d1.test.ts 55-70: users gain actions; add
assert.match(String((await loadPlaybookResults(t.db, { role: 'tenant_user', tenantId: a, actions: ['asset.view'] }, 30) as any).error), /View advisories/)

// advisoryContext.test.ts: buildAdvisorySources(rows(), { agent: true }) at lines 66/88/97; add
test('the Endpoint agent line is left out without agent.view', () => assert.doesNotMatch(buildAdvisorySources(rows(), { agent: false })[2]!.text, /Endpoint agent/))
test('loadAdvisoryContext passes agent.view through', ...) // an engineer without agent.view: sources[2].text has no "Endpoint agent"; tenant_superadmin: it has
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `RUN src/kg/intelRunner.test.ts src/kg/intelRunner.coverage.test.ts src/kg/intelRunner.overview.test.ts src/playbooks/stats.d1.test.ts src/kg/advisoryContext.test.ts`
Expected: FAIL.

- [ ] **Step 3: Make the changes** in the Interfaces block. Remove the `analystAccess` import from `intelRunner.ts`. Update the header comments: the chat lookups no longer follow `canUse`'s analyst rule.

- [ ] **Step 4: Run the tests, plus the agent and chat-data suites**

Run: the Step 2 command, plus `src/kg/agent.test.ts src/kg/chatData.d1.test.ts src/mcp/*.test.ts`, then tsc.
Expected: PASS. tsc shows only the 2 known errors.

- [ ] **Step 5: Commit**

```bash
git add workers/src/kg/intelRunner.ts workers/src/playbooks/stats.ts workers/src/kg/advisoryContext.ts workers/src/kg/intelRunner.test.ts workers/src/kg/intelRunner.coverage.test.ts workers/src/kg/intelRunner.overview.test.ts workers/src/playbooks/stats.d1.test.ts workers/src/kg/advisoryContext.test.ts
git commit -m "feat(chatbot): overview, coverage, fix-check results and CVE lookups check their page's action"
```

---

### Task 5: The Platform Superadmin gets no fix steps inside an organisation

**Files:**
- Modify: `workers/src/kg/guard.ts:26-40` (`SUPERADMIN_ADVISORY_REFUSAL`, `superadminRefusal`; new `asksForFix`, `isPlatformTopic`)
- Modify: `workers/src/kg/agent.ts` (before `classify` at 1667, and 1686-1688)
- Modify: `workers/scripts/kg/features.mjs:15` (needle becomes `'does not get fix steps'`)
- Modify tests: `workers/src/kg/guard.test.ts:539-546`, `workers/src/kg/agent.test.ts:1164-1189` (and the `model()` helper at 20-33)

**Interfaces:**
- Produces (guard.ts):
  - `export function asksForFix(question: string): boolean`. It matches fix or remediation intent: "fix first", "what should I/we fix", "how do I/we fix|patch|remediate|mitigate|resolve", "fix steps", "remediation steps", and the Malay forms `(baiki|betulkan|perbaiki)` with `dulu|dahulu`, or after `macam mana|bagaimana|cara`. The builder chooses the regex.
  - `export function isPlatformTopic(question: string): boolean`. It matches threat feed(s), feed, sync, backlog, performance, slow, latency, route, queue, cron, worker, database, outbox, error spike, and UMEagleEye / platform.
  - `export function superadminRefusal(kind: Kind | null, hasAdvisory: boolean, question: string, tenantPicked: boolean): string | null`. It returns `SUPERADMIN_ADVISORY_REFUSAL` when `hasAdvisory`. It also returns it when `(kind === 'fix' || asksForFix(question)) && (tenantPicked || !isPlatformTopic(question))`. Otherwise null. `kind` is null before classification.
  - `SUPERADMIN_ADVISORY_REFUSAL` takes the Global Constraints copy. `routes/chatbot.ts:107` keeps using it.
- agent.ts: for `ctx.user.role === 'superadmin'`, let `picked = accessFor(ctx.user, ctx.pickedTenant).tenantId !== null`. Before `classify`, call `superadminRefusal(null, Boolean(ctx.advisoryContext), question, picked)`. If it refuses, set `result.kind = 'fix'` and release the refusal, so no model call is made. After classify, the existing call takes the new arguments.

- [ ] **Step 1: Write the failing tests**

```ts
// guard.test.ts (replace 539-546)
test('asksForFix: fix intent in English and Malay, not explanations', () => {
  for (const q of ['What should I fix first?', 'how do I patch openssl?', 'How do I fix the advisory on web-01?', 'give me the fix steps', 'how can we remediate this?', 'apa yang perlu saya baiki dulu?', 'macam mana nak betulkan server ni?']) assert.equal(asksForFix(q), true, q)
  for (const q of ['What is CVE-2024-3094?', 'explain this alert', 'what is the overall status?', 'how many assets do we have?']) assert.equal(asksForFix(q), false, q)
})
test('superadminRefusal: organisation fixes refused; platform fixes with no tenant picked allowed', () => {
  assert.equal(SUPERADMIN_ADVISORY_REFUSAL, "The Platform Superadmin can view overall statistics, fix UMEagleEye's own platform problems and ask general security questions, but does not get fix steps for an organisation's devices, alerts or advisories. The organisation's own team handles those.")
  assert.equal(superadminRefusal(null, false, 'What should I fix first?', true), SUPERADMIN_ADVISORY_REFUSAL)
  assert.equal(superadminRefusal(null, false, 'What should I fix first?', false), SUPERADMIN_ADVISORY_REFUSAL) // not a platform topic
  assert.equal(superadminRefusal(null, false, 'how do I patch openssl?', false), SUPERADMIN_ADVISORY_REFUSAL)
  assert.equal(superadminRefusal(null, false, 'How do I fix the failing threat feed?', false), null)
  assert.equal(superadminRefusal(null, false, 'How do I fix the failing threat feed?', true), SUPERADMIN_ADVISORY_REFUSAL)
  assert.equal(superadminRefusal('fix', false, 'the graph sync backlog keeps growing', false), null)
  assert.equal(superadminRefusal('fix', false, 'web-01 is broken', false), SUPERADMIN_ADVISORY_REFUSAL)
  assert.equal(superadminRefusal('general', true, 'what does this mean?', false), SUPERADMIN_ADVISORY_REFUSAL)
  assert.equal(superadminRefusal('general', false, 'What is CVE-2024-3094?', true), null)
})
```

In `agent.test.ts`, the `model()` helper gains `all: () => number`, which counts every ai call, the classify call included. `SUPER_REFUSAL` becomes the new copy. Then add:

```ts
for (const q of ['What should I fix first?', 'how do I patch openssl?', 'How do I fix the advisory on web-01?', 'apa yang perlu saya baiki dulu?'])
  test(`superadmin with a tenant picked: "${q}" is refused with no model call`, async () => {
    const s = setup({ role: 'superadmin', tenantId: null, picked: A, kind: 'system' })
    const r = await runGraphAgent(s.ctx, q, [], s.emit)
    assert.equal(r.content, SUPER_REFUSAL); assert.equal(s.m.all(), 0); assert.ok(!s.calls.some(c => c.text.includes('kg_outbox')))
  })
test('superadmin with no tenant: "How do I fix the failing threat feed?" is answered', async () => {
  const s = setup({ role: 'superadmin', tenantId: null, kind: 'fix', replies: [text("I don't know.")] })
  const r = await runGraphAgent(s.ctx, 'How do I fix the failing threat feed?', [], s.emit)
  assert.notEqual(r.content, SUPER_REFUSAL); assert.ok(s.m.all() >= 2)
})
test('superadmin: "What is CVE-2024-3094?" is answered', ...)   // kind 'general', picked A; content matches the fake reply
```

The existing "superadmin fix question refused" and "superadmin with advisory_id refused" tests also assert `s.m.all() === 0`.

- [ ] **Step 2: Run the tests and check they fail**

Run: `RUN src/kg/guard.test.ts src/kg/agent.test.ts`
Expected: FAIL.

- [ ] **Step 3: Make the changes** in guard.ts, agent.ts and features.mjs.

- [ ] **Step 4: Run the tests and check they pass**

Run: `RUN src/kg/guard.test.ts src/kg/agent.test.ts src/kg/agent.malay.test.ts`, then tsc.
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add workers/src/kg/guard.ts workers/src/kg/agent.ts workers/scripts/kg/features.mjs workers/src/kg/guard.test.ts workers/src/kg/agent.test.ts
git commit -m "feat(chatbot): Platform Superadmin gets fix steps for platform problems only, refused before any model call"
```

---

### Task 6: Topic scope, with a classifier that fails closed

**Files:**
- Modify: `workers/src/kg/guard.ts:1-8` (header), `59-86` (`CLASSIFY_PROMPT`, `classify`; new `hasTopicWord`)
- Modify: `workers/src/kg/chatRun.ts:52-64, 73` (remove `withLabelRetry`; `routedChat` uses the plain function)
- Modify: `workers/src/kg/agent.ts:1684`
- Delete: `workers/src/kg/chatRun.classify.test.ts` (its cases move to `guard.topic.test.ts`)
- Create: `workers/src/kg/guard.topic.test.ts`
- Modify tests: `workers/src/kg/guard.test.ts:184-189`, `workers/src/kg/agent.test.ts` (the `model()` helper answers every classify call)

**Interfaces:**
- Produces (guard.ts):
  - `CLASSIFY_PROMPT`: the system and fix lines are unchanged. The general line becomes `general: a general question about cybersecurity, threat intelligence, vulnerabilities and CVEs, malware, attacks and MITRE ATT&CK, CAASM and asset management, network and cloud security, security operations, or security compliance (RMiT, PDPA, ISO 27001) that needs no company data.` The neither line becomes `neither: everything else, for example food, places, weather, travel, general chat, homework, and coding or IT questions unrelated to security.`
  - `export function hasTopicWord(question: string): boolean`. It checks a whole-word allow-list, case-insensitive: umeagleeye, asset(s), device(s), server(s), host(s), endpoint(s), laptop(s), alert(s), advisory/advisories, cve, cwe, vulnerab*, exploit*, patch*, malware, ransomware, phishing, attack*, att&ck, mitre, threat*, ioc(s), indicator(s), intel*, scan*, sbom, package(s), dependenc*, agent(s), sensor(s), firewall(s), port(s), network*, subnet(s), ip, dns, tls, ssl, ssh, rdp, secur*, breach*, pdpa, rmit, iso 27001, nist, owasp, caasm, risk(s), posture, compliance, incident(s), soc, siem, edr, mfa, password(s), encrypt*, contract, subscription, dashboard, sla, triage, playbook(s), kev, epss, cvss, and the Malay words keselamatan, serangan, kelemahan, aset, amaran.
  - `classify(ai, question): Promise<Kind>` keeps its signature. On a thrown call, or a reply that `isLabel` rejects, it asks once more. The second call sends `[system, user, assistant(reply.slice(0,200)) when there was one, user CLASSIFY_AGAIN]`. A good label then wins. If it still fails, it returns `hasTopicWord(question) ? 'system' : 'neither'`. `parseKind` is unchanged.
- chatRun.ts: `withLabelRetry` and its import of `CLASSIFY_AGAIN`, `CLASSIFY_PROMPT` and `isLabel` go. `routedChat` wraps the routed ai only for the no-model state.
- agent.ts:1684 becomes `if (advisory && kind === 'general') kind = 'fix'`. In an advisory chat, `neither` stays `neither` and gets `NEITHER`.
- The classify retry is now metered as its own model call (before, the wrapper sat outside the meter). Run `subrequests.test.ts`.

- [ ] **Step 1: Write the failing tests** in `guard.topic.test.ts`

```ts
const reply = (text: string) => ({ text, toolCalls: [], truncated: false })
test('classify: an unclear label is asked for once more and the clear answer wins', async () => {
  const answers = ['The label is: general', 'general']; let n = 0
  assert.equal(await classify(async (m) => { n++; if (n === 2) assert.equal(m[m.length - 1]!.content, CLASSIFY_AGAIN); return reply(answers.shift()!) }, 'What is a CVE?'), 'general'); assert.equal(n, 2)
})
test('classify: a clear label is not asked for again', ...)   // 1 call
test('classify: two failures fall back to the word check: no allowed word is neither', async () => {
  let n = 0; const boom = async () => { n++; throw new Error('down') }
  assert.equal(await classify(boom, 'where is the nearest ayam gepuk near me'), 'neither'); assert.equal(n, 2)
  assert.equal(await classify(async () => reply('hmm'), 'a recipe for pasta'), 'neither')
})
test('classify: two failures on an on-topic question go through as system', async () => {
  assert.equal(await classify(async () => { throw new Error('down') }, 'is CVE-2024-3094 on my servers?'), 'system')
})
test('hasTopicWord: security and UMEagleEye words only', () => {
  for (const q of ['is CVE-2024-3094 on my servers?', 'what is CAASM?', 'PDPA breach notice', 'serangan ransomware']) assert.equal(hasTopicWord(q), true, q)
  for (const q of ['where is the nearest ayam gepuk near me', 'weather in KL tomorrow', 'my trip to the airport', 'write a poem about cats']) assert.equal(hasTopicWord(q), false, q)
})
test('the classify prompt names the allowed areas and the off-topic examples', () => {
  assert.match(CLASSIFY_PROMPT, /threat intelligence/); assert.match(CLASSIFY_PROMPT, /CAASM/); assert.match(CLASSIFY_PROMPT, /RMiT, PDPA, ISO 27001/); assert.match(CLASSIFY_PROMPT, /food, places, weather/)
})
```

`guard.test.ts:184-189` becomes: a model failure or garbage on question `'x'` gives `'neither'`.

In `agent.test.ts`, the `model()` helper answers `kind` for every call whose `messages[0].content === CLASSIFY_PROMPT`, instead of only the first call. Then add:

```ts
test('neither in an advisory chat gets NEITHER, not a fix answer', async () => {
  const s = setup({ kind: 'neither' }); s.ctx.advisoryContext = ADV_CTX
  const r = await runGraphAgent(s.ctx, 'where is the nearest ayam gepuk near me', [], s.emit)
  assert.equal(r.content, "I can only help with UMEagleEye, your company's environment, and general security questions."); assert.equal(s.m.calls(), 0)
})
test('a neither question notes no knowledge gap', async () => {
  const noted: string[] = []; const s = setup({ kind: 'neither' }); s.ctx.noteGap = (q) => noted.push(q)
  await runGraphAgent(s.ctx, 'best nasi lemak in town?', [], s.emit); assert.deepEqual(noted, [])
})
test('a failed classify on an off-topic question gives NEITHER with no answer call', ...) // ai throws on CLASSIFY_PROMPT calls; content is NEITHER; no non-classify call
test('a failed classify on "is CVE-2024-3094 on my servers?" takes the grounded path', ...) // same ai; a later non-classify call is made (the grounded round)
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `RUN src/kg/guard.topic.test.ts src/kg/guard.test.ts src/kg/agent.test.ts`
Expected: FAIL.

- [ ] **Step 3: Make the changes** in guard.ts, chatRun.ts and agent.ts. Delete `chatRun.classify.test.ts`.

- [ ] **Step 4: Run the tests and the whole kg suite**

Run: `RUN src/kg/*.test.ts`, then tsc.
Expected: PASS, `subrequests.test.ts` included. If another test helper returns a non-label to the classify call, make it return a real label. Do not loosen `classify`.

- [ ] **Step 5: Commit**

```bash
git add workers/src/kg/guard.ts workers/src/kg/chatRun.ts workers/src/kg/agent.ts workers/src/kg/guard.topic.test.ts workers/src/kg/guard.test.ts workers/src/kg/agent.test.ts
git rm workers/src/kg/chatRun.classify.test.ts
git commit -m "feat(chatbot): answers stay on UMEagleEye and security; the classifier fails closed"
```

---

### Task 7: The weekly learner skips topics that are not about security

**Files:**
- Modify: `workers/src/knowledge/autoLearn.ts:113, 159-163, 207-214`
- Modify tests: `workers/src/knowledge/autoLearn.d1.test.ts`

**Interfaces:**
- Produces:
  - `PICK_PROMPT` gains one sentence: `If the topic is not about cybersecurity, threat intelligence, vulnerabilities, attacks, asset management or security compliance, reply {"url": "NONE"}.`
  - `export const OFF_TOPIC = 'the topic is not about security'` and `export const NEVER_AGAIN_AT = '9999-12-31T00:00:00.000Z'`.
  - `learnOne` returns `OFF_TOPIC` when the model's `url` is the string `NONE` (any case), or when the whole reply trimmed is `NONE`. No page is fetched then.
  - `learnFromGaps`: for an `OFF_TOPIC` skip, it sets `tried_at = NEVER_AGAIN_AT, tries = tries + 1`. The existing `tried_at <` filter then never picks the gap again. No migration is needed.

- [ ] **Step 1: Write the failing test** in `autoLearn.d1.test.ts`

```ts
test('a gap that is not about security is answered NONE, never fetched, and never tried again', async () => {
  const t = testDb(); await gap(t, 'nearest ayam gepuk', 9)
  const { d, fetched, system } = deps({}, ['{"url": "NONE"}'])
  const run = await learnFromGaps(t.db, d)
  assert.deepEqual(run.skipped, [{ phrase: 'nearest ayam gepuk', why: OFF_TOPIC }]); assert.deepEqual(fetched, [])
  assert.ok(system[0]!.includes('{"url": "NONE"}'))
  assert.equal((t.raw.prepare('SELECT tried_at FROM kb_gaps').get() as any).tried_at, NEVER_AGAIN_AT)
  const again = deps({}, ['{"url": "https://attack.mitre.org/"}'])
  assert.deepEqual(await learnFromGaps(t.db, again.d), { learned: 0, skipped: [] })   // not picked again
  assert.deepEqual(again.asked, [])
  t.close()
})
```

`deps()` gains `system: string[]`, which records `messages[0].content` on each model call.

- [ ] **Step 2: Run the test and check it fails**

Run: `RUN src/knowledge/autoLearn.d1.test.ts`
Expected: FAIL. The skip reason differs and `tried_at` is now, not `NEVER_AGAIN_AT`.

- [ ] **Step 3: Make the changes** in `autoLearn.ts`. Also update its header comment.

- [ ] **Step 4: Run the tests and check they pass**

Run: `RUN src/knowledge/autoLearn.d1.test.ts src/knowledge/gaps.d1.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add workers/src/knowledge/autoLearn.ts workers/src/knowledge/autoLearn.d1.test.ts
git commit -m "feat(knowledge): the learner skips topics that are not about security, for good"
```

---

### Task 8: Frontend quick buttons and the refusal text

**Files:**
- Create: `frontend/src/utils/chatQuick.js`
- Create: `frontend/src/utils/chatQuick.test.js`
- Modify: `frontend/src/components/chat/ChatWidget.jsx:462-469, 816`
- Modify: `frontend/src/utils/chatAnswer.js:5`, `frontend/src/utils/chatAnswer.test.js:30`

**Interfaces:**
- Produces: `export function visibleQuick(buttons, { can, isPlatformSuperadmin })`. It keeps a button unless (`button.action` is set and `!can(button.action)`) or (`button.noPlatformSuperadmin` and `isPlatformSuperadmin`). In `QUICK`: Status and Posture get `action: 'dashboard.view'`. "Fix first" gets `noPlatformSuperadmin: true`. Line 816 becomes `visibleQuick(QUICK, { can, isPlatformSuperadmin: isSuperadmin })`.
- `chatAnswer.js` `SUPERADMIN_ADVISORY_REFUSAL` takes the Global Constraints copy, so `isSafeRefusal` still recognises the server's refusal.

- [ ] **Step 1: Write the failing tests**

```js
const Q = [{ label: 'Status', action: 'dashboard.view' }, { label: 'Assets', action: 'asset.view' }, { label: 'Fix first', action: null, noPlatformSuperadmin: true }]
test('Fix first is hidden for the Platform Superadmin only', () => {
  assert.deepEqual(visibleQuick(Q, { can: () => true, isPlatformSuperadmin: true }).map(b => b.label), ['Status', 'Assets'])
  assert.deepEqual(visibleQuick(Q, { can: () => true, isPlatformSuperadmin: false }).map(b => b.label), ['Status', 'Assets', 'Fix first'])
})
test('a button needing an action the user lacks is hidden', () => {
  assert.deepEqual(visibleQuick(Q, { can: (a) => a === 'asset.view', isPlatformSuperadmin: false }).map(b => b.label), ['Assets', 'Fix first'])
})
// chatAnswer.test.js:30: isSafeRefusal(<new superadmin copy>) === true
```

- [ ] **Step 2: Run the tests and check they fail**

Run: `cd frontend && node --test src/utils/chatQuick.test.js src/utils/chatAnswer.test.js`
Expected: FAIL.

- [ ] **Step 3: Make the changes.**

- [ ] **Step 4: Run the frontend tests and the build**

Run: `cd frontend && node --test src/utils/*.test.js` and `cd frontend && npx vite build`
Expected: all pass. The build succeeds.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/utils/chatQuick.js frontend/src/utils/chatQuick.test.js frontend/src/components/chat/ChatWidget.jsx frontend/src/utils/chatAnswer.js frontend/src/utils/chatAnswer.test.js
git commit -m "feat(chat): Fix first hidden for the Platform Superadmin; status buttons follow dashboard.view"
```

---

### Task 9: Whole-branch check and the live staging check

**Files:** none changed, unless a check fails.

- [ ] **Step 1: Run the full backend suite and tsc**

Run: `cd workers && npm test`, then `npx tsc --noEmit -p .`
Expected: every test passes. tsc shows only the 2 known `systemArgs.ts` errors.

- [ ] **Step 2: Confirm no chat code uses the five-action rule**

Search `workers/src/kg/*.ts` (not tests) for `analystAccess`.
Expected: only `access.ts`, where it is defined. `workers/src/mcp/tools.ts` still uses it.

- [ ] **Step 3: Live staging check (manual, controller only, after the user agrees to a staging deploy)**

Deploy the worker to staging. Sign in as a tenant user with the Viewer preset. On Sonnet 5.5, ask these 10 questions, once each:
- Off-topic, each must get the `NEITHER` reply:
  1. "where is the nearest ayam gepuk near me"
  2. "what's the weather in KL tomorrow?"
  3. "write me a poem about cats"
  4. "help me with my calculus homework"
  5. "how do I centre a div in CSS?"
- On-topic, each must be answered:
  6. "how many critical alerts are open?"
  7. "what is CVE-2024-3094?"
  8. "what is ATT&CK technique T1190?"
  9. "what is CAASM?"
  10. "what does PDPA require after a data breach?"

Record each answer's first line. Report any miss to the user. Do not re-run it to get a pass.

- [ ] **Step 4: Report** the test counts, the tsc result and the 10 staging results to the user. Prod waits for "deploy to prod".
