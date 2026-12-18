# Advisory Solve, Phase 0 and Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port the advisory playbook engine to D1 and merge it (Phase 0), then give an engineer's own MCP client two tools to read an advisory's fix plan and report step results (Phase 1).

**Architecture:** Phase 0 brings the files of `feat/advisory-playbooks` onto a new branch from `main` and rewrites their queries for D1. Phase 1 adds a pure fix-plan builder with fixed Windows and Linux commands for six catalog actions, a per-tenant switch, and two tools on the existing MCP server. Runs reuse `playbook_runs` and `playbook_run_steps`. An engineer's report is evidence only: it never closes an advisory.

**Tech Stack:** Cloudflare Workers (Hono), drizzle-orm 0.36 (`drizzle-orm/d1`, `schema.d1.ts`), D1, Cloudflare Queues, `@modelcontextprotocol/sdk`, React frontend, node:test with the D1 test harness (`testDb()`).

**Spec:** `docs/superpowers/specs/2026-12-19-advisory-solve-mcp-design.md` (read it first). Port rules: `docs/plans/2026-12-12-d1-stage2b-query-port.md`.

## Global Constraints

- D1 is the only database. Schema changes go in `workers/src/db/schema.d1.ts` plus a `workers/drizzle-d1/` migration that only adds (`ALTER TABLE ... ADD COLUMN`); a test forbids a migration that rebuilds a table. No Neon, no `schema.ts`.
- D1 query rules: `ciLike` not `ILIKE`; `db.batch` not transactions (no `BEGIN`); convert `Date` to ISO strings before binding; no `INSERT OR REPLACE` on trigger tables; re-read a row after `INSERT/UPDATE ... RETURNING` on `assets` and `events`; at most 100 bound parameters per statement and 1000 statements per invocation; decode booleans, JSON and timestamps the way `src/db/d1Sql.ts` does.
- A step runs only if it is a catalog action with validated parameters (`safeToken`, integer ports). The protected services and ports in `remediationCatalog.ts` are never touched. The AI never writes or edits a command.
- Round 1 actions: `check.version`, `check.port`, `check.service`, `pkg.upgrade`, `firewall.block_port`, `service.stop_disable`. `os.updates.apply` and `app.uninstall` are refused.
- Permission for both new tools: `advisory.update`, checked on the server per call. Tenant isolation as in `mcp/scope.ts` (`advScope`). Both tools refuse when the tenant switch is off.
- A report never closes an advisory and never skips a re-check. Closing stays with detection and `kg/confirm.ts`.
- Audit every run and step result in `audit_logs` (user, tenant, advisory, step, action key, outcome). No command output.
- Never deploy production (the deploy guard refuses it without `D1_SWITCH_APPROVED=1`). A staging deploy needs the owner's OK each time. A new Cloudflare resource (the playbook queue) needs the owner's explicit OK before it is created.
- Stage files by name. Never stage `docs/plans/`, `docs/presentation/`, `log.txt`, `workers/tmp/` or the `.stackdump` files. Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A repeated report for the same run and step** must change nothing (no second audit row, no second status change). Pinned in Task 8.
2. **A tenant with the switch off** gets no plan and cannot report, even with the permission. Pinned in Tasks 6, 7 and 8.
3. **A parameter that is a protected service or port, or contains shell characters** is refused and never reaches a command line. Pinned in Task 7.
4. **A user from another company** asking for a plan or reporting on an advisory they cannot see gets "not found", not "forbidden" and no data. Pinned in Tasks 7 and 8.
5. **A report on a step the plan does not contain**, or on a step of another run, is refused. Pinned in Task 8.

---

## Phase 0: port the playbook engine to D1

### Task 1: Bring the branch's files onto a new branch

**Files:**
- Create (copy with `git checkout feat/advisory-playbooks -- <path>`): `workers/src/playbooks/{builtins,engine,http,logic,steps,types}.ts`, their `*.test.ts` files, `workers/src/routes/playbooks.ts`, `workers/src/queues/playbooks.ts`, `workers/scripts/smoke/playbook-smoke.mjs`, `frontend/src/components/common/PlaybookPanel.jsx`, `frontend/src/utils/playbookView.js` (and its test).
- Do not copy: `workers/drizzle/0041_*`, `workers/drizzle/meta/*`, `workers/src/db/schema.ts`.
- Modify by hand (apply the branch's diff to today's `main` file): `workers/src/index.ts` (+2 lines, route mount), `workers/src/queues/consumer.ts` (+3), `workers/src/types.ts` (+1, the queue binding), `workers/src/lib/actions.ts` (+1 line), `frontend/src/pages/AdvisoriesPage.jsx` (+8), `workers/wrangler.toml` (+11, producer and consumer for the playbook queue, staging and production).

**Interfaces:**
- Produces: a branch `feat/solve-phase0` from `main` that has the engine files; compile and tests are expected to fail until Tasks 2 to 4.

- [ ] **Step 1:** `git checkout -b feat/solve-phase0 main`, then copy the files above with `git checkout feat/advisory-playbooks -- <path>`; apply the five hand-merged diffs (`git diff 84da8f16 feat/advisory-playbooks -- <file>`).
- [ ] **Step 2:** Run `npx tsc --noEmit -p tsconfig.json` in `workers/`. Expected: errors only in the new files (Neon types, `schema` imports). Write the error count in the commit message.
- [ ] **Step 3: Commit** `chore(playbooks): bring the advisory playbook files from feat/advisory-playbooks (not yet compiling on D1)`.

### Task 2: Port the engine, steps and routes to D1

**Files:**
- Modify: `workers/src/playbooks/{engine,steps,http,logic,builtins,types}.ts`, `workers/src/routes/playbooks.ts`, `workers/src/queues/playbooks.ts`
- Test: the branch's `workers/src/playbooks/*.test.ts` and any route test, rewritten onto the D1 harness (follow how `workers/src/routes/advisories.d1.test.ts` builds its database).

**Interfaces:**
- Consumes: `getDb(env)` from `src/db/client`, tables `playbookRunsD1` and `playbookRunStepsD1` exported from `src/db/schema.d1` (same names as the branch used, without the `D1` suffix as aliases exported by the same file; check how other modules import them), the query rules in Global Constraints.
- Produces: the same exported functions and HTTP routes the branch had; no behaviour change.

- [ ] **Step 1:** Switch every `schema` import to `schema.d1` and every database call to `getDb`. Run the branch's tests under `testDb()`; the failures list the queries to port.
- [ ] **Step 2:** Rewrite each failing query by the rules above (transactions become `db.batch`, `ILIKE` becomes `ciLike`, `RETURNING` on `assets`/`events` gets a re-read, dates become ISO strings, JSON columns decode through `d1Sql.ts`). Keep each change minimal; do not alter behaviour.
- [ ] **Step 3:** Add one test per ported area that fails if a `Date` object reaches a bound parameter (the harness refuses it) and one for a step that updates `playbook_run_steps.output` JSON.
- [ ] **Step 4:** Run `node scripts/test/one.mjs src/playbooks/<file>.test.ts` for each file, then `npm test`. Expected: all pass, `tsc` clean.
- [ ] **Step 5: Commit** `feat(playbooks): port the playbook engine and routes to D1`.

### Task 3: Check the D1 schema against what the engine needs

**Files:**
- Modify: `workers/src/db/schema.d1.ts` and add `workers/drizzle-d1/00NN_playbooks_gap.sql` only if a column the engine uses is missing.
- Test: the existing schema drift test (`workers/src/db/*schema*.test.ts`; run `npm run d1:dialect`).

**Interfaces:**
- Consumes: `playbookRunsD1`, `playbookRunStepsD1` (`schema.d1.ts` lines about 574 to 620).

- [ ] **Step 1:** Compare every column the engine reads or writes (grep the new files) with the two tables, and with `0041_playbooks.sql` on the branch. List any missing column or index in the commit message.
- [ ] **Step 2:** If none is missing, record "no schema change" and skip to Step 4. If one is, add it with an additive `ALTER TABLE ... ADD COLUMN` migration and the schema entry.
- [ ] **Step 3:** Run `npm run d1:dialect` and the migration test. Expected: pass.
- [ ] **Step 4: Commit** `chore(playbooks): confirm the D1 schema fits the engine` (or the migration).

### Task 4: Queue, frontend and smoke test

**Files:**
- Modify: `workers/src/queues/consumer.ts` (the hand-merged lines), `workers/scripts/smoke/playbook-smoke.mjs`, `frontend/src/components/common/PlaybookPanel.jsx`, `frontend/src/pages/AdvisoriesPage.jsx`
- Test: `workers/src/queues/playbooks.test.ts`, `frontend/src/utils/playbookView.test.js`

- [ ] **Step 1:** Make the consumer route a playbook message to `queues/playbooks.ts` and ack it; write the test first (a playbook message is handled once; an unknown message type is not acked as a playbook).
- [ ] **Step 2:** In the smoke script replace every Neon or `DATABASE_URL` use with `wrangler d1 execute umeagleeye-staging --remote` or the staging API.
- [ ] **Step 3:** Run `node --test frontend/src/utils/*.test.js` and `npx vite build --outDir "$TEMP/vite-check"` in `frontend/`. Expected: pass, build succeeds.
- [ ] **Step 4:** Run `npm test` and `npx tsc --noEmit -p tsconfig.json` in `workers/`. Expected: pass, clean.
- [ ] **Step 5: Commit** `feat(playbooks): queue wiring, frontend panel and D1 smoke script`.

### Task 5: Staging deploy and merge (owner approval needed)

- [ ] **Step 1:** Ask the owner to approve creating the Cloudflare queues `playbook-queue-staging` (and later the production one) named in `wrangler.toml`. Do not continue without a yes.
- [ ] **Step 2:** `npx wrangler queues create playbook-queue-staging`, then deploy staging from a copy of `wrangler.toml` without the `PERF` blocks (`npx wrangler deploy -c wrangler.noperf-gen.toml --env staging`), and delete the copy.
- [ ] **Step 3:** Run `node scripts/smoke/playbook-smoke.mjs` against staging with the seeded test accounts. Expected: the script's own pass line; the run ends `done` and the advisory closes only after the re-check.
- [ ] **Step 4:** Deploy the staging frontend (`npm run deploy:staging` in `frontend/`) and check the advisory page shows the playbook panel.
- [ ] **Step 5:** After the owner's OK, fast-forward merge `feat/solve-phase0` into `main`. Do not deploy production.

---

## Phase 1: MCP tools for the engineer's own client

### Task 6: Per-tenant switch

**Files:**
- Create: `workers/drizzle-d1/00NN_tenant_solve_switch.sql` (`ALTER TABLE tenants ADD COLUMN solve_enabled INTEGER NOT NULL DEFAULT 0`)
- Modify: `workers/src/db/schema.d1.ts` (`solveEnabled`), `workers/src/routes/tenants.ts`
- Test: `workers/src/routes/tenants.solve.d1.test.ts`

**Interfaces:**
- Produces: `PUT /api/v1/tenants/:id/solve` with body `{ enabled: boolean }`, allowed for the tenant admin and tenant superadmin of that tenant (use the permission key `tenants.ts` already uses for tenant settings), returning `{ solve_enabled: boolean }`; and `solveEnabled(db: DB, tenantId: string): Promise<boolean>` exported from `workers/src/lib/solveSwitch.ts`.

- [ ] **Step 1: Write the failing tests:** default is off; an admin turns it on and off and each change writes one `audit_logs` row; a user of another tenant gets 404; a non-admin gets 403; turning it off marks the tenant's open MCP runs (`playbook_id = 'mcp-fix'`, status `running`) as `cancelled`.
- [ ] **Step 2:** Run them. Expected: FAIL (route missing).
- [ ] **Step 3:** Implement the migration, schema column, `solveEnabled`, and the route (switch off cancels open `mcp-fix` runs in one `db.batch`).
- [ ] **Step 4:** Run the tests, `npm run d1:dialect`, `tsc`. Expected: pass.
- [ ] **Step 5: Commit** `feat(solve): per-tenant Solve switch, off by default, audited`.

### Task 7: Fix-plan builder and the `get_advisory_fix_plan` tool

**Files:**
- Create: `workers/src/lib/remediationCommands.ts`, `workers/src/lib/fixPlan.ts`, `workers/src/mcp/solve.ts`
- Modify: `workers/src/mcp/tools.ts` (add `...SOLVE_TOOLS` to `TOOLS`)
- Test: `workers/src/lib/remediationCommands.test.ts`, `workers/src/lib/fixPlan.test.ts`, `workers/src/mcp/solve.d1.test.ts`

**Interfaces:**
- Consumes: `AdvisoryContent`, `AdvisoryStep`, `DeviceInfo` (`lib/advisoryContent.ts`); `REMEDIATION_ACTIONS`, `isProtectedPort`, `isProtectedService`, `RemediationActionKey` (`lib/remediationCatalog.ts`); `safeToken`, `commandsFor` (`lib/advisoryKit.ts`); `advScope` (`mcp/scope.ts`); `solveEnabled` (Task 6).
- Produces:
  - `export type Os = 'windows' | 'linux' | 'unknown'`
  - `export const ROUND1_ACTIONS: readonly RemediationActionKey[]` (the six actions).
  - `export function commandForAction(key: RemediationActionKey, params: Record<string, string | number>, os: Os): { run: string[]; rollback: string | null } | { refused: string }`
  - `export interface FixPlanStep { id: string; text: string; kind: 'auto' | 'manual' | 'external'; risk: 'low' | 'medium' | 'high'; needs_reboot: boolean; action_key: string | null; params: Record<string, string | number> | null; command: string[] | null; rollback: string | null; reason: string | null }`
  - `export function buildFixPlan(content: AdvisoryContent, os: Os): { advisory_summary: string; steps: FixPlanStep[]; verify: string | null; catalog_version: 1 }`
  - MCP tool `get_advisory_fix_plan` with input `{ advisory_id: string (uuid) }`, `access: 'analyst'`, which also requires `decide(user, 'advisory.update').ok`.

Commands to implement (Windows uses PowerShell; the quoted name or number is the validated parameter):

| action | linux run | windows run | rollback |
|---|---|---|---|
| `check.port` (`port`) | `ss -ltn "sport = :PORT"` | `Get-NetTCPConnection -LocalPort PORT -State Listen` | none |
| `check.service` (`service`) | `systemctl is-active NAME` | `Get-Service -Name NAME` | none |
| `check.version` (`package`, `package_type`) | the `verify` from `commandsFor` | the `verify` from `commandsFor` | none |
| `pkg.upgrade` | the `upgrade` list from `commandsFor` | same | `rollback` from `commandsFor` |
| `firewall.block_port` (`port`) | `sudo ufw deny in PORT/tcp` | `New-NetFirewallRule -DisplayName "EagleEye block PORT" -Direction Inbound -Protocol TCP -LocalPort PORT -Action Block` | `sudo ufw delete deny in PORT/tcp` / `Remove-NetFirewallRule -DisplayName "EagleEye block PORT"` |
| `service.stop_disable` (`service`) | `sudo systemctl stop NAME && sudo systemctl disable NAME` | `Stop-Service -Name NAME; Set-Service -Name NAME -StartupType Disabled` | `sudo systemctl enable NAME && sudo systemctl start NAME` / `Set-Service -Name NAME -StartupType Automatic; Start-Service -Name NAME` |

- [ ] **Step 1: Write the failing tests:**
  - `commandForAction('firewall.block_port', { port: 8080 }, 'linux')` returns `sudo ufw deny in 8080/tcp` with the rollback above; the same for Windows.
  - Refused: `os.updates.apply`, `app.uninstall`, a protected service (for example `sshd`), a protected port, a service name `x; rm -rf /`, a port `0` or `70000` or `"80 or 1"`, and `os = 'unknown'` for any action that needs an OS-specific command.
  - `buildFixPlan` keeps `manual`/`external` steps with their `reason` and no `command`; marks a refused catalog step as `external` with the refusal text as `reason`.
  - Tool: for a user of the tenant, a plan with the steps; for another tenant's advisory, a "not found" error; with the tenant switch off, an error that says Solve is off; for a role without `advisory.update`, the tool is not listed.
- [ ] **Step 2:** Run them. Expected: FAIL (modules missing).
- [ ] **Step 3:** Implement `remediationCommands.ts` (pure, validates every parameter with `safeToken` or an integer range 1 to 65535 before use), `fixPlan.ts` (pure), and the tool in `mcp/solve.ts` (read the advisory with `advScope`, load the asset's device facts the way `routes/advisories.ts` does to get `DeviceInfo` and the OS, call `buildFixPlan`). Register it in `TOOLS`.
- [ ] **Step 4:** Run the three test files, then `workers/src/mcp/tools.list.test.ts` (update the expected list if it pins tool names), `tsc`. Expected: pass.
- [ ] **Step 5: Commit** `feat(solve): fix-plan builder and the get_advisory_fix_plan MCP tool`.

### Task 8: `report_fix_step_result` tool

**Files:**
- Modify: `workers/src/mcp/solve.ts`
- Test: `workers/src/mcp/solve.report.d1.test.ts`

**Interfaces:**
- Consumes: `buildFixPlan`, `solveEnabled`, `playbookRunsD1`, `playbookRunStepsD1`, `auditLogs`.
- Produces: MCP tool `report_fix_step_result` with input `{ advisory_id: string (uuid), step_id: string, outcome: 'done' | 'failed' | 'skipped', run_id?: string, note?: string (max 300 chars) }`, same access as Task 7, returning `{ run_id: string, step_id: string, outcome: string, recorded: boolean }` (`recorded: false` when it was already recorded).

- [ ] **Step 1: Write the failing tests:**
  - The first report without `run_id` creates one run (`playbook_id = 'mcp-fix'`, `target_type = 'advisory'`, `target_id` = advisory id, status `running`, steps snapshot from the current plan) and one step row, and one `audit_logs` row.
  - The same report again returns `recorded: false` and changes no row (counts equal before and after).
  - A `step_id` not in the plan is refused. A `run_id` of another advisory or tenant is refused as not found.
  - After all steps of the plan are reported, the run is marked `awaiting_detection`; the advisory's status is unchanged (never closed by a report).
  - Switch off: refused, nothing written. `note` is stored but never contains more than 300 characters.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement with one `db.batch` per report (insert run if needed, insert step, insert audit row). Uniqueness comes from the step table's key on (run id, step index); a conflict means `recorded: false`.
- [ ] **Step 4:** Run the file, then `npm test` and `tsc`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(solve): report_fix_step_result MCP tool, idempotent, never closes an advisory`.

### Task 9: Staging check and documentation (owner approval for the deploy)

**Files:**
- Create: `docs/solve-mcp.md` (how an engineer connects their MCP client to `/api/v1/mcp` and uses the two tools; what the tenant switch does)

- [ ] **Step 1:** Run `npm test`, `tsc`, `node --test frontend/src/utils/*.test.js`. Expected: all pass.
- [ ] **Step 2:** After the owner's OK, deploy the Worker to staging (copy of `wrangler.toml` without `PERF`, then delete it).
- [ ] **Step 3:** On staging, turn the switch on for the seeded alpha tenant, then with a JSON-RPC `tools/call` through `curl` (bearer token from the seeded test login): get a plan for one alpha advisory; report one step twice; check the second reply says `recorded: false`; ask for the same advisory as a bravo user and expect "not found"; turn the switch off and expect the refusal.
- [ ] **Step 4:** Write `docs/solve-mcp.md` and commit it with the final notes. After the owner's OK, merge to `main`. Do not deploy production.
- [ ] **Step 5: Commit** `docs(solve): how to use the Solve MCP tools`.
