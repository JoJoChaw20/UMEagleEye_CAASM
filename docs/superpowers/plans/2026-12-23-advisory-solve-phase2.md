# Advisory Solve Phase 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An engineer presses **Solve** on an advisory, connects a small MCP server on their own machine, agrees to each step, and the steps run there; EagleEye records the results and closes the advisory only when detection says the problem is gone.

**Architecture:** The Worker signs a short-lived Ed25519 grant per step (run, step, action key, parameters, target machine, catalog version). The dashboard in the engineer's browser sends the grant to a local MCP server on `127.0.0.1`. That server verifies the grant, rebuilds the command from the same catalog code, runs it, and returns only exit status and a scrubbed line. The browser reports the result to the Worker, which stores it as audit evidence in `playbook_runs` / `playbook_run_steps` (`playbook_id='mcp-fix'`, the same runs the Phase 1 MCP tools use). Detection stays the only truth.

**Tech Stack:** Cloudflare Workers (Hono, Drizzle D1, Queues), React (Vite), Node 22 for the local server (`node:crypto` Ed25519, `node:http`, bundled with esbuild), Vitest, `node:sqlite` D1 test harness (`testDb()`).

**Spec:** `docs/superpowers/specs/2026-12-19-advisory-solve-mcp-design.md` (Phase 2 and "Calls I made"). Phase 1 as built: `docs/solve-mcp.md`, `workers/src/mcp/solve.ts`, `workers/src/lib/fixPlan.ts`, `workers/src/lib/remediationCommands.ts`.

## Global Constraints

- D1 only. No BEGIN/COMMIT (use `db.batch`), at most 100 bound parameters per statement, Dates as ISO strings, additive migrations only (no table rebuild), a new migration is `workers/drizzle-d1/0003_*.sql` plus snapshot, journal and `schema.d1.ts` entry, applied to **staging first** with `wrangler d1 execute --file`.
- Round 1 actions only: `check.version`, `check.port`, `check.service`, `pkg.upgrade`, `firewall.block_port`, `service.stop_disable`. `os.updates.apply` and `app.uninstall` are refused. Round 1 fixes only the machine running the local server.
- The local server runs a catalog action with validated parameters and nothing else. It never accepts a raw command. Protected services and ports are refused on both sides.
- Permission for every request: `advisory.update` (the action the Phase 1 tools use), checked on the server, plus the per-tenant switch `tenants.solve_enabled` (`solveEnabled(db, tenantId)`, fails closed). Order of checks: permission, then switch, then tenant-scoped lookup. Another tenant's advisory answers "not found".
- A browser report is audit evidence only. It never closes an advisory, skips the re-check, or moves a run past verification. Audit rows hold who, tenant, advisory, step, action key, outcome. Never command output, tokens or secrets.
- The Worker never receives command output. The local server returns exit status and at most 200 scrubbed characters.
- Local server: binds `127.0.0.1` only; answers only the pinned dashboard origins; refuses any `Host` other than `127.0.0.1:<port>` or `localhost:<port>`; token in a header, expires after 30 idle minutes; sends CORS and `Access-Control-Allow-Private-Network: true`; never raises its own privileges.
- Grants live about 5 minutes. A run idle for 24 hours is cancelled. Nothing resumes by itself after a reboot step.
- API keys and the grant private key only via `npx wrangler secret put`. Never paste or print a key. Staging first; production only after the owner approves. New Cloudflare secrets need the owner's approval.
- Commits end with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`. Stage files by name. Never touch `workers/src/kg/extract.ts`, `retrieve.ts`, `retrieve.reliability.test.ts` (teammate files).

## Review Focus

Each line is pinned by a test in the task that owns the code.

1. Double click, reload or lost reply repeats a step: a second grant request or result for the same (run, step) must not run or record twice (Tasks 3, 4).
2. Grant replay on another machine, or after expiry, or with a changed parameter: the local server refuses (Task 1).
3. A web page on the same computer or a DNS-rebinding name reaches the local server: wrong `Origin`, wrong `Host`, missing or wrong token are all refused with no command run (Task 2).
4. Switch turned off or permission removed mid-run: no new grant is issued, open runs are cancelled (Task 4).
5. A reboot step or an abandoned run: the run waits and never resumes by itself; after 24 hours it is cancelled (Task 4).

---

### Task 1: Grants and local executor (shared core)

**Files:**
- Create: `workers/src/lib/solveGrant.ts` (sign, canonical JSON, verify; pure, no Worker bindings, so the local server can bundle it)
- Create: `tools/local-mcp/src/executor.ts`, `tools/local-mcp/src/scrub.ts`
- Test: `workers/src/lib/solveGrant.test.ts`, `tools/local-mcp/src/executor.test.ts`

**Interfaces:**
- Produces: `interface Grant { run_id; step_id; action_key; params: Record<string,string|number>; target: { hostname: string; agent_id: string }; catalog_version: 1; issued_at: string; expires_at: string; nonce: string }`
- Produces: `signGrant(grant: Grant, privateKeyPem: string): string` returns `<base64url canonical JSON>.<base64url signature>`.
- Produces: `verifyGrant(token: string, publicKeyPem: string, now: Date): { ok: true; grant: Grant } | { ok: false; reason: 'bad_signature' | 'expired' | 'catalog_version' | 'malformed' }`
- Produces: `executeGrant(grant: Grant, ctx: { hostname: string; os: Os; run: (file: string, args: string[]) => Promise<{ code: number; text: string }> }): Promise<{ status: 'done' | 'failed' | 'refused'; detail: string }>`
- Consumes: `commandForAction`, `ROUND1_ACTIONS` (`remediationCommands.ts`), `isProtectedService/Port` (`remediationCatalog.ts`). If either file imports anything Worker-only, extract the pure part first and keep the Worker import path working.

- [ ] **Step 1: Write failing tests.** `solveGrant.test.ts`: a signed grant verifies; flipping one byte of payload or signature gives `bad_signature`; `now` after `expires_at` gives `expired`; `catalog_version: 2` gives `catalog_version`; canonical JSON is key-order independent. `executor.test.ts` (inject a fake `run`): wrong hostname gives `refused` with "this is not your device"; an action outside `ROUND1_ACTIONS` is refused; a protected service (`sshd`, `ssh.socket`) and a protected port (22, 443) are refused; bad parameters are refused; a valid `check.port` calls `run` once with the argv from `commandForAction` (no shell string); `detail` is at most 200 characters and has token-like strings (`Bearer ...`, 20+ char hex or base64 runs) replaced by `[hidden]`.
- [ ] **Step 2: Run, see them fail.** `cd workers && npx vitest run src/lib/solveGrant.test.ts` and `cd tools/local-mcp && npx vitest run`. Expected: FAIL, modules missing.
- [ ] **Step 3: Implement** the signatures above. Ed25519 through `node:crypto` (`sign(null, data, key)`); canonical JSON sorts keys recursively. `executeGrant` re-validates everything itself and ignores nothing the grant says without checking the catalog.
- [ ] **Step 4: Run both test files, expect PASS. Commit** `feat(solve): signed grants and local catalog executor`.

### Task 2: Local MCP server

**Files:**
- Create: `tools/local-mcp/src/server.ts`, `tools/local-mcp/src/index.ts` (CLI), `tools/local-mcp/package.json`, `tools/local-mcp/build.mjs` (esbuild to one file `dist/eagleeye-local-mcp.mjs`), `tools/local-mcp/README.md`
- Test: `tools/local-mcp/src/server.test.ts`

**Interfaces:**
- Consumes: `executeGrant`, `verifyGrant` (Task 1).
- Produces: `createLocalServer(opts: { port: number; publicKeyPem: string; allowedOrigins: string[]; hostname: string; os: Os; now?: () => Date }): { listen(): Promise<{ port: number; token: string }>; close(): Promise<void> }`
- Produces: MCP Streamable HTTP at `POST /mcp` with one tool `run_catalog_action({ grant: string })` (the tool takes the signed grant only, never an action or a command). `GET /health` returns `{ ok: true, hostname }` for the panel's "connected" check. Header `x-eagleeye-token` carries the one-time token. CLI flags: `--public-key <file>`, `--origin <url>` (repeatable), `--port` (default 47831). It prints the address and token on start.

- [ ] **Step 1: Write failing tests** with a real server on port 0: a request with a wrong `Origin`, with `Host: evil.example`, with no token, with a wrong token, and after 30 idle minutes (injected `now`) each get 403 or 401 and call `run` zero times; `OPTIONS` preflight returns the CORS headers and `Access-Control-Allow-Private-Network: true` only for an allowed origin; a valid grant runs once; the same `nonce` sent twice runs once and the second answer says "already ran".
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** with `node:http`, bind `127.0.0.1`, token from `crypto.randomBytes(24)`, constant-time compare. Keep a bounded set of used nonces (grants expire in 5 minutes, so the set is pruned by expiry).
- [ ] **Step 4: Run tests, expect PASS. Run `node tools/local-mcp/build.mjs` and start `dist` once by hand.** Expected: prints address and token; `curl http://127.0.0.1:47831/health` without a token returns 401. **Commit** `feat(solve): local MCP server for catalog actions`.

### Task 3: Shared run recorder and migration

**Files:**
- Create: `workers/src/lib/solveRuns.ts`
- Modify: `workers/src/mcp/solve.ts` (use the recorder), `workers/src/db/schema.d1.ts`
- Maybe create: `workers/drizzle-d1/0003_solve_grants.sql` + snapshot + journal (see Step 1)
- Test: `workers/src/lib/solveRuns.d1.test.ts`; existing `mcp/solve.*.test.ts` must stay green.

**Interfaces:**
- Produces: `recordStepResult(db, ctx: { tenantId; userId; advisoryId; assetId; planSteps }, a: { stepId; outcome: 'done'|'failed'|'skipped'; runId?: string; note?: string; source: 'mcp' | 'local' }): Promise<{ run_id; step_id; outcome; recorded: boolean } | { error: string }>`. This is the body of today's `report_fix_step_result`, moved without changing behaviour (first report wins, `ON CONFLICT DO NOTHING`, audit `solve.fix_step_reported`, run to `awaiting_detection` when every step has a result).
- Produces: `startRun(db, ctx): Promise<{ run_id }>` creating a `mcp-fix` run in `running` (reuses an open one for the advisory).
- Produces: `issueGrantRow(db, { runId, stepIndex, nonce, expiresAt })` backed by a table `solve_grants (run_id, step_index, nonce, issued_at, expires_at, PRIMARY KEY (run_id, step_index))`, so a step gets at most one live grant and a repeat request returns the stored one's status instead of a second grant.

- [ ] **Step 1: Check constraints first.** Read `playbook_runs` and `playbook_run_steps` in `schema.d1.ts`. If `status` is a CHECK-constrained set that lacks `awaiting_local` and `awaiting_reconnect`, do not rebuild the table: keep runs in `running` and carry the wait state in `solve_grants` and the step `output` (`phase`). Record this as a `Ruling:` in the ledger. Create `solve_grants` (additive only) and apply it to staging D1.
- [ ] **Step 2: Write failing tests** for `solveRuns.d1.test.ts`: the recorder behaves as the Phase 1 tests say (move the cases, do not weaken them); a second `issueGrantRow` for the same (run, step) is refused as already issued; `source: 'local'` writes the same audit action with `source` in the audit JSON.
- [ ] **Step 3: Run, expect FAIL. Move the code, make `mcp/solve.ts` call the recorder, implement the grant table functions.**
- [ ] **Step 4: Run `cd workers && npx vitest run && npx tsc --noEmit`.** Expected: all pass, tsc clean. **Commit** `refactor(solve): one run recorder for MCP and the Solve panel`.

### Task 4: Solve routes (grant, result, cancel, reconnect)

**Files:**
- Create: `workers/src/routes/solve.ts`; mount it in `workers/src/index.ts` as `/api/v1/solve`
- Modify: `workers/src/lib/solveGrant.ts` consumers; `workers/src/types` env type for `SOLVE_GRANT_PRIVATE_KEY`, `SOLVE_GRANT_PUBLIC_KEY`
- Create: `workers/scripts/solve/gen-grant-key.mjs` (prints the public key; writes the private key to a file the owner pipes into `wrangler secret put`, never to the terminal)
- Test: `workers/src/routes/solve.d1.test.ts`

**Interfaces (all require `authMiddleware` + `requireAction('advisory.update')` + `solveEnabled`):**
- `GET /api/v1/solve/public-key` returns `{ public_key_pem, catalog_version: 1 }`.
- `POST /api/v1/solve/advisories/:advisoryId/runs` returns `{ run_id, steps: [{ step_id, text, kind, risk, rollback, reboot, action_key, local: boolean }], target: { hostname, agent_id }, os }`. `local` is true only for round 1 actions the device's OS can run; everything else is shown as manual/external. Refuses with a clear message when the asset has no agent hostname.
- `POST /api/v1/solve/runs/:runId/steps/:stepId/grant` body `{ password?, code?, confirm_name? }` returns `{ grant: string }`. A `risk: 'high'` step needs the server-side step-up (`stepUp(c, db, me, ...)` as in `routes/playbooks.ts`) and `confirm_name` equal to the step's action key. The step must be the next unreported step in order; a step already reported or already granted returns 409.
- `POST /api/v1/solve/runs/:runId/steps/:stepId/result` body `{ outcome: 'done'|'failed'|'skipped', note? }` calls `recordStepResult(..., source: 'local')`. When the run reaches `awaiting_detection`, queue the existing re-check for the asset through `recheckJobFor(eventType)` (`playbooks/logic.ts`); the advisory is never touched.
- `POST /api/v1/solve/runs/:runId/cancel`; `POST /api/v1/solve/runs/:runId/resume` (only from a reboot wait, only by the starting user).
- Cron: cancel `mcp-fix` runs idle more than 24 hours (add to the existing scheduled handler, one bounded UPDATE).

- [ ] **Step 1: Write failing tests** (real routes over `testDb()`, a fixed test key pair): the five Review Focus rejection cases for this layer (grant twice for one step gives 409 and the second never signs; user without `advisory.update` gets 403; switch off gives the Solve-off message and no grant; other tenant's advisory gives 404; a high-risk step without a valid step-up gets no grant; switching the tenant switch off cancels open runs and a later grant request is refused; a run idle 25 hours is cancelled by the cron function and 23 hours is not). Also: the grant's `target` equals the asset's agent hostname and agent id; the grant verifies with the public key route's key; a result for an unissued step is refused.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the routes. Order every handler as permission, switch, tenant-scoped lookup. Audit actions: `solve.run_started`, `solve.grant_issued`, `solve.fix_step_reported` (existing), `solve.run_cancelled`.
- [ ] **Step 4: Run the whole backend suite and tsc.** Expected: all pass. **Commit** `feat(solve): grant, result and cancel routes`.
- [ ] **Step 5 (owner approval needed): staging key.** Ask the owner, then run `gen-grant-key.mjs`, pipe the private key into `npx wrangler secret put SOLVE_GRANT_PRIVATE_KEY --env staging`, set the public key as a secret or var, deploy staging from a generated PERF-stripped config as in earlier rounds, apply migration 0003 first.

### Task 5: Solve panel in the dashboard

**Files:**
- Create: `frontend/src/components/common/SolvePanel.jsx`, `frontend/src/utils/localMcp.js` (connect, health, `runGrant`), `frontend/src/utils/solveView.js` (pure helpers: step state, can-run, labels)
- Modify: `frontend/src/pages/AdvisoriesPage.jsx` or `AdvisoryBody.jsx` (mount the panel beside `PlaybookPanel`)
- Test: `frontend/src/utils/solveView.test.js`, `frontend/src/utils/localMcp.test.js` (stubbed `fetch`)

**Interfaces:**
- Consumes: Task 4 routes through `client` (`frontend/src/api/client.js`; its read-retry stays, writes are never retried). Local server `POST /mcp` with header `x-eagleeye-token`.
- Produces: `<SolvePanel advisory={...} />`. Hidden when the user lacks `advisory.update` (`can('advisory.update')`), when the tenant switch is off, or when no step is `local`. Shows: "Connect your local tool" with the address field and a token field (token kept in component state only, never in storage); step list with checkbox, kind, risk, rollback note (a `rollback: none` step is marked before approval), reboot warning; **Run** runs approved steps in order and stops at the first failure; a high-risk step opens a dialog asking for the step name and the password or MFA code, then asks the Worker for the grant; after the last step it shows "Fix applied, awaiting detection"; after a lost reply it offers "Re-check" and never re-runs by itself.

- [ ] **Step 1: Write failing tests** for `solveView.js` (state of each step, Run disabled until connected and at least one step ticked, a failed step blocks later ones, high-risk needs the typed name) and `localMcp.js` (maps 401/403/network error to "not connected" vs "token rejected" vs "origin not allowed"; never sends a command, only the grant).
- [ ] **Step 2: Run, expect FAIL. Implement the helpers, then the component.** Match the existing panel look (`PlaybookPanel.jsx`); use the project's design components, no new library.
- [ ] **Step 3: Run frontend tests and `npm run build`.** Expected: pass, build ok. **Commit** `feat(solve): Solve panel with local tool connection`.

### Task 6: Staging check, smoke, docs

**Files:**
- Modify: `workers/scripts/smoke/solve-smoke.mjs` (grant and result routes, rejection cases; keeps `SMOKE_TARGET`), `docs/solve-mcp.md`
- Create: `docs/solve-local-tool.md` (install, start, elevation, firewall note, troubleshooting)

- [ ] **Step 1: Extend the smoke** with temporary tenants as the existing checks do: run create, grant for a `check.port` step, result report, second grant refused, wrong tenant, switch off, user without the action. Cleanup must leave 0 rows. Run it on staging: expect all pass, 0 cleanup rows.
- [ ] **Step 2: One end-to-end run by hand on staging** with a throwaway Windows or Linux machine: start the local server, connect from the staging dashboard, run one `check.port` and one `firewall.block_port` on a harmless unused port (elevated), see the advisory move to "awaiting detection", then roll the rule back. Record what happened in the ledger. If a main browser blocks the public-page-to-localhost request, build the command-line "run this grant" fallback as a follow-up plan, not here.
- [ ] **Step 3: Write both docs; run the full suites** (`workers` and `frontend`). **Commit** `docs(solve): local tool guide and smoke for Phase 2`.
- [ ] **Step 4: Ask the owner** before any push or merge, and before production (secret, migration 0003, Worker, frontend).

## Not in this plan

Remote hosts over SSH, `os.updates.apply`, `app.uninstall`, macOS, a single-file executable, cloud tools through EagleEye connecting out, and any chatbot-started run (the chatbot may only link to Solve).
