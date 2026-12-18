# Solve an Advisory Through MCP the Engineer Approves: Design

Status: draft for owner approval. Date: 2026-12-19.

## Intent

An engineer who opens an advisory should be able to fix it with a few clicks instead of typing every
step by hand. The engineer stays in control: the engineer connects the tool (a terminal or another
program) and agrees to each run. EagleEye only offers the option and shows what it would do. Not every
advisory can be fixed this way. Where it can, EagleEye should carry out the fix through a connection the
engineer made, then prove the problem is gone. Playbooks tie the steps into one ordered, approved run.

## What exists today (main, 19 Dec 2026)

- **Structured steps.** `workers/src/lib/advisoryContent.ts` turns an advisory into steps. Each step has a
  kind (`auto`, `manual`, `external`), a risk, and, when the rules allow, a catalog action with
  parameters. Only that mapper decides the action. The model's text is never executed. Command lines come
  from rules, never from the model (`commands`).
- **Fixed action catalog.** `workers/src/lib/remediationCatalog.ts` holds 8 actions (`pkg.upgrade`,
  `os.updates.apply`, `service.stop_disable`, `firewall.block_port`, `app.uninstall`, `check.version`,
  `check.port`, `check.service`) with risk, rollback and reboot flags, plus lists of protected services
  and ports that automation never touches.
- **MCP server.** `/api/v1/mcp` (stateless, Streamable HTTP) signs in with the dashboard bearer token, so a
  client sees only what its user sees. Tools are read-only (assets, overview, CVE coverage, ATT&CK, AWS).
- **Closing rule.** An advisory closes only when its alert closes, because the problem is no longer
  detected. Chat close refuses while the problem is still detected (`kg/confirm.ts`).
- **Playbook tables.** `playbook_runs` and `playbook_run_steps` (approval fields included) exist in the D1
  schema. The engine is on the unmerged branch `feat/advisory-playbooks` (7 commits ahead of main): verification steps,
  approval with step-up, reject and cancel, a timeline on the advisory.
- **Agents** collect and upload only. They have no remote execution.

## Goals

1. An engineer can run the safe steps of an advisory from the advisory page with **Solve**, through a
   tool the engineer connected.
2. The engineer sees every step and agrees before it runs. A high-risk step needs an extra confirmation.
3. After the steps, EagleEye re-checks the problem. The advisory closes only when the problem is gone.
4. An engineer who prefers their own MCP client (an IDE or Claude Desktop) can do the same without the
   Solve button.
5. A playbook is an ordered, approved list of such steps with a verification at the end.

## Non-goals

- The AI writing or editing a command that runs anywhere.
- EagleEye holding credentials for the engineer's terminals or internal systems.
- Fixing devices or systems that no MCP tool the engineer connected can reach (the advisory says
  "Needs outside support", as today).
- Running anything without a person's approval. Not on a schedule, not from the chatbot alone.
- Connecting out from the Cloudflare Worker to internal systems (see approach B).
- Production rollout in this round (staging first, as with all earlier work).

## Anti-goals (failure even if it "works")

- A fix that disables a security control (firewall, antivirus, EDR, logging, updates) or widens exposure.
- An advisory closed while the problem is still present.
- A step run on the wrong machine, or run twice because of a double click or a retry.
- A web page, a tab, or another site on the same computer making the engineer's local tool run commands.
- A command or secret in EagleEye's logs, audit trail or chat history that should not be there.

## Constraints

- Staging and production run on Cloudflare D1 only. Schema changes go in `schema.d1.ts` with a
  `drizzle-d1` migration. No Neon.
- A step runs only if it is a catalog action with validated parameters. The protected lists apply.
- Every run and every step is audited (who, which advisory, which step, result), without command output
  that could hold secrets.
- Permissions: the same action permission as resolving an advisory, checked on the server for every
  request. Tenant isolation as everywhere else.

## Approaches

**A. The engineer's own MCP client does the work.** New tools on the existing MCP server return a fix plan
and record a result. The engineer runs the steps in an IDE or Claude Desktop with their own tool servers.
Cheap, and no credentials reach us, but there is no Solve button.

**B. EagleEye connects out to MCP servers the engineer registers**, like the AWS and Azure integrations.
One-click Solve, but the Worker runs on Cloudflare and can only reach servers on the public internet. It
cannot reach a local terminal, internal servers or routers. It would also store credentials.

**C. The dashboard in the engineer's browser talks to a small MCP server on the engineer's own machine.**
One-click Solve that reaches terminals and internal tools. Secrets stay on the machine. Consent is per
step. The engineer must install and run the local server.

**Owner's choice (19 Dec): C, with A built first as a stepping stone, and B later for cloud tools.**

## Design

### Phase 1: MCP tools for the engineer's own client (approach A)

Two new tools on `/api/v1/mcp`, available to users with the resolve-advisory permission:

- `get_advisory_fix_plan(advisory_id)`: returns the advisory's steps as the mapper produced them:
  step id, text, kind, risk, rollback note, reboot flag, catalog action key and parameters, the rule-built
  command line for the device's operating system, and the verify note. Steps that are not catalog actions
  are returned as `manual` or `external` with the reason. Read-only.
- `report_fix_step_result(advisory_id, step_id, outcome, note?)`: records that the engineer ran a step
  (`done`, `failed`, `skipped`) in the audit trail and on the advisory timeline. It never closes an
  advisory. Closing stays with detection and the existing Confirm flow. A repeated report for the same
  step and run is ignored (idempotent).

### Phase 2: Solve with a local MCP server (approach C)

1. **Local server.** A small program in this repo (`tools/local-mcp/`, Node, runs on Windows and Linux)
   that the engineer starts on their own machine. It exposes one MCP tool, `run_catalog_action(action_key,
   params)`. It does not accept a raw command. It holds its own copy of the catalog, validates the
   parameters, applies the protected lists, builds the command itself, runs it, and returns only the exit
   status and a short, scrubbed result. It listens on `127.0.0.1` only.
2. **Connecting.** On the advisory page, **Solve** opens a panel. If no local server is connected, the
   panel shows "Connect your local tool" with the address and a one-time token that the local server
   printed. The engineer pastes the token. This is the engineer's own agreement to the connection. The
   token lives in the browser tab (memory only), not on the server.
3. **Consent per run and per step.** The panel lists the steps with kind, risk and the exact action. The
   engineer ticks or unticks steps and presses **Run**. Each step is shown as it starts. A high-risk step
   needs the engineer to type its name to confirm. A step that needs a reboot says so.
4. **Execution.** The browser calls the local server for each approved step in order, and stops at the
   first failure. It reports each result to EagleEye (`POST` to a fix-run endpoint). EagleEye records it
   and never receives command output.
5. **Verify and close.** After the steps, EagleEye re-checks the problem with its existing detection
   (recheck, scan or SBOM). If the problem is gone, the alert and the advisory close as they do today. If
   not, the advisory stays open and says what is still detected.
6. **Playbooks.** A playbook is the same run stored as `playbook_runs` and `playbook_run_steps`, with an
   approval step before the first fix step and a verification step after the last. The playbook engine
   from `feat/advisory-playbooks` is the base. The new step kind is `local_action`: it is executed by the
   engineer's browser and local server, not by the Worker. A run waits in `awaiting_local` until the
   engineer's browser reports the step. A run abandoned for 24 hours is cancelled.

### Safety design

- **The local server only runs catalog actions with validated parameters.** The dashboard, or anything
  that reaches the local server, cannot make it run an arbitrary command.
- **Origin and token.** The local server answers only requests from the EagleEye dashboard origins, and
  only with the one-time token. It refuses requests whose `Host` header is not `127.0.0.1` or
  `localhost`, so a DNS rebinding attack fails.
- **Idempotent runs.** Each run has a run id. A step already reported is never run twice, and a double
  click or a reload does not repeat a step.
- **Rollback.** The plan shows each step's rollback note. A step with `rollback: none` is marked before
  the engineer approves it.
- **Audit.** Run started, each step result, run finished, with user, tenant, advisory, step, action key
  and outcome. No command line output, no secrets.
- **Kill switch.** A tenant setting turns Solve and the two new MCP tools off. Default: off until the
  tenant admin turns it on.

## Owner decisions (19 Dec)

1. **Round 1 fixes only the engineer's own machine**, the one running the local MCP server. A remote
   server reached over SSH from the engineer's laptop is later work.
2. **Round 1 actions:** `check.version`, `check.port`, `check.service`, `pkg.upgrade`,
   `firewall.block_port`, `service.stop_disable`. `os.updates.apply` and `app.uninstall` are left out
   until later (high risk, and the uninstall has no rollback).
3. **Port and merge the playbook branch first.** `feat/advisory-playbooks` (7 commits) predates the D1
   migration, so it is ported to D1, reviewed and merged before Phase 2.

## Order of work

- **Phase 0:** port `feat/advisory-playbooks` to D1 (queries, schema, tests), review, merge to main.
- **Phase 1:** the two MCP tools for the engineer's own client (approach A).
- **Phase 2:** the local MCP server, the Solve panel, signed grants, playbook `local_action` steps (approach C).
- **Later:** remote hosts, the two left-out actions, macOS, cloud tools through EagleEye connecting out (approach B).

## Calls I made (the owner can overrule)

1. **Signed grants.** For each step EagleEye signs a short-lived grant (about 5 minutes) holding the run
   id, step id, action key, parameters, target machine and catalog version. The local server runs only
   what a valid grant says, using EagleEye's public key. The pasted token alone is not enough.
2. **A browser report is audit evidence only.** It never skips the re-check, advances a playbook past its
   verification step, or closes an advisory. Detection is the only truth.
3. **Local server.** It speaks real MCP (Streamable HTTP) on `127.0.0.1`, sends the headers browsers need
   for a public page to reach a local address (CORS and `Access-Control-Allow-Private-Network`), pins the
   dashboard origin, and checks the `Host` header. The token is sent as a header and expires after 30
   idle minutes. If a main browser blocks the connection, the fallback is a command-line "run this grant"
   flow, decided after the first spike.
4. **Wrong-machine protection.** The grant names the target machine (hostname and agent id). The local
   server refuses a grant for any other machine, and the panel says "this is not your device".
5. **One catalog.** The local server is built from the same `remediationCatalog.ts` and the same command
   rules as the Worker, so there is one source. Grants carry a catalog version. A grant for a version the
   local server does not know is refused with "update your local tool".
6. **Runs.** The server creates the run. The pair (run, step) is unique, so a repeat is ignored. After a
   lost reply the panel offers a re-check first and never re-runs by itself. The Phase 1 report tool
   creates a run on its first report when it is not given one. Runs reuse `playbook_runs` and
   `playbook_run_steps`.
7. **Elevation.** The local server never raises its own privileges. The engineer starts it as
   Administrator or with `sudo` when they want service or firewall steps. Without that the step fails
   with a clear message.
8. **Distribution.** A Node program bundled to one file with esbuild. Node is required. A single-file
   executable is later work.
9. **Permissions and kill switch.** Same permission as resolving an advisory, checked on the server for
   every request, including `get_advisory_fix_plan`. The per-tenant switch (a column on `tenants`,
   default off) is set by the tenant admin and audited. Turning it off cancels open runs and refuses new
   grants and plans.
10. **Step-up and reboot.** A high-risk step needs a server-side step-up (from the playbook branch)
    before its grant is issued. After a reboot step the run waits in `awaiting_reconnect` until the
    engineer reconnects the local server and resumes. Nothing resumes by itself. A run idle for 24 hours
    is cancelled.
11. **After the fix.** The advisory shows "fix applied, awaiting detection", and EagleEye requests a
    re-check of that asset with the existing recheck job. It closes only when the problem is gone. If the
    problem is gone but the alert stays open for another reason, the advisory stays open and says why.
12. **Chatbot.** It may offer a link to Solve. It never starts a run. The existing Confirm flow for
    closing advisories is unchanged.
13. **Staging first.** Production only after the owner approves, as with the migration.

## What is left to the builder

- The exact HTTP shape of the fix-run endpoints and the audit event names.
- The grant format (a signed token such as an Ed25519 signature over canonical JSON) and how the local
  server learns the public key.
- The Windows and Linux command builders for each round 1 action, reusing the rules in `advisoryKit.ts`.
- The real permission key for resolving an advisory (check `workers/src/lib/actions.ts`).
- Test plan: unit tests for the local server's validation, protected lists and grant checks; an
  end-to-end run on staging against a throwaway machine; and the rejection cases (wrong token, wrong
  origin, wrong Host header, expired grant, wrong machine, bad parameters, protected service, tenant
  switch off).
