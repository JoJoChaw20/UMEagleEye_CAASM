# Solve MCP tools (advisory fix plans)

Written for: engineers and tenant admins who use EagleEye's MCP endpoint.

Two MCP tools let an engineer's own MCP client (Claude Code, Claude Desktop, any MCP client) read how to fix an advisory and record what they did. EagleEye never runs anything on a machine. The engineer reads the plan, runs the steps in their own terminal, and reports the result.

## Turn it on (tenant admin)

Solve is **off** for every company by default. A tenant admin turns it on:

`PUT /api/v1/tenants/<tenant id>/solve` with body `{"enabled": true}` (needs the "edit scan policy" permission; the tenant superadmin always has it). Every change is written to the audit log. Turning it off cancels the company's open fix runs, and both tools refuse until it is turned on again.

## Connect

Same endpoint and sign-in as the other MCP tools: `/api/v1/mcp`, with your dashboard Bearer token. The two tools appear only for users who have the `advisory.update` permission (the same permission as changing an advisory's status).

## `get_advisory_fix_plan`

Input: `advisory_id`. Read-only. Returns the summary, the ordered steps and how to verify. Each step has an id, text, kind (`auto`, `manual`, `external`), risk, whether it needs a reboot, and — for catalog actions on a device whose OS is known — the exact command and its rollback.

- Only six catalog actions become commands: `check.version`, `check.port`, `check.service`, `pkg.upgrade`, `firewall.block_port`, `service.stop_disable`. Everything else is shown as a manual or external step with the reason.
- Protected services and ports (SSH, firewall, EagleEye itself and similar) are never given a stop or block command.
- If the device OS is not reported by its agent, OS-specific steps are shown as external. EagleEye does not guess.
- An advisory from another company, or one that does not exist, returns "not found".

## `report_fix_step_result`

Input: `advisory_id`, `step_id`, `outcome` (`done`, `failed`, `skipped`), optional `run_id`, optional `note` (up to 300 characters).

- Records the result as audit evidence on a fix run (created on the first report). Reporting the same step again changes nothing; the first result stays.
- When every step has a result, the run shows "awaiting detection".
- **A report never closes an advisory.** An advisory closes only when EagleEye detects that the problem is gone, after the next scan of that device.

## Phase 2: the dashboard Solve panel and the local tool

Phase 2 lets you run catalog steps from the dashboard, on your own machine only. The browser talks to a small local program. EagleEye signs each step first.

- You open an advisory and start a run. EagleEye picks the target from the device's hostname and its agent.
- For each ticked step EagleEye signs a **grant**. A grant names one catalog action, its parameters, the target hostname and a 5-minute expiry.
- The local tool checks the signature with EagleEye's public key. It refuses a grant that is expired, replayed or meant for another machine.
- The Worker never receives command output. The browser reports only done, failed or skipped.
- A report is audit evidence. It never closes an advisory. The advisory closes only after the next scan finds the problem gone.
- Same rules as Phase 1: Solve must be on for the company, and the user needs `advisory.update`. High-risk steps also need the action name typed and a password or MFA code.

Routes are under `/api/v1/solve`: `GET /public-key`, `POST /advisories/:id/runs`, `POST /runs/:id/steps/:stepId/grant`, `POST /runs/:id/steps/:stepId/result`, `POST /runs/:id/cancel`, `POST /runs/:id/resume`.

How to install and run the local tool: `docs/solve-local-tool.md`.

## Not in this release

Remote hosts, macOS, `os.updates.apply` and `app.uninstall` are not built. See `docs/superpowers/specs/2026-12-19-advisory-solve-mcp-design.md`.
