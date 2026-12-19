// Staging end-to-end smoke for advisory verification playbooks (Project 3, Task 5). Runs through the
// real staging API and queue. Temporary tenants PBSMOKE-a / PBSMOKE-b, users pbsmoke_*, and one fake
// host agent row that no real agent uses (its jobs are completed by this script). Everything it made
// is removed at the end. Never run against production.
// Database access is D1 only: `wrangler d1 execute umeagleeye-staging --remote` (no Neon, no DATABASE_URL).
// Row data is never printed; a failed statement prints only its first error line with string literals removed.
//   node scripts/smoke/playbook-smoke.mjs   (from workers/)
import { createRequire } from 'node:module'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes, pbkdf2Sync } from 'node:crypto'
const require = createRequire(import.meta.url)
const { authenticator } = require('otplib')

const WORKERS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const WRANGLER = path.join(WORKERS, 'node_modules/wrangler/bin/wrangler.js')
const D1_CONFIG = path.join(WORKERS, 'scripts/d1/wrangler.d1.toml')
const D1_ENV = { ...process.env, WRANGLER_WRITE_LOGS: 'false' }
const NOW = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"
// $1, $2 ... become SQL literals (D1 takes one --command string); an array becomes a list: `in $1`.
const lit = (v) => v === null || v === undefined ? 'null' : Array.isArray(v) ? '(' + v.map(lit).join(',') + ')' : typeof v === 'number' ? String(v) : "'" + String(v).replace(/'/g, "''") + "'"
async function sql(text, params = []) {
  const command = text.replace(/\$(\d+)/g, (_, n) => lit(params[Number(n) - 1]))
  const r = spawnSync(process.execPath, [WRANGLER, 'd1', 'execute', (process.env.SMOKE_TARGET === 'production' ? 'umeagleeye-prod' : 'umeagleeye-staging'), '--remote', '--json', '--config', D1_CONFIG, '--command', command], { cwd: WORKERS, env: D1_ENV, encoding: 'utf8', maxBuffer: 1 << 28 })
  let out = null; try { out = JSON.parse(r.stdout) } catch {}
  if (r.status !== 0 || !Array.isArray(out)) {
    const line = String(r.stderr || r.stdout || r.error?.message || '').split('\n').find((l) => /error/i.test(l)) ?? 'wrangler failed'
    throw new Error('D1: ' + line.replace(/'[^']*'/g, "'…'").slice(0, 200))
  }
  return out.flatMap((x) => x.results ?? [])
}
const json = (v) => typeof v === 'string' ? JSON.parse(v) : v
const V1 = process.env.SMOKE_TARGET === 'production' ? 'https://umeagleeye-api.syntaxch404.workers.dev/api/v1' : 'https://umeagleeye-api-staging.syntaxch404.workers.dev/api/v1'
const hash = (p) => { const s = randomBytes(16); return s.toString('base64') + ':' + pbkdf2Sync(p, s, 100000, 32, 'sha256').toString('base64') }
const STEP = 30000
const code = (secret, ms = Date.now()) => authenticator.clone({ epoch: ms }).generate(secret)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
async function api(token, method, path, body) {
  const res = await fetch(V1 + path, { method, headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) })
  const t = await res.text(); let j = null; try { j = JSON.parse(t) } catch {}
  return { status: res.status, json: j }
}
const results = []
function check(name, ok, info = '') { results.push(ok); console.log(ok ? 'PASS' : 'FAIL', name, info) }
const lastStep = {}
async function fresh(secret) {
  while (lastStep[secret] !== undefined && Math.floor(Date.now() / STEP) <= lastStep[secret]) await sleep(STEP - (Date.now() % STEP) + 1500)
  lastStep[secret] = Math.floor(Date.now() / STEP)
  return code(secret)
}
const pws = {}; const pwf = (k) => (pws[k] ??= randomBytes(12).toString('base64url'))
const P = 'pbsmoke_'

const [{ tenant_id: TA }] = await sql("insert into tenants (name, slug) values ('PBSMOKE-a','pbsmoke-a') returning tenant_id")
const [{ tenant_id: TB }] = await sql("insert into tenants (name, slug) values ('PBSMOKE-b','pbsmoke-b') returning tenant_id")
try {
  const sec = {}, tok = {}
  const mk = (k, tid, role, actions) => sql('insert into users (username,email,password_hash,role,tenant_id,actions) values ($1,$2,$3,$4,$5,$6)', [P + k, P + k + '@example.invalid', hash(pwf(k)), role, tid, JSON.stringify(actions)])
  await mk('gen', TA, 'tenant_user', ['advisory.generate', 'advisory.view', 'alert.view'])
  await mk('view', TA, 'tenant_user', ['advisory.view', 'alert.view'])
  await mk('ownerb', TB, 'tenant_superadmin', [])
  for (const k of ['gen', 'view', 'ownerb']) {
    const l = await api(null, 'POST', '/auth/login', { username: P + k, password: pwf(k) })
    if (l.json?.stage !== 'enrol') throw new Error(`login ${k}: ${l.status} ${l.json?.stage}`)
    sec[k] = (await api(null, 'POST', '/auth/mfa/enrol/start', { mfa_token: l.json.mfa_token })).json?.totp_secret
    tok[k] = (await api(null, 'POST', '/auth/mfa/enrol/finish', { mfa_token: l.json.mfa_token, code: await fresh(sec[k]) })).json?.access_token
  }
  check('setup: 3 users signed in with MFA', Object.values(tok).filter(Boolean).length === 3)

  // Devices, the fake agent on WEB, alerts and advisories.
  const asset = async (tid, host, ip) => (await sql("insert into assets (tenant_id,hostname,ip_address,device_type,os_info) values ($1,$2,$3,'server','{}') returning asset_id", [tid, host, ip]))[0].asset_id
  const WEB = await asset(TA, 'web-pbsmoke-01', '10.97.0.10'), NOAG = await asset(TA, 'noag-pbsmoke-02', '10.97.0.20')
  const [{ agent_id: AG }] = await sql(`insert into agents (tenant_id,name,api_key_hash,status,last_heartbeat,host_asset_id,kind) values ($1,$2,$3,'online',${NOW},$4,'host') returning agent_id`, [TA, P + 'agent', randomBytes(16).toString('hex'), WEB])
  const event = async (a, type, d) => (await sql("insert into events (asset_id,event_type,severity,details) values ($1,$2,'high',$3) returning event_id", [a, type, JSON.stringify(d)]))[0].event_id
  const advisory = async (e) => (await sql("insert into advisories (event_id,summary,recommended_action) values ($1,'pbsmoke advisory','Fix it.') returning advisory_id", [e]))[0].advisory_id
  const eCve = await event(WEB, 'cve_detected', { package_name: 'openssl', package_version: '1.0.0', cve_id: 'CVE-2099-3333' }); const A_CVE = await advisory(eCve)
  const eCve2 = await event(WEB, 'cve_detected', { package_name: 'zlib', package_version: '1.2.0', cve_id: 'CVE-2099-4444' }); const A_CVE2 = await advisory(eCve2)
  const ePatch = await event(WEB, 'os_patch_missing', { kb: 'KB9999999' }); const A_PATCH = await advisory(ePatch)
  const eNoag = await event(NOAG, 'cve_detected', { package_name: 'openssl', package_version: '1.0.0', cve_id: 'CVE-2099-3333' }); const A_NOAG = await advisory(eNoag)
  const eNew = await event(WEB, 'new_device', {}); const A_NEW = await advisory(eNew)
  const eB = await event(await asset(TB, 'b-pbsmoke', '10.96.0.5'), 'cve_detected', { package_name: 'x', package_version: '1' }); const A_B = await advisory(eB)

  const start = (k, id) => api(tok[k], 'POST', '/playbooks/runs', { advisory_id: id })
  const getRun = async (id) => (await api(tok.gen, 'GET', '/playbooks/runs/' + id)).json
  async function until(id, pred, ms = 240000) {
    const t0 = Date.now(); let r
    while (Date.now() - t0 < ms) { r = await getRun(id); if (r && pred(r)) return r; await sleep(5000) }
    return r
  }
  const runJob = async (id) => (await sql("select scan_id, scan_type, agent_id from scan_results where json_extract(network_info,'$.playbook_run_id') = $1", [id]))
  const completeJob = (id, ago = '0 seconds') => sql(`update scan_results set status='completed', completed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now', $2) where json_extract(network_info,'$.playbook_run_id') = $1`, [id, '-' + ago])
  const setEvent = (e, status) => sql(`update events set status=$2, resolved_at = case when $2 = 'resolved' then ${NOW} else null end where event_id=$1`, [e, status])
  const advStatus = async (a) => (await sql('select status s from advisories where advisory_id=$1', [a]))[0].s
  const runCount = async () => (await sql('select count(*) n from playbook_runs where tenant_id in $1', [[TA, TB]]))[0].n

  // ── Refusals: nothing is written ───────────────────────────────
  let r = await start('view', A_CVE); check('view-only user cannot start -> 403', r.status === 403, String(r.status))
  r = await start('ownerb', A_CVE); check("another tenant's owner on tenant A advisory -> 404", r.status === 404, String(r.status))
  r = await start('gen', '3fa85f64-5717-4562-b3fc-2c963f66afa6'); check('unknown advisory -> 404', r.status === 404, String(r.status))
  r = await start('gen', A_NEW); check('new_device advisory -> 400 (a re-scan cannot verify it)', r.status === 400, `${r.status} ${r.json?.detail}`)
  r = await start('gen', 'not-a-uuid'); check('malformed advisory id -> 400', r.status === 400, String(r.status))
  check('no run rows written by refusals', await runCount() === 0)
  r = await api(tok.gen, 'GET', '/playbooks/runs?advisory_id=' + A_B); check("tenant A cannot list tenant B's runs (empty)", r.status === 200 && r.json?.runs?.length === 0, String(r.status))

  // ── No agent on the device: fails at the re-check, queues nothing ─
  r = await start('gen', A_NOAG); const runNoag = r.json?.run_id
  check('start on a device with no agent -> 201', r.status === 201, String(r.status))
  let run = await until(runNoag, (x) => x.status !== 'running')
  check('no agent -> run failed at step 1 with the plain reason', run?.status === 'failed' && /No EagleEye agent/.test(run?.error ?? ''), `${run?.status} ${run?.error}`)
  check('no agent -> 0 jobs queued', (await runJob(runNoag)).length === 0)

  // ── Still detected: never closes ─────────────────────────────────
  r = await start('gen', A_CVE); const run1 = r.json?.run_id
  check('start CVE playbook -> 201', r.status === 201, String(r.status))
  r = await start('gen', A_CVE); check('second start -> 409 with the same run id', r.status === 409 && r.json?.run_id === run1, `${r.status} ${r.json?.run_id}`)
  run = await until(run1, (x) => x.steps[0]?.status === 'done')
  const jobs1 = await runJob(run1)
  check('re-check queued one SBOM job on the device agent, traced to the run', jobs1.length === 1 && jobs1[0].scan_type === 'sbom' && jobs1[0].agent_id === AG, JSON.stringify(jobs1))
  check('playbook chosen from the alert type', run?.playbook_id === 'verify-package-cve', run?.playbook_id)
  await completeJob(run1, '4 minutes')
  run = await until(run1, (x) => x.status !== 'running')
  check('alert still open -> run ends still_detected', run?.status === 'completed' && run?.outcome === 'still_detected', `${run?.status} ${run?.outcome}`)
  check('still detected -> advisory stays open', await advStatus(A_CVE) === 'open')

  // ── Clear, approve with step-up, close ───────────────────────────
  r = await start('gen', A_CVE); const run2 = r.json?.run_id
  run = await until(run2, (x) => x.steps[0]?.status === 'done')
  await setEvent(eCve, 'resolved'); await completeJob(run2)
  run = await until(run2, (x) => x.status === 'waiting_approval')
  check('problem gone -> run waits for approval at step 4', run?.status === 'waiting_approval' && run?.current_step === 3, `${run?.status} ${run?.current_step}`)
  r = await api(tok.view, 'POST', `/playbooks/runs/${run2}/steps/3/approve`, { password: pwf('view'), code: await fresh(sec.view) })
  check('view-only user cannot approve -> 403', r.status === 403, String(r.status))
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run2}/steps/3/approve`, { password: pwf('gen'), code: '000000' })
  check('approve with a wrong code -> 401', r.status === 401, String(r.status))
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run2}/steps/3/approve`, { password: 'wrong-password', code: await fresh(sec.gen) })
  check('approve with a wrong password -> 401', r.status === 401, String(r.status))
  check('run still waits after refused approvals', (await getRun(run2))?.status === 'waiting_approval')
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run2}/steps/3/approve`, { password: pwf('gen'), code: await fresh(sec.gen), note: 'SBOM clean' })
  check('approve with password + fresh code -> 200', r.status === 200, `${r.status} ${r.json?.detail}`)
  run = await until(run2, (x) => x.status !== 'running')
  check('run completed with outcome closed', run?.status === 'completed' && run?.outcome === 'closed', `${run?.status} ${run?.outcome}`)
  check('advisory resolved', await advStatus(A_CVE) === 'resolved')
  check('timeline shows who approved', run?.steps[3]?.approval_by_name === P + 'gen' && run?.steps[3]?.approval_note === 'SBOM clean')
  const aud = (await sql("select action_type, new_state from audit_logs where tenant_id=$1 and (target_entity=$2 or target_entity=$3)", [TA, run2, A_CVE])).map((a) => ({ ...a, new_state: a.new_state ? json(a.new_state) : null }))
  check('audit: started, approved, advisory closed via playbook',
    ['playbook_run_started', 'playbook_gate_approved'].every((t) => aud.some((a) => a.action_type === t))
      && aud.some((a) => a.action_type === 'advisory_status_update' && a.new_state?.via === 'playbook' && a.new_state?.run_id === run2), JSON.stringify(aud.map((a) => a.action_type)))
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run2}/steps/3/approve`, { password: pwf('gen'), code: await fresh(sec.gen) })
  check('approve again -> 409', r.status === 409, String(r.status))

  // ── Problem back before the close: close refused ─────────────────
  r = await start('gen', A_PATCH); const run3 = r.json?.run_id
  run = await until(run3, (x) => x.steps[0]?.status === 'done')
  check('patch playbook queues an inventory job', (await runJob(run3))[0]?.scan_type === 'inventory' && run?.playbook_id === 'verify-windows-patch', run?.playbook_id)
  await setEvent(ePatch, 'resolved'); await completeJob(run3)
  run = await until(run3, (x) => x.status === 'waiting_approval')
  await setEvent(ePatch, 'open')
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run3}/steps/3/approve`, { password: pwf('gen'), code: await fresh(sec.gen) })
  run = await until(run3, (x) => x.status !== 'running')
  check('problem back before close -> outcome still_detected, nothing closed', r.status === 200 && run?.outcome === 'still_detected' && await advStatus(A_PATCH) === 'open', `${r.status} ${run?.outcome}`)

  // ── Advisory resolved by hand while waiting: nothing to close ────
  r = await start('gen', A_PATCH); const run4 = r.json?.run_id
  run = await until(run4, (x) => x.steps[0]?.status === 'done')
  await setEvent(ePatch, 'resolved'); await completeJob(run4)
  run = await until(run4, (x) => x.status === 'waiting_approval')
  await sql(`update advisories set status='resolved', resolved_at=${NOW} where advisory_id=$1`, [A_PATCH])
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run4}/steps/3/approve`, { password: pwf('gen'), code: await fresh(sec.gen) })
  run = await until(run4, (x) => x.status !== 'running')
  check('advisory resolved by hand -> outcome nothing_to_close', run?.outcome === 'nothing_to_close', `${r.status} ${run?.outcome}`)

  // ── Reject and cancel ────────────────────────────────────────────
  r = await start('gen', A_CVE2); const run5 = r.json?.run_id
  run = await until(run5, (x) => x.steps[0]?.status === 'done')
  await setEvent(eCve2, 'resolved'); await completeJob(run5)
  run = await until(run5, (x) => x.status === 'waiting_approval')
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run5}/steps/3/reject`, {})
  check('reject without a reason -> 400', r.status === 400, String(r.status))
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run5}/steps/3/reject`, { reason: 'Owner keeps it open for now' })
  run = await getRun(run5)
  check('reject -> run rejected, close step skipped, advisory open', r.status === 200 && run?.status === 'rejected' && run?.steps[4]?.status === 'skipped' && await advStatus(A_CVE2) === 'open', `${r.status} ${run?.status} ${run?.steps[4]?.status}`)
  r = await start('gen', A_CVE2); const run6 = r.json?.run_id
  r = await api(tok.view, 'POST', `/playbooks/runs/${run6}/cancel`); check('view-only user cannot cancel -> 403', r.status === 403, String(r.status))
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run6}/cancel`)
  run = await getRun(run6)
  check('cancel -> run cancelled', r.status === 200 && run?.status === 'cancelled', `${r.status} ${run?.status}`)
  r = await api(tok.gen, 'POST', `/playbooks/runs/${run6}/cancel`); check('cancel again -> 409', r.status === 409, String(r.status))
  const aud2 = await sql("select action_type from audit_logs where tenant_id=$1 and target_entity in $2", [TA, [run5, run6]])
  check('audit: rejected and cancelled', ['playbook_gate_rejected', 'playbook_run_cancelled'].every((t) => aud2.some((a) => a.action_type === t)))

  // ── Reading ──────────────────────────────────────────────────────
  r = await api(tok.view, 'GET', '/playbooks/runs?advisory_id=' + A_CVE)
  check('view-only user can read the timeline', r.status === 200 && r.json?.runs?.length === 2 && !('tenant_id' in r.json.runs[0]) && !('context' in r.json.runs[0]), String(r.status))
  r = await api(tok.ownerb, 'GET', '/playbooks/runs/' + run2); check("another tenant cannot read the run -> 404", r.status === 404, String(r.status))
  r = await api(null, 'GET', '/playbooks/runs'); check('no token -> 401', r.status === 401, String(r.status))
} catch (e) { check('SCRIPT ERROR', false, String(e?.stack ?? e)) } finally {
  await sql('delete from audit_logs where tenant_id in $1', [[TA, TB]])
  await sql(`delete from audit_logs where actor_username like 'pbsmoke\\_%' escape '\\' or user_id in (select user_id from users where username like 'pbsmoke\\_%' escape '\\')`)
  await sql('delete from scan_results where tenant_id in $1', [[TA, TB]])
  await sql('delete from playbook_runs where tenant_id in $1', [[TA, TB]])
  await sql(`delete from users where username like 'pbsmoke\\_%' escape '\\'`)
  await sql('delete from tenants where tenant_id in $1', [[TA, TB]])
  const left = await sql(`select (select count(*) from users where username like 'pbsmoke\\_%' escape '\\') u, (select count(*) from tenants where name like 'PBSMOKE-%') t,
    (select count(*) from assets where hostname like '%-pbsmoke%') a, (select count(*) from agents where name like 'pbsmoke\\_%' escape '\\') g,
    (select count(*) from playbook_runs where tenant_id in $1) r, (select count(*) from scan_results where tenant_id in $1) s`, [[TA, TB]])
  console.log('cleanup left', JSON.stringify(left[0]))
  console.log(`SUMMARY: ${results.filter(Boolean).length} pass, ${results.filter((x) => !x).length} fail`)
}
