// Staging end-to-end smoke for the Solve MCP tools (get_advisory_fix_plan, report_fix_step_result) and the
// per-tenant Solve switch. Real HTTP against the staging API. Also covers the Phase 2 /solve routes (public key, run, signed grant, result, rejections). Temporary tenants SLVSMOKE-a / SLVSMOKE-b, users
// slvsmoke_*, one asset/event/advisory per tenant. Everything it made is removed at the end. Never run against production.
// Database access is D1 only: `wrangler d1 execute umeagleeye-staging --remote` (no Neon, no DATABASE_URL).
// Row data and tokens are never printed; a failed statement prints only its first error line with string literals removed.
//   node scripts/smoke/solve-smoke.mjs   (from workers/)
import { createRequire } from 'node:module'
import { buildSync } from 'esbuild'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes, randomUUID, pbkdf2Sync } from 'node:crypto'
const require = createRequire(import.meta.url)
const { authenticator } = require('otplib')

const WORKERS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const WRANGLER = path.join(WORKERS, 'node_modules/wrangler/bin/wrangler.js')
const D1_CONFIG = path.join(WORKERS, 'scripts/d1/wrangler.d1.toml')
const D1_ENV = { ...process.env, WRANGLER_WRITE_LOGS: 'false' }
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
const V1 = process.env.SMOKE_TARGET === 'production' ? 'https://umeagleeye-api.syntaxch404.workers.dev/api/v1' : 'https://umeagleeye-api-staging.syntaxch404.workers.dev/api/v1'
const hash = (p) => { const s = randomBytes(16); return s.toString('base64') + ':' + pbkdf2Sync(p, s, 100000, 32, 'sha256').toString('base64') }
const STEP = 30000
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const lastStep = {}
async function fresh(secret) {
  while (lastStep[secret] !== undefined && Math.floor(Date.now() / STEP) <= lastStep[secret]) await sleep(STEP - (Date.now() % STEP) + 1500)
  lastStep[secret] = Math.floor(Date.now() / STEP)
  return authenticator.clone({ epoch: Date.now() }).generate(secret)
}
async function api(token, method, p, body) {
  const res = await fetch(V1 + p, { method, headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) })
  const t = await res.text(); let j = null; try { j = JSON.parse(t) } catch {}
  return { status: res.status, json: j }
}
// MCP over Streamable HTTP, stateless: tools/list and tools/call are sent directly.
let rpcId = 0
async function rpc(token, method, params = {}) {
  const res = await fetch(V1 + '/mcp', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18' },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }),
  })
  const t = await res.text(); let j = null; try { j = JSON.parse(t) } catch {}
  return { status: res.status, result: j?.result, rpcError: j?.error }
}
async function call(token, name, args) {
  const r = await rpc(token, 'tools/call', { name, arguments: args })
  let data = null; try { data = JSON.parse(r.result?.content?.[0]?.text) } catch {}
  return { status: r.status, isError: !!r.result?.isError, data, rpcError: r.rpcError }
}
let lastList = null
const names = async (token) => { lastList = await rpc(token, 'tools/list'); return (lastList.result?.tools ?? []).map((t) => t.name) }
const results = []
function check(name, ok, info = '') { results.push(ok); console.log(ok ? 'PASS' : 'FAIL', name, info) }
const pws = {}; const pwf = (k) => (pws[k] ??= randomBytes(12).toString('base64url'))
const P = 'slvsmoke_'
const TOOL_PLAN = 'get_advisory_fix_plan', TOOL_REPORT = 'report_fix_step_result'

const TA = randomUUID(), TB = randomUUID(), TENANTS = [TA, TB]
const UA = randomUUID(), UV = randomUUID(), UB = randomUUID()
const AGA = randomUUID(), EVP = randomUUID(), ADP = randomUUID(), RUNIDS = [randomUUID()]
const ASA = randomUUID(), ASB = randomUUID(), EVA = randomUUID(), EVB = randomUUID(), ADA = randomUUID(), ADB = randomUUID()

const step = (id, text, kind, risk, action) => ({ id, text, kind, risk, ...(action ? { action } : {}) })
const content = (summary, steps) => ({ summary, why_now: null, steps, verify: 'Re-scan the device.', rollback: null, confidence: 'high', sources: [], basis: 'solve smoke', version: 1 })
const CONTENT_A = content('slvsmoke advisory', [
  step('s1', 'Upgrade lodash to 4.17.21', 'auto', 'low', { key: 'pkg.upgrade', params: { manager: 'npm', package: 'lodash', version: '4.17.21' } }),
  step('s2', 'Block inbound TCP port 8080', 'auto', 'medium', { key: 'firewall.block_port', params: { port: 8080 } }),
  step('s3', 'Stop and disable sshd', 'auto', 'high', { key: 'service.stop_disable', params: { service: 'sshd' } }),
  step('s4', 'Ask the owner to review access by hand', 'manual', 'low'),
  step('s5', 'Block inbound UDP port 8081', 'auto', 'medium', { key: 'firewall.block_port', params: { port: 8081, protocol: 'udp' } }),
])
const CONTENT_B = content('slvsmoke advisory b', [step('b1', 'Block inbound TCP port 9090', 'auto', 'medium', { key: 'firewall.block_port', params: { port: 9090 } })])
const CONTENT_P = content('slvsmoke phase 2', [
  step('p1', 'Check that port 8443 is closed', 'auto', 'low', { key: 'check.port', params: { port: 8443 } }),
  step('p2', 'Check that port 8444 is closed', 'auto', 'low', { key: 'check.port', params: { port: 8444 } }),
])
const INV = JSON.stringify({ os: { name: 'Microsoft Windows 11 Pro' } })

try {
  // One batched seed command.
  await sql(`
    insert into tenants (tenant_id, name, slug) values ($1,'SLVSMOKE-a','slvsmoke-a'), ($2,'SLVSMOKE-b','slvsmoke-b');
    insert into assets (asset_id,tenant_id,hostname,ip_address,device_type,os_info,endpoint_inventory) values ($3,$1,'win-slvsmoke-01','10.95.0.10','server','{}',$9), ($4,$2,'b-slvsmoke-01','10.94.0.10','server','{}',$9);
    insert into events (event_id,asset_id,event_type,severity,details) values ($5,$3,'cve_detected','high','{}'), ($6,$4,'cve_detected','high','{}');
    insert into advisories (advisory_id,event_id,summary,recommended_action,content) values ($7,$5,'slvsmoke advisory','Fix it.',$10), ($8,$6,'slvsmoke advisory b','Fix it.',$11);
    insert into users (user_id,username,email,password_hash,role,tenant_id,actions) values
      ($12,'${P}admin','${P}admin@example.invalid',$15,'tenant_superadmin',$1,'[]'),
      ($13,'${P}view','${P}view@example.invalid',$16,'tenant_user',$1,'["advisory.view","chatbot.use"]'),
      ($14,'${P}adminb','${P}adminb@example.invalid',$17,'tenant_superadmin',$2,'[]')`,
  [TA, TB, ASA, ASB, EVA, EVB, ADA, ADB, INV, JSON.stringify(CONTENT_A), JSON.stringify(CONTENT_B), UA, UV, UB, hash(pwf('admin')), hash(pwf('view')), hash(pwf('adminb'))])

  const sec = {}, tok = {}
  for (const k of ['admin', 'view', 'adminb']) {
    const l = await api(null, 'POST', '/auth/login', { username: P + k, password: pwf(k) })
    if (l.json?.stage !== 'enrol') throw new Error(`login ${k}: ${l.status} ${l.json?.stage}`)
    sec[k] = (await api(null, 'POST', '/auth/mfa/enrol/start', { mfa_token: l.json.mfa_token })).json?.totp_secret
    tok[k] = (await api(null, 'POST', '/auth/mfa/enrol/finish', { mfa_token: l.json.mfa_token, code: await fresh(sec[k]) })).json?.access_token
  }
  check('setup: 3 users signed in with MFA', Object.values(tok).filter(Boolean).length === 3)

  const plan = (k, id = ADA) => call(tok[k], TOOL_PLAN, { advisory_id: id })
  const report = (k, step_id, outcome, id = ADA, extra = {}) => call(tok[k], TOOL_REPORT, { advisory_id: id, step_id, outcome, ...extra })

  // 1. Off by default
  let r = await plan('admin')
  check('1 switch off by default: plan refused, no plan data', r.isError && /Solve is off/.test(r.data?.error ?? '') && !r.data?.steps, `${r.status} ${r.data?.error}`)

  // 2. Switch endpoint
  r = await api(tok.adminb, 'PUT', `/tenants/${TA}/solve`, { enabled: true })
  check("2a other tenant's superadmin on tenant A -> 404", r.status === 404, String(r.status))
  r = await api(tok.view, 'PUT', `/tenants/${TA}/solve`, { enabled: true })
  check('2b view-only user -> 403', r.status === 403, String(r.status))
  check('2c switch still off after refusals', (await sql('select solve_enabled s from tenants where tenant_id=$1', [TA]))[0].s === 0)
  r = await api(tok.admin, 'PUT', `/tenants/${TA}/solve`, { enabled: true })
  check('2d tenant superadmin turns Solve on -> 200', r.status === 200 && r.json?.solve_enabled === true, String(r.status))

  // 3. tools/list
  const nAdmin = await names(tok.admin); const adminList = lastList; const nView = await names(tok.view)
  check('3a admin lists both Solve tools', nAdmin.includes(TOOL_PLAN) && nAdmin.includes(TOOL_REPORT), `${nAdmin.length} http=${adminList?.status} err=${JSON.stringify(adminList?.rpcError ?? null).slice(0, 120)}`)
  check('3b view-only user lists neither', nView.length > 0 && !nView.includes(TOOL_PLAN) && !nView.includes(TOOL_REPORT), String(nView.length))

  // 4. Fix plan
  r = await plan('admin')
  const steps = r.data?.steps ?? []
  const by = Object.fromEntries(steps.map((s) => [s.id, s]))
  check('4a plan returned for the Windows device', !r.isError && r.data?.os === 'windows' && steps.length === 5 && r.data?.status === 'open', `${r.data?.os} ${steps.length}`)
  check('4b firewall step has the Windows command', by.s2?.kind === 'auto' && JSON.stringify(by.s2?.command) === JSON.stringify(['New-NetFirewallRule -DisplayName "EagleEye block 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Block']), JSON.stringify(by.s2?.command))
  check('4c UDP firewall step has the UDP command', by.s5?.command?.[0] === 'New-NetFirewallRule -DisplayName "EagleEye block 8081 udp" -Direction Inbound -Protocol UDP -LocalPort 8081 -Action Block', JSON.stringify(by.s5?.command))
  check('4d protected service step is external, refused, no command', by.s3?.kind === 'external' && by.s3?.command === null && !!by.s3?.reason, `${by.s3?.kind} ${by.s3?.reason}`)
  check('4e manual step has no command', by.s4?.kind === 'manual' && by.s4?.command === null)
  check('4f package step carries a command', by.s1?.kind === 'auto' && Array.isArray(by.s1?.command) && by.s1.command.length > 0)

  // 5. Cross-tenant: tenant B asks for tenant A's advisory, switch off then on
  r = await plan('adminb')
  check("5a B (switch off) asking for A's advisory -> refused, no plan", r.isError && !r.data?.steps && !r.data?.advisory_id, r.data?.error)
  r = await api(tok.adminb, 'PUT', `/tenants/${TB}/solve`, { enabled: true })
  check('5b B turns its own switch on -> 200', r.status === 200, String(r.status))
  r = await plan('adminb')
  check("5c B (switch on) asking for A's advisory -> Advisory not found, no plan", r.isError && r.data?.error === 'Advisory not found' && !r.data?.steps, r.data?.error)
  r = await report('adminb', 's1', 'done')
  check("5d B reporting on A's advisory -> not found", r.isError && r.data?.error === 'Advisory not found', r.data?.error)

  // 6. Reporting
  r = await report('admin', 's1', 'done', ADA, { note: 'ok' })
  const RUN = r.data?.run_id
  check('6a first report s1 done -> recorded true', !r.isError && r.data?.recorded === true && r.data?.outcome === 'done' && !!RUN, JSON.stringify({ rec: r.data?.recorded, out: r.data?.outcome }))
  r = await report('admin', 's1', 'done', ADA, { note: 'ok' })
  check('6b identical repeat -> recorded false', !r.isError && r.data?.recorded === false && r.data?.outcome === 'done' && r.data?.run_id === RUN, JSON.stringify({ rec: r.data?.recorded, out: r.data?.outcome }))
  r = await report('admin', 's1', 'failed')
  check('6c different outcome -> recorded false, original kept', !r.isError && r.data?.recorded === false && r.data?.outcome === 'done', JSON.stringify({ rec: r.data?.recorded, out: r.data?.outcome }))
  r = await report('admin', 'no-such-step', 'done')
  check('6d unknown step_id -> error', r.isError && /not in the current fix plan/.test(r.data?.error ?? ''), r.data?.error)
  r = await report('admin', 'b1', 'done', ADB)
  check("6e A's user reporting on B's advisory -> not found", r.isError && r.data?.error === 'Advisory not found', r.data?.error)

  // 7. D1 evidence after the first step
  const cnt = async () => (await sql(`select
      (select count(*) from playbook_runs where tenant_id=$1 and playbook_id='mcp-fix') runs,
      (select count(*) from playbook_run_steps where run_id in (select run_id from playbook_runs where tenant_id=$1)) steps,
      (select count(*) from audit_logs where tenant_id=$1 and action_type='solve.fix_step_reported') audits,
      (select count(*) from audit_logs where tenant_id=$1 and action_type='solve.fix_step_reported' and json_extract(new_state,'$.step_id')='s1') audits_s1,
      (select count(*) from playbook_runs where tenant_id=$2) runs_b,
      (select status from playbook_runs where tenant_id=$1 and playbook_id='mcp-fix' limit 1) run_status,
      (select status from advisories where advisory_id=$3) adv`, [TA, TB, ADA]))[0]
  let c = await cnt()
  check('7a one mcp-fix run, one step row, one audit row for s1; nothing for B', c.runs === 1 && c.steps === 1 && c.audits === 1 && c.audits_s1 === 1 && c.runs_b === 0, JSON.stringify({ runs: c.runs, steps: c.steps, audits: c.audits, runs_b: c.runs_b }))
  check('7b run still running with a step outstanding, advisory open', c.run_status === 'running' && c.adv === 'open', `${c.run_status} ${c.adv}`)
  for (const s of ['s2', 's3', 's4', 's5']) {
    r = await report('admin', s, s === 's3' ? 'skipped' : 'done', ADA, { run_id: RUN })
    if (r.isError || r.data?.recorded !== true) check(`report ${s}`, false, r.data?.error)
  }
  c = await cnt()
  check('7c all 5 steps reported: 1 run, 5 steps, 5 audits, awaiting_detection', c.runs === 1 && c.steps === 5 && c.audits === 5 && c.run_status === 'awaiting_detection', JSON.stringify({ runs: c.runs, steps: c.steps, audits: c.audits, st: c.run_status }))
  check('7d advisory status unchanged (open) after every step reported', c.adv === 'open', c.adv)

  // 8. Switch off
  r = await api(tok.admin, 'PUT', `/tenants/${TA}/solve`, { enabled: false })
  check('8a turn Solve off -> 200', r.status === 200 && r.json?.solve_enabled === false, String(r.status))
  c = await cnt()
  const open = (await sql(`select count(*) n from playbook_runs where tenant_id=$1 and playbook_id='mcp-fix' and status in ('pending','running','waiting_approval','awaiting_detection')`, [TA]))[0].n
  check('8b tenant A open mcp-fix runs are cancelled', open === 0 && c.run_status === 'cancelled', `${open} ${c.run_status}`)
  r = await plan('admin')
  check('8c plan refused again', r.isError && /Solve is off/.test(r.data?.error ?? '') && !r.data?.steps, r.data?.error)
  r = await report('admin', 's1', 'done')
  check('8d report refused too', r.isError && /Solve is off/.test(r.data?.error ?? ''), r.data?.error)
  const sw = await sql(`select json_extract(new_state,'$.enabled') e from audit_logs where tenant_id=$1 and action_type='tenant.solve_enabled.set' order by timestamp`, [TA])
  check('8e audit rows for both switch changes (on, off)', sw.length === 2 && sw.filter((x) => x.e === 1).length === 1 && sw.filter((x) => x.e === 0).length === 1, String(sw.length))
  check('8f advisory still open after switching off', (await cnt()).adv === 'open')
  // 9. Phase 2: signed grants, results, rejections (routes under /solve)
  const GRANT_LIB = buildSync({ entryPoints: [path.join(WORKERS, 'src/lib/solveGrant.ts')], bundle: true, write: false, format: 'esm', platform: 'node', logLevel: 'silent' }).outputFiles[0].text
  const { verifyGrant } = await import('data:text/javascript;base64,' + Buffer.from(GRANT_LIB).toString('base64'))
  await sql(`
    insert into agents (agent_id,tenant_id,name,api_key_hash,status,host_asset_id) values ($1,$2,'slvsmoke-agent','x','online',$3);
    insert into events (event_id,asset_id,event_type,severity,details) values ($4,$3,'cve_detected','high','{}');
    insert into advisories (advisory_id,event_id,summary,recommended_action,content) values ($5,$4,'slvsmoke phase 2','Fix it.',$6)`,
  [AGA, TA, ASA, EVP, ADP, JSON.stringify(CONTENT_P)])
  r = await api(tok.admin, 'PUT', `/tenants/${TA}/solve`, { enabled: true })
  check('9a switch back on for tenant A', r.status === 200 && r.json?.solve_enabled === true, String(r.status))
  r = await api(tok.admin, 'GET', '/solve/public-key')
  const PEM = r.json?.public_key_pem
  check('9b GET /solve/public-key -> 200 with a PEM', r.status === 200 && /^-----BEGIN PUBLIC KEY-----/.test(PEM ?? ''), String(r.status))
  r = await api(tok.view, 'POST', `/solve/advisories/${ADP}/runs`)
  check('9c user without advisory.update: start run -> 403', r.status === 403, String(r.status))
  r = await api(tok.admin, 'POST', `/solve/advisories/${ADP}/runs`)
  const RP = r.json?.run_id; if (RP) RUNIDS.push(RP)
  const ps = r.json?.steps ?? []
  check('9d start run -> 200, target hostname, first step local', r.status === 200 && !!RP && r.json?.target?.hostname === 'win-slvsmoke-01' && ps.length === 2 && ps[0].step_id === 'p1' && ps[0].local === true && ps[0].action_key === 'check.port', `${r.status} ${ps.length} ${r.json?.target?.hostname}`)
  r = await api(tok.view, 'POST', `/solve/runs/${RP}/steps/p1/grant`, {})
  check('9e user without advisory.update: grant -> 403', r.status === 403, String(r.status))
  r = await api(tok.adminb, 'POST', `/solve/runs/${RP}/steps/p1/grant`, {})
  check("9f other tenant's run: grant -> 404", r.status === 404, String(r.status))
  r = await api(tok.adminb, 'POST', `/solve/runs/${RP}/steps/p1/result`, { outcome: 'done' })
  check("9g other tenant's run: result -> 404", r.status === 404, String(r.status))
  r = await api(tok.adminb, 'POST', `/solve/runs/${RP}/cancel`)
  check("9h other tenant's run: cancel -> 404", r.status === 404, String(r.status))
  r = await api(tok.admin, 'POST', `/solve/runs/${RP}/steps/p1/grant`, {})
  const v = r.json?.grant ? await verifyGrant(r.json.grant, PEM, new Date()) : null
  check('9i grant for first local step -> 200, signature verifies with the public key', r.status === 200 && v?.ok === true && v.grant.run_id === RP && v.grant.step_id === 'p1' && v.grant.action_key === 'check.port' && v.grant.target?.hostname === 'win-slvsmoke-01' && v.grant.params?.port === 8443, `${r.status} ${v?.ok} ${v?.reason ?? ''}`)
  r = await api(tok.admin, 'POST', `/solve/runs/${RP}/steps/p1/grant`, {})
  check('9j second grant for the same step -> 409', r.status === 409 && !r.json?.grant, String(r.status))
  r = await api(tok.admin, 'POST', `/solve/runs/${RP}/steps/p1/result`, { outcome: 'done' })
  check('9k result done -> 200, recorded true', r.status === 200 && r.json?.recorded === true && r.json?.outcome === 'done', `${r.status} ${r.json?.recorded}`)
  r = await api(tok.admin, 'POST', `/solve/runs/${RP}/steps/p1/result`, { outcome: 'done' })
  check('9l second result for the same step -> 200, recorded false', r.status === 200 && r.json?.recorded === false, `${r.status} ${r.json?.recorded}`)
  r = await api(tok.admin, 'POST', `/solve/runs/${RP}/steps/p2/grant`, {})
  check('9m grant for the next step -> 200', r.status === 200 && !!r.json?.grant, String(r.status))
  const g = (await sql('select count(*) n from solve_grants where run_id=$1', [RP]))[0].n
  check('9n two grant rows stored, no more', g === 2, String(g))
  r = await api(tok.admin, 'PUT', `/tenants/${TA}/solve`, { enabled: false })
  check('9o switch off -> 200', r.status === 200 && r.json?.solve_enabled === false, String(r.status))
  const rs = (await sql('select status s from playbook_runs where run_id=$1', [RP]))[0]?.s
  check('9p the run was cancelled', rs === 'cancelled', rs)
  r = await api(tok.admin, 'POST', `/solve/runs/${RP}/steps/p2/result`, { outcome: 'done' })
  check('9q switch off: result -> 403 Solve is off', r.status === 403 && /Solve is off/.test(r.json?.detail ?? ''), `${r.status} ${r.json?.detail}`)
  r = await api(tok.admin, 'POST', `/solve/advisories/${ADP}/runs`)
  check('9r switch off: start run -> 403 Solve is off', r.status === 403 && /Solve is off/.test(r.json?.detail ?? ''), `${r.status} ${r.json?.detail}`)
} catch (e) { check('SCRIPT ERROR', false, String(e?.message ?? e)) } finally {
  try {
    await sql(`
      delete from audit_logs where tenant_id in ($1,$2) or user_id in ($3,$4,$5) or actor_username like 'slvsmoke\\_%' escape '\\';
      delete from solve_grants where run_id in (select run_id from playbook_runs where tenant_id in ($1,$2));
      delete from playbook_run_steps where run_id in (select run_id from playbook_runs where tenant_id in ($1,$2));
      delete from playbook_runs where tenant_id in ($1,$2);
      delete from advisories where advisory_id in ($6,$7,$10);
      delete from events where event_id in ($8,$9,$11);
      delete from agents where tenant_id in ($1,$2);
      delete from assets where tenant_id in ($1,$2);
      delete from users where username like 'slvsmoke\\_%' escape '\\';
      delete from tenants where tenant_id in ($1,$2)`, [TA, TB, UA, UV, UB, ADA, ADB, EVA, EVB, ADP, EVP])
    const left = await sql(`select (select count(*) from users where username like 'slvsmoke\\_%' escape '\\') u, (select count(*) from tenants where name like 'SLVSMOKE-%') t,
      (select count(*) from assets where hostname like '%-slvsmoke-%') a, (select count(*) from events where event_id in ($2,$3,$6)) e, (select count(*) from advisories where advisory_id in ($4,$5,$7)) adv,
      (select count(*) from agents where tenant_id in $1) ag, (select count(*) from solve_grants where run_id in $8) g,
      (select count(*) from playbook_runs where tenant_id in $1) r, (select count(*) from playbook_run_steps where run_id not in (select run_id from playbook_runs)) s,
      (select count(*) from audit_logs where tenant_id in $1 or actor_username like 'slvsmoke\\_%' escape '\\') au`, [TENANTS, EVA, EVB, ADA, ADB, EVP, ADP, RUNIDS])
    console.log('cleanup left', JSON.stringify(left[0]))
  } catch (e) { check('CLEANUP ERROR', false, String(e?.message ?? e)) }
  console.log(`SUMMARY: ${results.filter(Boolean).length} pass, ${results.filter((x) => !x).length} fail`)
}
