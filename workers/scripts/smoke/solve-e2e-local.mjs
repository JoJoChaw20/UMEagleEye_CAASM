// Staging end-to-end check for Solve Phase 2 with a REAL local tool (tools/local-mcp) on this Windows laptop.
// It does what the dashboard panel does: start a run on the staging Worker, ask for a signed grant per step, hand the
// grant to the local tool (127.0.0.1) with the staging Origin and the local token, then report the result back.
// Steps: check.port {E2E_PORT} then firewall.block_port {E2E_PORT, tcp}. The tool must run ELEVATED (firewall rules need
// Administrator) and be started with --origin for E2E_ORIGIN. This script itself runs UNELEVATED.
// Staging only. Temporary tenant SLVE2E-a, user slve2e_admin, one asset (hostname = this machine), one agent, one
// advisory. Everything is removed at the end except the Windows firewall rule, whose removal command is printed.
// Tokens, grants, passwords and keys are never printed. Database access is D1 only (wrangler d1 execute --remote).
//   LOCAL_TOKEN=<token printed by the tool> node scripts/smoke/solve-e2e-local.mjs   (from workers/)
// Env: LOCAL_TOKEN (required), LOCAL_URL (default http://127.0.0.1:47831), E2E_PORT (default 47999),
//      E2E_ORIGIN (default https://staging.umeagleeye.pages.dev), SMOKE_TARGET (unset or "staging" only).
//   node scripts/smoke/solve-e2e-local.mjs --help
import { createRequire } from 'node:module'
import { spawnSync } from 'node:child_process'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes, randomUUID, pbkdf2Sync } from 'node:crypto'

if (process.argv.includes('--help') || process.argv.includes('-h')) {
  console.log(`solve-e2e-local.mjs: staging end-to-end check for Solve Phase 2 with the real local tool.
Env: LOCAL_TOKEN (required, never printed), LOCAL_URL (default http://127.0.0.1:47831), E2E_PORT (default 47999),
     E2E_ORIGIN (default https://staging.umeagleeye.pages.dev; the tool must allow it with --origin).
The local tool must be running ELEVATED on this machine. Run this script from an UNELEVATED shell, from workers/.`)
  process.exit(0)
}

const require = createRequire(import.meta.url)
const { authenticator } = require('otplib')

if (process.env.SMOKE_TARGET && process.env.SMOKE_TARGET !== 'staging') { console.error('Refusing: this check runs against staging only (SMOKE_TARGET=' + process.env.SMOKE_TARGET + ').'); process.exit(2) }
if (process.platform !== 'win32') { console.error('Refusing: this check drives the Windows firewall; run it on the Windows laptop.'); process.exit(2) }
const LOCAL_TOKEN = process.env.LOCAL_TOKEN
if (!LOCAL_TOKEN) { console.error('LOCAL_TOKEN is required (the token the local tool printed at start).'); process.exit(2) }
const LOCAL_URL = (process.env.LOCAL_URL || 'http://127.0.0.1:47831').replace(/\/+$/, '')
if (!/^http:\/\/(127\.0\.0\.1|localhost):\d{1,5}$/i.test(LOCAL_URL)) { console.error('LOCAL_URL must be a loopback address such as http://127.0.0.1:47831.'); process.exit(2) }
const E2E_PORT = Number(process.env.E2E_PORT || 47999)
if (!Number.isInteger(E2E_PORT) || E2E_PORT < 1024 || E2E_PORT > 65535) { console.error('E2E_PORT must be a whole number from 1024 to 65535.'); process.exit(2) }
const ORIGIN = (process.env.E2E_ORIGIN || 'https://staging.umeagleeye.pages.dev').replace(/\/+$/, '')

const WORKERS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const WRANGLER = path.join(WORKERS, 'node_modules/wrangler/bin/wrangler.js')
const D1_CONFIG = path.join(WORKERS, 'scripts/d1/wrangler.d1.toml')
const D1_ENV = { ...process.env, WRANGLER_WRITE_LOGS: 'false' }
const lit = (v) => v === null || v === undefined ? 'null' : Array.isArray(v) ? '(' + v.map(lit).join(',') + ')' : typeof v === 'number' ? String(v) : "'" + String(v).replace(/'/g, "''") + "'"
async function sql(text, params = []) {
  const command = text.replace(/\$(\d+)/g, (_, n) => lit(params[Number(n) - 1]))
  const r = spawnSync(process.execPath, [WRANGLER, 'd1', 'execute', 'umeagleeye-staging', '--remote', '--json', '--config', D1_CONFIG, '--command', command], { cwd: WORKERS, env: D1_ENV, encoding: 'utf8', maxBuffer: 1 << 28 })
  let out = null; try { out = JSON.parse(r.stdout) } catch {}
  if (r.status !== 0 || !Array.isArray(out)) {
    const line = String(r.stderr || r.stdout || r.error?.message || '').split('\n').find((l) => /error/i.test(l)) ?? 'wrangler failed'
    throw new Error('D1: ' + line.replace(/'[^']*'/g, "'…'").slice(0, 200))
  }
  return out.flatMap((x) => x.results ?? [])
}
const V1 = 'https://umeagleeye-api-staging.syntaxch404.workers.dev/api/v1'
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
  await sleep(400) // throttle
  const res = await fetch(V1 + p, { method, headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) })
  const t = await res.text(); let j = null; try { j = JSON.parse(t) } catch {}
  return { status: res.status, json: j }
}

// The local tool: node:http so Origin is sent as given (fetch may drop it) and Host is 127.0.0.1:<port>.
function localReq(method, p, body, { origin = ORIGIN, token = LOCAL_TOKEN } = {}) {
  return new Promise((resolve) => {
    const u = new URL(LOCAL_URL + p)
    const data = body === undefined ? null : JSON.stringify(body)
    const headers = { Origin: origin, 'x-eagleeye-token': token, ...(data ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {}) }
    const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method, headers, timeout: 150000 }, (res) => {
      const chunks = []; res.on('data', (c) => chunks.push(c))
      res.on('end', () => { let j = null; try { j = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch {}; resolve({ status: res.statusCode, json: j }) })
    })
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', () => resolve({ status: 0, json: null }))
    if (data) req.write(data)
    req.end()
  })
}
async function runOnLocal(grant) {
  const r = await localReq('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'run_catalog_action', arguments: { grant } } })
  let out = null; try { out = JSON.parse(r.json?.result?.content?.[0]?.text) } catch {}
  return { http: r.status, status: out?.status ?? null, detail: String(out?.detail ?? '').replace(/\s+/g, ' ').slice(0, 200), rpcError: !!r.json?.error }
}

// Unelevated PowerShell reads.
function ps(command) {
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command], { encoding: 'utf8', windowsHide: true })
  return { code: r.status, out: String(r.stdout ?? '').trim() }
}
const listenCount = () => Number(ps(`@(Get-NetTCPConnection -LocalPort ${E2E_PORT} -State Listen -ErrorAction SilentlyContinue).Count`).out)
const ruleCount = (name) => Number(ps(`@(Get-NetFirewallRule -DisplayName '${name}' -ErrorAction SilentlyContinue).Count`).out)
const RULE = `EagleEye block ${E2E_PORT}` // remediationCommands.ts: tcp -> "EagleEye block <port>" (udp adds " udp")
const REMOVE_CMD = `Remove-NetFirewallRule -DisplayName "${RULE}"`

const results = []
function check(name, ok, info = '') { results.push(ok); console.log(ok ? 'PASS' : 'FAIL', name, info) }
const P = 'slve2e_'
const pw = randomBytes(12).toString('base64url')
const HOST = os.hostname()
const TA = randomUUID(), UA = randomUUID(), AG = randomUUID(), AS = randomUUID(), EV = randomUUID(), AD = randomUUID()
const RUNIDS = []

const step = (id, text, kind, risk, action) => ({ id, text, kind, risk, ...(action ? { action } : {}) })
const CONTENT = { summary: 'slve2e advisory', why_now: null, verify: 'Re-scan the device.', rollback: null, confidence: 'high', sources: [], basis: 'solve e2e local', version: 1,
  steps: [
    step('e1', `Check that port ${E2E_PORT} is closed`, 'auto', 'low', { key: 'check.port', params: { port: E2E_PORT } }),
    step('e2', `Block inbound TCP port ${E2E_PORT}`, 'auto', 'medium', { key: 'firewall.block_port', params: { port: E2E_PORT, protocol: 'tcp' } }),
  ] }
const INV = JSON.stringify({ os: { name: 'Microsoft Windows 11 Pro' } })

let seeded = false
try {
  // Pre-flight, before anything is seeded.
  const l = listenCount()
  if (!Number.isFinite(l)) throw new Error('could not read listening ports with Get-NetTCPConnection')
  if (l > 0) { check(`preflight: nothing listens on ${E2E_PORT}`, false, `${l} listener(s); pick another E2E_PORT`); throw new Error('preflight failed') }
  const rr = ruleCount(`EagleEye block ${E2E_PORT}*`)
  if (!Number.isFinite(rr)) throw new Error('could not read firewall rules with Get-NetFirewallRule')
  if (rr > 0) { check(`preflight: no firewall rule "${RULE}*"`, false, `${rr} rule(s); remove with (as Administrator): ${REMOVE_CMD}`); throw new Error('preflight failed') }
  check('preflight: port free and no leftover firewall rule', true)

  // 1. Local tool health with the staging Origin.
  let r = await localReq('GET', '/health')
  check('1 local /health with staging Origin and token -> 200, hostname matches this machine', r.status === 200 && r.json?.ok === true && String(r.json?.hostname ?? '').toLowerCase().split('.')[0] === HOST.toLowerCase().split('.')[0], `${r.status} hostname_match=${String(r.json?.hostname ?? '').toLowerCase().split('.')[0] === HOST.toLowerCase().split('.')[0]}`)
  const elevated = r.json?.elevated === true
  check('1b local tool is elevated (needed for the firewall step)', elevated, String(elevated))
  if (r.status !== 200) throw new Error('local tool not reachable; start it elevated with --origin ' + ORIGIN)

  // Seed.
  seeded = true
  await sql(`
    insert into tenants (tenant_id, name, slug, solve_enabled) values ($1,'SLVE2E-a','slve2e-a',1);
    insert into assets (asset_id,tenant_id,hostname,ip_address,device_type,os_info,endpoint_inventory) values ($2,$1,$3,'10.96.0.10','server','{}',$4);
    insert into agents (agent_id,tenant_id,name,api_key_hash,status,host_asset_id) values ($5,$1,'slve2e-agent','x','online',$2);
    insert into events (event_id,asset_id,event_type,severity,details) values ($6,$2,'cve_detected','high','{}');
    insert into advisories (advisory_id,event_id,summary,recommended_action,content) values ($7,$6,'slve2e advisory','Fix it.',$8);
    insert into users (user_id,username,email,password_hash,role,tenant_id,actions) values ($9,'${P}admin','${P}admin@example.invalid',$10,'tenant_superadmin',$1,'[]')`,
  [TA, AS, HOST, INV, AG, EV, AD, JSON.stringify(CONTENT), UA, hash(pw)])

  const lg = await api(null, 'POST', '/auth/login', { username: P + 'admin', password: pw })
  if (lg.json?.stage !== 'enrol') throw new Error(`login: ${lg.status} ${lg.json?.stage}`)
  const secret = (await api(null, 'POST', '/auth/mfa/enrol/start', { mfa_token: lg.json.mfa_token })).json?.totp_secret
  const tok = (await api(null, 'POST', '/auth/mfa/enrol/finish', { mfa_token: lg.json.mfa_token, code: await fresh(secret) })).json?.access_token
  check('setup: tenant superadmin signed in with MFA, Solve on', !!tok)
  if (!tok) throw new Error('no access token')

  // 2. Start the run.
  r = await api(tok, 'POST', `/solve/advisories/${AD}/runs`)
  const RUN = r.json?.run_id; if (RUN) RUNIDS.push(RUN)
  const steps = r.json?.steps ?? []
  check('2 POST runs -> 200, target hostname is this machine, both steps local', r.status === 200 && !!RUN && String(r.json?.target?.hostname ?? '').toLowerCase() === HOST.toLowerCase() && steps.length === 2 && steps.every((s) => s.local === true) && steps[0].action_key === 'check.port' && steps[1].action_key === 'firewall.block_port', `${r.status} steps=${steps.map((s) => s.step_id + ':' + s.action_key + ':' + s.risk + ':local=' + s.local).join(',')}`)
  if (!RUN) throw new Error('no run')
  const needsStepUp = steps[1]?.risk === 'high'
  console.log(`INFO firewall.block_port risk=${steps[1]?.risk} step-up=${needsStepUp}`)

  // 3. Each step: grant, local tool, result.
  const grantBody = (s) => (s.risk === 'high' ? { confirm_name: s.action_key, password: pw, code: undefined } : {})
  let firstGrant = null
  for (const s of steps) {
    const body = grantBody(s)
    if (s.risk === 'high') body.code = await fresh(secret)
    r = await api(tok, 'POST', `/solve/runs/${RUN}/steps/${s.step_id}/grant`, body)
    const grant = r.json?.grant
    check(`3 ${s.step_id} (${s.action_key}) grant -> 200 with a grant`, r.status === 200 && typeof grant === 'string' && grant.length > 0, String(r.status))
    if (!grant) throw new Error('no grant for ' + s.step_id)
    if (s.step_id === steps[0].step_id) firstGrant = grant

    const out = await runOnLocal(grant)
    check(`3 ${s.step_id} local run -> done`, out.http === 200 && out.status === 'done', `http=${out.http} status=${out.status} detail="${out.detail}"`)

    const outcome = out.status === 'done' ? 'done' : 'failed'
    r = await api(tok, 'POST', `/solve/runs/${RUN}/steps/${s.step_id}/result`, { outcome, note: out.detail.slice(0, 300) || undefined })
    check(`3 ${s.step_id} result ${outcome} -> 200, recorded`, r.status === 200 && r.json?.recorded === true && r.json?.outcome === outcome, `${r.status} run_status=${r.json?.run_status}`)

    if (s.action_key === 'firewall.block_port') {
      const n = ruleCount(RULE)
      check(`3 ${s.step_id} firewall rule "${RULE}" now exists (read unelevated)`, n === 1, String(n))
    }
  }

  // 4. Replay of the first grant must be refused by the tool.
  const again = await runOnLocal(firstGrant)
  check('4 same grant sent again -> refused "already ran"', again.status === 'refused' && /already ran/.test(again.detail), `status=${again.status} detail="${again.detail}"`)

  // 5. Run state. The Worker has no GET for a run, so read it from D1.
  const st = (await sql('select status s from playbook_runs where run_id=$1', [RUN]))[0]?.s
  check('5 run status is awaiting_detection', st === 'awaiting_detection', String(st))
} catch (e) { check('SCRIPT ERROR', false, String(e?.message ?? e)) } finally {
  if (seeded) {
    try {
      await sql(`
        delete from audit_logs where tenant_id = $1 or user_id = $2 or actor_username like 'slve2e\\_%' escape '\\';
        delete from solve_grants where run_id in (select run_id from playbook_runs where tenant_id = $1);
        delete from playbook_run_steps where run_id in (select run_id from playbook_runs where tenant_id = $1);
        delete from playbook_runs where tenant_id = $1;
        delete from scan_results where tenant_id = $1 or subnet = $3;
        delete from advisories where advisory_id = $4;
        delete from events where event_id = $5;
        delete from agents where tenant_id = $1;
        delete from assets where tenant_id = $1;
        delete from users where username like 'slve2e\\_%' escape '\\';
        delete from tenants where tenant_id = $1`, [TA, UA, AS, AD, EV])
      const left = await sql(`select (select count(*) from users where username like 'slve2e\\_%' escape '\\') u, (select count(*) from tenants where tenant_id=$1) t,
        (select count(*) from assets where tenant_id=$1) a, (select count(*) from events where event_id=$2) e, (select count(*) from advisories where advisory_id=$3) adv,
        (select count(*) from agents where tenant_id=$1) ag, (select count(*) from solve_grants where run_id in (select run_id from playbook_runs where tenant_id=$1)) g,
        (select count(*) from playbook_runs where tenant_id=$1) r, (select count(*) from playbook_run_steps where run_id not in (select run_id from playbook_runs)) s,
        (select count(*) from scan_results where tenant_id=$1 or subnet=$4) sc,
        (select count(*) from audit_logs where tenant_id=$1 or actor_username like 'slve2e\\_%' escape '\\') au`, [TA, EV, AD, AS])
      console.log('cleanup left', JSON.stringify(left[0]))
    } catch (e) { check('CLEANUP ERROR', false, String(e?.message ?? e)) }
  }
  try {
    const n = ruleCount(RULE)
    if (n > 0) console.log(`NOTE firewall rule "${RULE}" still exists (it needs Administrator to remove). Run in an ELEVATED PowerShell:\n  ${REMOVE_CMD}`)
  } catch { /* best effort */ }
  console.log(`SUMMARY: ${results.filter(Boolean).length} pass, ${results.filter((x) => !x).length} fail`)
}
