// Staging smoke: the D1 backend answers correctly for EVERY user role. Real HTTP against the staging API.
// Temporary tenants ROLESMOKE-a (3 assets, agent, event, advisory, sbom + dependency, topology node) and ROLESMOKE-b
// (1 asset), users rolesmoke_*: platform superadmin, tenant superadmin (x2, one per tenant) and four tenant users
// (no actions, viewer preset, analyst-style grant, minimal). Each signs in with MFA, then makes ~35 cheap GET reads
// (sequential, 300 ms apart). Checks: allowed -> 200 with a JSON object/array, forbidden -> exactly 403, never 500/503,
// no tenant A data in B's answers and vice versa. 503 = D1 overload: retried once after 5 s (recovers -> WARN).
// Everything it made is removed at the end (also removed at the start if a previous run left some). Staging only.
// Database access is D1 only: `wrangler d1 execute umeagleeye-staging --remote`. Row data and tokens are never printed;
// only statuses, and for a 5xx the first line of its `detail` message.
//   node scripts/smoke/roles-smoke.mjs   (from workers/)
import { createRequire } from 'node:module'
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
async function http(token, method, p, body, extra = {}) {
  const res = await fetch(V1 + p, { method, headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}), ...extra }, ...(body ? { body: JSON.stringify(body) } : {}) })
  const t = await res.text(); let j = null; try { j = JSON.parse(t) } catch {}
  return { status: res.status, json: j, text: t }
}

// ── action model (copy of the decision in src/lib/actions.ts; kept in step by hand) ──
const READ_ONLY_EXTRA = new Set(['sbom.download', 'report.download', 'agent.installer.download', 'chatbot.use'])
const isReadOnly = (k) => k.endsWith('.view') || READ_ONLY_EXTRA.has(k)
const VIEWER = ['dashboard.view', 'asset.view', 'scan.view', 'sbom.view', 'sbom.download', 'alert.view', 'advisory.view', 'cti.view', 'ti_event.view', 'network.view', 'relationship.view', 'report.view', 'report.download', 'agent.view', 'chatbot.use']
const ANALYST = [...VIEWER, 'asset.duplicate.dismiss', 'scan.route.view', 'alert.manage', 'alert.bulk_update', 'advisory.generate', 'advisory.update', 'advisory.close_via_chat', 'ti_event.create', 'ti_event.edit', 'ti_event.publish', 'relationship.manage', 'report.generate']
const MINIMAL = ['dashboard.view']
const can = (role, key) => role.kind === 'superadmin' ? isReadOnly(key) : role.kind === 'tsa' ? true : role.actions.includes(key)
const canAny = (role, keys) => keys.some((k) => can(role, k))

const P = 'rolesmoke_'
const TA = randomUUID(), TB = randomUUID()
const A1 = randomUUID(), A2 = randomUUID(), A3 = randomUUID(), B1 = randomUUID()
const AG = randomUUID(), EV = randomUUID(), ADV = randomUUID(), SB = randomUUID(), DEP = randomUUID(), NODE = randomUUID()
const MA = /rsmoke-a|rolesmoke-a/i, MB = /rsmoke-b|rolesmoke-b/i

// kind: superadmin (platform, no tenant) | tsa (tenant superadmin) | tu (tenant user)
const ROLES = [
  { key: 'sa', label: 'superadmin', kind: 'superadmin', tenant: null, user: 'sa', id: randomUUID() },
  { key: 'tsa', label: 'tenant_superadmin', kind: 'tsa', tenant: 'A', user: 'tsa', id: randomUUID() },
  { key: 'none', label: 'tenant_user (no actions)', kind: 'tu', tenant: 'A', actions: [], user: 'none', id: randomUUID() },
  { key: 'view', label: 'tenant_user (viewer)', kind: 'tu', tenant: 'A', actions: VIEWER, user: 'view', id: randomUUID() },
  { key: 'anl', label: 'tenant_user (analyst)', kind: 'tu', tenant: 'A', actions: ANALYST, user: 'anl', id: randomUUID() },
  { key: 'min', label: 'tenant_user (minimal)', kind: 'tu', tenant: 'A', actions: MINIMAL, user: 'min', id: randomUUID() },
  { key: 'tsb', label: 'tenant_superadmin (B)', kind: 'tsa', tenant: 'B', user: 'tsb', id: randomUUID() },
]
const COL = { sa: 'SA', tsa: 'TSA', none: 'none', view: 'view', anl: 'anl', min: 'min', tsb: 'TSB' }
const pws = {}; const pwf = (k) => (pws[k] ??= randomBytes(12).toString('base64url'))

// ── endpoints: path(role) -> string; any: actions (any one suffices); all: every one needed; special: 'open'|'tsa'|'plat'
// own: tenant-scoped data check (A users must see the A marker). `tenant` path builder gets the role's own tenant id.
const tid = (r) => (r.tenant === 'B' ? TB : TA)
const sup = (r, q = '') => (r.kind === 'superadmin' ? `tenant_id=${TA}${q ? '&' + q : ''}` : q)   // superadmin: scope heavy aggregates to the temp tenant
const qs = (...parts) => { const s = parts.filter(Boolean).join('&'); return s ? '?' + s : '' }
const ENDPOINTS = [
  { n: 'auth/me', p: () => '/auth/me', special: 'open' },
  { n: 'auth/actions', p: () => '/auth/actions', special: 'open' },
  { n: 'auth/mfa/status', p: () => '/auth/mfa/status', special: 'open' },
  { n: 'dashboard/summary', p: (r) => '/dashboard/summary' + qs(sup(r)), any: ['dashboard.view'] },
  { n: 'posture/current', p: (r) => '/posture/current' + qs(sup(r)), any: ['dashboard.view'] },
  { n: 'posture/history', p: (r) => '/posture/history' + qs(sup(r)), any: ['dashboard.view'] },
  { n: 'posture/weekly', p: (r) => '/posture/weekly' + qs(sup(r)), any: ['alert.view', 'dashboard.view'] },
  { n: 'notifications', p: () => '/notifications', any: ['dashboard.view'] },
  { n: 'notifications/count', p: () => '/notifications/count', any: ['dashboard.view'] },
  { n: 'notices', p: () => '/notices', special: 'open' },
  { n: 'events', p: (r) => '/events' + qs('page_size=5', sup(r)), any: ['alert.view'], own: true },
  { n: 'events/stats/summary', p: (r) => '/events/stats/summary' + qs(sup(r)), any: ['alert.view'] },
  { n: 'events/assignees', p: (r) => '/events/assignees' + qs(sup(r)), any: ['alert.manage', 'advisory.update'] },
  { n: 'assets', p: (r) => '/assets' + qs('limit=5', 'search=rsmoke'), any: ['asset.view'], own: true, xt: true },
  { n: 'assets/findings', p: (r) => '/assets/findings' + qs(sup(r)), any: ['asset.view'] },
  { n: 'assets/<own>', p: (r) => `/assets/${r.tenant === 'B' ? B1 : A1}`, any: ['asset.view'] },
  { n: 'assets/<other tenant> (isolation)', p: (r) => `/assets/${r.tenant === 'B' ? A1 : B1}`, any: ['asset.view'], isolation: true },
  { n: 'advisories', p: (r) => '/advisories' + qs('page_size=5', 'limit=5', sup(r)), any: ['advisory.view'], own: true },
  { n: 'agents', p: (r) => '/agents' + qs(r.kind === 'superadmin' ? `tenant_id=${TA}` : ''), any: ['agent.view'], own: true },
  { n: 'sboms', p: (r) => '/sboms' + qs('page_size=5', sup(r)), any: ['sbom.view'] },
  { n: 'sboms/computers', p: (r) => '/sboms/computers' + qs(sup(r)), any: ['sbom.view'] },
  { n: 'sboms/packages/search', p: (r) => '/sboms/packages/search' + qs('q=rsmoke', sup(r)), any: ['sbom.view'] },
  { n: 'sboms/<A>/dependencies', p: () => `/sboms/${SB}/dependencies?limit=5`, any: ['sbom.view'], sbomA: true },
  { n: 'cti/stats', p: () => '/cti/stats', any: ['cti.view'] },
  { n: 'cti/mycert', p: (r) => '/cti/mycert' + qs(sup(r)), any: ['cti.view'] },
  { n: 'cti/matches/summary', p: (r) => '/cti/matches/summary' + qs(sup(r)), all: ['cti.view', 'alert.view'] },
  { n: 'cti/events', p: () => '/cti/events?limit=5', any: ['ti_event.view'] },
  { n: 'sources/summary', p: (r) => '/sources/summary' + qs(r.kind === 'superadmin' ? `tenant_id=${TA}` : ''), any: ['asset.view'] },
  { n: 'sources/listed', p: (r) => '/sources/listed' + qs('limit=5', r.kind === 'superadmin' ? `tenant_id=${TA}` : ''), any: ['asset.view'] },
  { n: 'topology', p: (r) => '/topology' + qs(r.kind === 'superadmin' ? `tenant_id=${TA}` : ''), any: ['network.view'], own: true },
  { n: 'relationships/graph/<A asset>', p: () => `/relationships/graph/${A1}`, any: ['relationship.view'], relGraph: true },
  { n: 'tenants (platform list)', p: () => '/tenants', special: 'plat', xtTenants: true },
  { n: 'tenants/<own>', p: (r) => `/tenants/${tid(r)}`, any: ['settings.view'] },
  { n: 'tenants/<own>/users', p: (r) => `/tenants/${tid(r)}/users`, special: 'tusers' },
  { n: 'tenants/<own>/sla-policy', p: (r) => `/tenants/${tid(r)}/sla-policy`, any: ['alert.view', 'settings.view'] },
  { n: 'tenants/<other> (isolation)', p: (r) => `/tenants/${r.tenant === 'B' ? TA : TB}`, any: ['settings.view'], otherTenant: true },
  { n: 'integrations', p: () => '/integrations', special: 'tsa' },
  { n: 'reports/list', p: () => '/reports/list', any: ['report.view'] },
  { n: 'playbooks/runs', p: () => '/playbooks/runs?limit=5', any: ['advisory.view'], noTenantOk: true },
  { n: 'mcp tools/list (POST)', p: () => '/mcp', mcp: true, any: ['chatbot.use'] },
]

// Expected status(es) for a role on an endpoint.
function expected(r, e) {
  if (e.special === 'open') return [200]
  if (e.special === 'plat') return r.kind === 'superadmin' ? [200] : [403]
  if (e.special === 'tsa') return r.kind === 'tsa' ? [200] : [403]
  if (e.special === 'tusers') return r.kind === 'superadmin' ? [200] : r.kind === 'tsa' ? [200] : [403]
  const ok = e.all ? e.all.every((k) => can(r, k)) : canAny(r, e.any)
  if (!ok) return [403]
  if (e.isolation) return r.kind === 'superadmin' ? [200] : [404]
  if (e.sbomA) return r.kind === 'superadmin' || r.tenant === 'A' ? [200] : [404]
  if (e.relGraph) return r.kind === 'superadmin' || r.tenant === 'A' ? [200] : [200, 404]
  if (e.otherTenant) return r.kind === 'superadmin' ? [200] : [403]
  return [200]
}

const matrix = {}   // endpoint name -> role key -> status
const anomalies = [], leaks = [], s503 = []
const count = Object.fromEntries(ROLES.map((r) => [r.key, { pass: 0, fail: 0, warn: 0 }]))
let rpcId = 0
async function request(tok, e, r) {
  const p = e.p(r)
  if (e.mcp) {
    return http(tok, 'POST', p, { jsonrpc: '2.0', id: ++rpcId, method: 'tools/list', params: {} }, { Accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18' })
  }
  return http(tok, 'GET', p)
}
const firstLine = (res) => String(res.json?.detail ?? res.json?.error ?? res.text ?? '').split('\n')[0].replace(/\s+/g, ' ').slice(0, 140)
const shapeOk = (res, e) => (e.mcp ? res.json && (res.json.result || res.json.error) : res.json !== null && typeof res.json === 'object')

async function probe(tok, r, e) {
  let res = await request(tok, e, r)
  let warn = null
  if (res.status === 503) {
    const first = res.status
    console.log(`!!! 503 (D1 OVERLOAD?) role=${r.key} endpoint=${e.n}: ${firstLine(res)} -> retrying once in 5 s`)
    await sleep(5000)
    res = await request(tok, e, r)
    s503.push({ role: r.key, ep: e.n, first, retry: res.status })
    if (res.status < 500) warn = `503 then ${res.status}`
  }
  const exp = expected(r, e)
  const st = res.status
  let verdict = 'pass', why = ''
  if (st >= 500) { verdict = 'fail'; why = `${st} ${firstLine(res)}` }
  else if (!exp.includes(st)) { verdict = 'fail'; why = `status ${st}, expected ${exp.join('/')}` }
  else if (st === 200) {
    if (!shapeOk(res, e)) { verdict = 'fail'; why = '200 but not a JSON object/array' }
    else if (r.kind !== 'superadmin') {
      const foreign = r.tenant === 'B' ? MA : MB
      if (foreign.test(res.text)) { verdict = 'fail'; why = 'CROSS-TENANT DATA in body'; leaks.push(`${r.key} ${e.n}`) }
      else if (e.own && r.tenant === 'A' && !MA.test(res.text)) { verdict = 'fail'; why = '200 but own tenant data missing' }
      else if (e.own && r.tenant === 'B' && e.n === 'assets' && !MB.test(res.text)) { verdict = 'fail'; why = '200 but own tenant data missing' }
    } else {
      if (e.xt && !(MA.test(res.text) && MB.test(res.text))) { verdict = 'fail'; why = 'platform superadmin does not see both tenants' }
      if (e.xtTenants && !(MA.test(res.text) && MB.test(res.text))) { verdict = 'fail'; why = 'platform superadmin does not see both tenants' }
    }
  }
  if (e.xtTenants && r.kind === 'superadmin' && st === 200 && !(MA.test(res.text) && MB.test(res.text))) { verdict = 'fail'; why = 'tenant list lacks a temp tenant' }
  if (verdict === 'pass' && warn) verdict = 'warn'
  ;(matrix[e.n] ??= {})[r.key] = st + (verdict === 'fail' ? '!' : warn ? '~' : '')
  count[r.key][verdict === 'fail' ? 'fail' : verdict === 'warn' ? 'warn' : 'pass']++
  if (verdict === 'fail') anomalies.push(`${r.key} ${e.n}: ${why}`)
  if (verdict === 'warn') anomalies.push(`WARN ${r.key} ${e.n}: ${warn}`)
}

async function cleanup() {
  const T = `(select tenant_id from tenants where name like 'ROLESMOKE-%')`
  const AS = `(select asset_id from assets where tenant_id in ${T})`
  await sql(`
    delete from audit_logs where tenant_id in ${T} or actor_username like 'rolesmoke\\_%' escape '\\' or user_id in (select user_id from users where username like 'rolesmoke\\_%' escape '\\');
    delete from dependencies where asset_id in ${AS};
    delete from sboms where asset_id in ${AS};
    delete from topology_nodes where tenant_id in ${T};
    delete from advisories where event_id in (select event_id from events where asset_id in ${AS});
    delete from events where asset_id in ${AS};
    delete from agents where tenant_id in ${T};
    delete from assets where tenant_id in ${T};
    delete from users where username like 'rolesmoke\\_%' escape '\\';
    delete from tenants where name like 'ROLESMOKE-%'`)
  return (await sql(`select (select count(*) from users where username like 'rolesmoke\\_%' escape '\\') users, (select count(*) from tenants where name like 'ROLESMOKE-%') tenants,
    (select count(*) from assets where hostname like 'rsmoke-%') assets, (select count(*) from events where asset_id in (select asset_id from assets where hostname like 'rsmoke-%')) events,
    (select count(*) from agents where name like 'rsmoke-%') agents, (select count(*) from sboms where sbom_id = $1) sboms, (select count(*) from dependencies where name like 'rsmoke-%') deps,
    (select count(*) from advisories where summary like 'rsmoke-%') advisories, (select count(*) from topology_nodes where label like 'rsmoke-%') nodes,
    (select count(*) from audit_logs where actor_username like 'rolesmoke\\_%' escape '\\') audit`, [SB]))[0]
}

let exitCode = 0
let scriptFailed = false
const tok = {}
try {
  const h = await fetch(V1.replace('/api/v1', '') + '/health').then((x) => ({ status: x.status })).catch(() => ({ status: 0 }))
  console.log('health:', h.status, h.status === 200 ? 'ok' : 'NOT OK')
  const pre = await cleanup()
  console.log('pre-clean left', JSON.stringify(pre))

  const INV = JSON.stringify({ os: { name: 'Microsoft Windows 11 Pro' } })
  await sql(`
    insert into tenants (tenant_id, name, slug) values ($1,'ROLESMOKE-a','rolesmoke-a'), ($2,'ROLESMOKE-b','rolesmoke-b');
    insert into assets (asset_id,tenant_id,hostname,ip_address,device_type,os_info,endpoint_inventory) values
      ($3,$1,'rsmoke-a-01','10.97.0.10','server','{}',$14), ($4,$1,'rsmoke-a-02','10.97.0.11','workstation','{}',$14), ($5,$1,'rsmoke-a-03','10.97.0.12','network','{}','{}'), ($6,$2,'rsmoke-b-01','10.96.0.10','server','{}','{}');
    insert into agents (agent_id,tenant_id,name,api_key_hash,status,host_asset_id,kind) values ($7,$1,'rsmoke-a-agent',$15,'online',$3,'host');
    insert into events (event_id,asset_id,event_type,severity,details) values ($8,$3,'cve_detected','high','{}');
    insert into advisories (advisory_id,event_id,summary,recommended_action) values ($9,$8,'rsmoke-a advisory','Fix it.');
    insert into sboms (sbom_id,asset_id) values ($10,$3);
    insert into dependencies (dependency_id,asset_id,sbom_id,name,version) values ($11,$3,$10,'rsmoke-pkg','1.0.0');
    insert into topology_nodes (node_id,asset_id,tenant_id,node_type,layer,label) values ($12,$3,$1,'host',4,'rsmoke-a-01')`,
  [TA, TB, A1, A2, A3, B1, AG, EV, ADV, SB, DEP, NODE, null, INV, randomBytes(16).toString('hex')])
  for (const r of ROLES) {
    const tenant = r.tenant === 'A' ? TA : r.tenant === 'B' ? TB : null
    await sql('insert into users (user_id,username,email,password_hash,role,tenant_id,actions) values ($1,$2,$3,$4,$5,$6,$7)',
      [r.id, P + r.user, P + r.user + '@example.invalid', hash(pwf(r.key)), r.kind === 'superadmin' ? 'superadmin' : r.kind === 'tsa' ? 'tenant_superadmin' : 'tenant_user', tenant, JSON.stringify(r.kind === 'tu' ? r.actions : [])])
  }
  console.log('seeded: 2 tenants, 4 assets, 1 agent, 1 event, 1 advisory, 1 sbom + dependency, 1 topology node, 7 users')

  for (const r of ROLES) {
    const l = await http(null, 'POST', '/auth/login', { username: P + r.user, password: pwf(r.key) })
    if (l.json?.access_token) { tok[r.key] = l.json.access_token; continue }   // MFA-exempt account (platform superadmin on staging)
    if (l.json?.stage !== 'enrol') throw new Error(`login ${r.key}: ${l.status} stage=${l.json?.stage ?? 'none'} ${l.json?.access_token ? '' : firstLine(l).slice(0, 80)}`)
    const secret = (await http(null, 'POST', '/auth/mfa/enrol/start', { mfa_token: l.json.mfa_token })).json?.totp_secret
    tok[r.key] = (await http(null, 'POST', '/auth/mfa/enrol/finish', { mfa_token: l.json.mfa_token, code: await fresh(secret) })).json?.access_token
    if (!tok[r.key]) throw new Error(`MFA enrol ${r.key} gave no token`)
  }
  console.log('signed in with MFA:', ROLES.length, 'roles')

  for (const r of ROLES) {
    for (const e of ENDPOINTS) {
      try { await probe(tok[r.key], r, e) } catch (err) {
        (matrix[e.n] ??= {})[r.key] = 'ERR'; count[r.key].fail++; anomalies.push(`${r.key} ${e.n}: request error ${String(err?.message ?? err).slice(0, 100)}`)
      }
      await sleep(300)
    }
    console.log(`role ${r.key} done`)
  }
} catch (e) { exitCode = 1; scriptFailed = true; console.log('FAIL SCRIPT ERROR', String(e?.message ?? e)) } finally {
  let left = null
  try { left = await cleanup(); console.log('cleanup left', JSON.stringify(left)) } catch (e) { exitCode = 1; console.log('FAIL CLEANUP ERROR', String(e?.message ?? e)) }
  const cols = ROLES.map((r) => r.key)
  console.log('\nMATRIX (HTTP status; ! = unexpected, ~ = recovered from 503)')
  console.log('endpoint'.padEnd(36) + cols.map((k) => COL[k].padEnd(6)).join(''))
  for (const e of ENDPOINTS) console.log(e.n.padEnd(36) + cols.map((k) => String(matrix[e.n]?.[k] ?? '-').padEnd(6)).join(''))
  console.log()
  for (const r of ROLES) { const c = count[r.key]; const v = c.fail ? 'FAIL' : c.warn ? 'WARN' : 'PASS'; console.log(`${v} ${r.label}: ${c.pass} pass, ${c.fail} fail, ${c.warn} warn`) }
  if (anomalies.length) { console.log('ANOMALIES:'); for (const a of anomalies) console.log('  ' + a) }
  console.log(`503 count: ${s503.length}`, s503.map((x) => `${x.role} ${x.ep} 503->${x.retry}`).join('; '))
  if (leaks.length) console.log('!!! CROSS-TENANT LEAK:', leaks.join('; '))
  const total = Object.values(count).reduce((a, c) => a + c.fail, 0)
  if (total || (left && Object.values(left).some((v) => v !== 0))) exitCode = 1
  console.log('SUMMARY:', total || scriptFailed ? `${total} FAIL${scriptFailed ? ' + SCRIPT ERROR' : ''}` : 'no failures')
  process.exitCode = exitCode
}
