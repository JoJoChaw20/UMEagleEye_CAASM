// Shared helpers for the knowledge-graph QA and stress scripts (seed-test, qa, stress).
//
// Target guard: every script calls guardTarget() first. It refuses to start unless the API is the
// staging Worker and the database is the staging D1 (umeagleeye-staging, never umeagleeye-prod).
// Nothing here can be pointed anywhere else: there is no flag or variable for it.
// Queries run through `wrangler d1 execute umeagleeye-staging --remote` (scripts/d1/wrangler.d1.toml);
// parameters are rendered as SQL literals, since wrangler takes no bound parameters.
// Credentials stay in an OS temp file (see STATE_DIR) and never reach log.txt.
import { authenticator } from 'otplib'
import { build } from 'esbuild'
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { pbkdf2Sync, randomBytes } from 'node:crypto'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { ROOT, die } from '../db/lib.mjs'

export const STAGING_API = 'https://umeagleeye-api-staging.syntaxch404.workers.dev'
export const STAGING_API_HOST = new URL(STAGING_API).host
export const V1 = `${STAGING_API}/api/v1`
export const REPO = path.resolve(ROOT, '..')
export const LOG_FILE = path.join(REPO, 'log.txt')
export const MARKER = 'KGTEST-'
export const AI_CAP = 200
export const STATE_DIR = process.env.KG_TEST_STATE_DIR || path.join(os.tmpdir(), 'umeagleeye-kg-test')
const CREDS = path.join(STATE_DIR, 'creds.json')
const SEED = path.join(STATE_DIR, 'seed.json')
const BUDGET = path.join(STATE_DIR, 'ai-budget.json')

// Anything that looks like a way to re-point the scripts is refused, not ignored.
const OVERRIDE_ARGS = /^--(api|url|host|db|database|target|env|staging|prod|production)\b/i
const OVERRIDE_ENV = ['API_URL', 'KG_API', 'KG_API_URL', 'KG_API_HOST', 'UMEAGLEEYE_API', 'KG_TARGET', 'KG_DB', 'KG_DATABASE_URL']

function refuse(msg) {
  console.error(`\nREFUSED: ${msg}`)
  console.error('These scripts only run against staging, and take no target override.')
  process.exit(2)
}

const STAGING_D1 = 'umeagleeye-staging'
const STAGING_D1_ID = '62a0a8c9-a87c-4d0c-8050-409d30208cb7'
const PROD_D1 = 'umeagleeye-prod'
const PROD_D1_ID = '92069b52-767a-4a5a-834f-ab189880f8a3'
const WORKERS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const D1_CONFIG = path.join(WORKERS_DIR, 'scripts/d1/wrangler.d1.toml')
/** Above this many characters a statement goes through --file (Windows caps a command line near 32 K). */
const COMMAND_CHARS = 7000

/** One SQL literal. Arrays and objects become JSON text (read them with json_each / json_extract). */
export function sqlLiteral(v) {
  if (v === null || v === undefined) return 'NULL'
  if (typeof v === 'boolean') return v ? '1' : '0'
  if (typeof v === 'number') { if (!Number.isFinite(v)) throw new Error('non-finite number parameter'); return String(v) }
  if (typeof v === 'bigint') return String(v)
  if (v instanceof Date) return `'${v.toISOString()}'`
  const s = typeof v === 'string' ? v : JSON.stringify(v)
  if (s.includes('\u0000')) throw new Error('NUL in a parameter')
  return `'${s.replace(/'/g, "''")}'`
}

/** Replaces ?N, $N and bare ? placeholders outside quoted text with literals of `params`. */
export function renderSql(text, params = []) {
  let out = '', i = 0, next = 0, used = false
  while (i < text.length) {
    const ch = text[i]
    if (ch === "'" || ch === '"' || ch === '`') {
      const end = text.indexOf(ch, i + 1)
      const stop = end < 0 ? text.length : end + 1
      out += text.slice(i, stop); i = stop; continue
    }
    if (ch === '-' && text[i + 1] === '-') { const nl = text.indexOf('\n', i); const stop = nl < 0 ? text.length : nl; out += text.slice(i, stop); i = stop; continue }
    if (ch === '?' || (ch === '$' && /\d/.test(text[i + 1] ?? ''))) {
      const m = /^\d+/.exec(text.slice(i + 1))
      const idx = m ? Number(m[0]) - 1 : next++
      if (ch === '$' && !m) { out += ch; i++; continue }
      if (idx < 0 || idx >= params.length) throw new Error(`SQL placeholder ${ch}${m?.[0] ?? ''} has no parameter`)
      out += sqlLiteral(params[idx]); used = true; i += 1 + (m ? m[0].length : 0); continue
    }
    out += ch; i++
  }
  if (params.length && !used) throw new Error('parameters given but the SQL has no placeholder')
  return out
}

let d1Lib = null
async function loadD1Lib() {
  if (d1Lib) return d1Lib
  const dir = mkdtempSync(path.join(os.tmpdir(), 'kg-d1lib-'))
  try {
    const out = path.join(dir, 'lib.mjs')
    const src = (p) => JSON.stringify(path.join(WORKERS_DIR, 'src/db/d1copy', p).replace(/\\/g, '/'))
    await build({ stdin: { contents: `export { runWranglerWith } from ${src('runner.ts')}\nexport { parseD1Json } from ${src('wrangler.ts')}`, resolveDir: WORKERS_DIR, loader: 'ts' },
      bundle: true, platform: 'node', format: 'esm', outfile: out, logLevel: 'error' })
    d1Lib = await import(pathToFileURL(out).href)
    return d1Lib
  } finally { rmSync(dir, { recursive: true, force: true }) }
}

/** Runs one statement on the staging D1 and returns its rows (writes return [] or their RETURNING rows). */
async function d1Query(text, params = []) {
  const { runWranglerWith, parseD1Json } = await loadD1Lib()
  const rendered = renderSql(text, params)
  let tmp = null
  const args = ['d1', 'execute', STAGING_D1, '--remote', '--json']
  if (rendered.length <= COMMAND_CHARS) args.push('--command', rendered)
  else {
    tmp = mkdtempSync(path.join(os.tmpdir(), 'kg-d1sql-'))
    const f = path.join(tmp, 'q.sql')
    writeFileSync(f, `${rendered.trim().replace(/;?\s*$/, '')};\n`)
    args.push('--file', f)
  }
  try {
    const r = runWranglerWith(spawnSync, WORKERS_DIR, D1_CONFIG, args)
    if (!r.ok) throw new Error(`D1 query failed: ${scrub(r.out.split(/\r?\n/).filter(Boolean).slice(-4).join(' | ')).slice(0, 400)}`)
    if (tmp) return []
    const rows = parseD1Json(r.raw)
    if (!rows) throw new Error('D1 query returned no result')
    return rows
  } finally { if (tmp) rmSync(tmp, { recursive: true, force: true }) }
}

export function guardTarget() {
  for (const a of process.argv.slice(2)) if (OVERRIDE_ARGS.test(a)) refuse(`target override argument "${a.split('=')[0]}" is not allowed.`)
  for (const v of OVERRIDE_ENV) if (process.env[v]) refuse(`environment variable ${v} is set; a target override is not allowed.`)
  if (process.env.DATABASE_URL) delete process.env.DATABASE_URL
  if (process.env.DB_TARGET) delete process.env.DB_TARGET
  if (new URL(STAGING_API).host !== 'umeagleeye-api-staging.syntaxch404.workers.dev') refuse('the API constant is not the staging Worker.')
  if (STAGING_D1 === PROD_D1 || STAGING_D1_ID === PROD_D1_ID) refuse('the database constant is production.')
  // The tools config must map umeagleeye-staging to the staging id, never to production's.
  const cfg = readFileSync(D1_CONFIG, 'utf8')
  const block = cfg.split('[[d1_databases]]').find(b => new RegExp(`database_name\\s*=\\s*"${STAGING_D1}"`).test(b)) ?? ''
  if (!block.includes(`"${STAGING_D1_ID}"`) || block.includes(PROD_D1_ID)) refuse(`${D1_CONFIG} does not map ${STAGING_D1} to the staging database id.`)
  return { sql: d1Query, query: d1Query, db: `D1 ${STAGING_D1}`, dbHost: STAGING_D1 }
}

/** The staging database carries a marker table; a final check before any write. */
export async function assertStagingBranch(query) {
  const [{ n }] = await query(`SELECT count(*) AS n FROM sqlite_master WHERE type = 'table' AND name = 'staging_marker'`)
  if (!n) refuse('no staging_marker table on this database.')
  const [{ value }] = await query(`SELECT value FROM staging_marker LIMIT 1`)
  if (value !== 'staging') refuse(`staging_marker holds "${value}", expected "staging".`)
}

// ── temp state (never in the repo) ──────────────────────────────

export function ensureState() { mkdirSync(STATE_DIR, { recursive: true }) }
const readJson = (f, fallback) => (existsSync(f) ? JSON.parse(readFileSync(f, 'utf8')) : fallback)
const writeJson = (f, v) => { ensureState(); writeFileSync(f, JSON.stringify(v, null, 1), { mode: 0o600 }) }

export const loadCreds = () => readJson(CREDS, null)
export const saveCreds = (c) => writeJson(CREDS, c)
export const loadSeed = () => readJson(SEED, null)
export const saveSeed = (s) => writeJson(SEED, s)
export function clearState() {
  for (const f of [CREDS, SEED]) if (existsSync(f)) rmSync(f)
}

/** Hashes a password the way lib/auth.ts hashPassword does: PBKDF2-SHA256, 100000 rounds, salt:hash in base64. */
export function hashPassword(password) {
  const salt = randomBytes(16)
  const hash = pbkdf2Sync(password, salt, 100_000, 32, 'sha256')
  return `${salt.toString('base64')}:${hash.toString('base64')}`
}

export const randomPassword = () => `Kg${randomBytes(18).toString('base64url')}9!`

// ── AI budget: one persisted count across every script of the run ──

function loadBudget() { return readJson(BUDGET, { cap: AI_CAP, spent: 0, entries: [] }) }
function saveBudget(b) { writeJson(BUDGET, b) }
export function budgetSpent() { return loadBudget().spent }

/** Holds `n` model calls before work starts. Refuses (throws) when the cap would be passed. */
export function reserveAi(n, why) {
  const b = loadBudget()
  if (b.spent + n > AI_CAP) throw new AiCapReached(`AI cap ${AI_CAP}: spent ${b.spent}, need ${n} for ${why}`)
  b.spent += n
  b.entries.push({ at: new Date().toISOString(), n, why, reserved: true })
  saveBudget(b)
  return { n, why }
}

/** Releases a reservation down to the honest figure (never more than was held). */
export function settleAi(ticket, actual) {
  const b = loadBudget()
  const used = Math.min(ticket.n, Math.max(0, actual))
  b.spent += used - ticket.n
  b.entries.push({ at: new Date().toISOString(), n: used, why: `${ticket.why} (settled)`, reserved: false })
  saveBudget(b)
}

export class AiCapReached extends Error {}

// ── API calls ───────────────────────────────────────────────────

export async function api(token, method, route, body, extraHeaders = {}) {
  const t0 = Date.now()
  const res = await fetch(`${V1}${route}`, {
    method,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...extraHeaders },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  })
  const ms = Date.now() - t0
  const text = await res.text()
  let json = null
  try { json = text ? JSON.parse(text) : null } catch { /* not JSON */ }
  return { status: res.status, json, text, ms }
}

// Sign-in needs MFA for every account: the password gives an mfa_token (stage "verify"), and a code
// from the seeded TOTP secret (creds file only) gives the access token. The server takes one code per
// 30-second step per account and counts a reused step as a failed attempt, so a second sign-in of the
// same account in this process waits for the next step.
const STEP_MS = 30_000
const lastStep = new Map()

/** A fresh TOTP code for `secret`, never in a step this process already used for `username`. */
export async function nextTotpCode(username, secret) {
  let step = Math.floor(Date.now() / STEP_MS)
  if ((lastStep.get(username) ?? -1) >= step) {
    await sleep((step + 1) * STEP_MS - Date.now() + 250)
    step = Math.floor(Date.now() / STEP_MS)
  }
  // Too close to the end of a step: wait for the next, so the server sees the same step.
  if ((step + 1) * STEP_MS - Date.now() < 1500) {
    await sleep((step + 1) * STEP_MS - Date.now() + 250)
    step = Math.floor(Date.now() / STEP_MS)
  }
  lastStep.set(username, step)
  return authenticator.clone({ epoch: step * STEP_MS }).generate(secret)
}

export async function login(username, password, totpSecret) {
  const r = await api(null, 'POST', '/auth/login', { username, password })
  if (r.status !== 200 || r.json?.stage !== 'verify' || !r.json?.mfa_token) {
    throw new Error(`login failed for ${username}: HTTP ${r.status}, stage ${r.json?.stage ?? 'none'}`)
  }
  if (!totpSecret) throw new Error(`no MFA secret for ${username} in the creds file: run seed-test.mjs --add-mfa (or re-seed)`)
  const v = await api(null, 'POST', '/auth/mfa/verify', { mfa_token: r.json.mfa_token, code: await nextTotpCode(username, totpSecret) })
  if (v.status !== 200 || !v.json?.access_token) throw new Error(`MFA verify failed for ${username}: HTTP ${v.status}`)
  return v.json.access_token
}

/** Upper bound on the model calls one chat made, from its progress events. See agent.ts for the path taken. */
export function estimateChatCalls(events) {
  if (events.rateLimited) return 0
  if (!events.kind) return 6            // failed or malformed: assume the maximum
  if (events.kind === 'neither') return 1
  if (events.restricted) return 1
  if (events.kind === 'general') return 2
  const toolCalls = events.tools.filter(t => t.name !== 'sync_graph').length
  const rounds = Math.min(4, toolCalls + 1)
  // Regeneration is invisible in the event stream, so it is always counted (the agreed maximum).
  return 1 + rounds + 1
}

/** One chat question over the real SSE route. Holds the worst case, settles to the honest figure. */
export async function chat(token, message, opts = {}) {
  const { tenantId, history, scenario = 'chat', max = 6 } = opts
  const ticket = reserveAi(max, `chat:${scenario}`)
  const t0 = Date.now()
  let res, text = ''
  try {
    res = await fetch(`${V1}/chatbot`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ message, stream: true, ...(tenantId ? { tenant_id: tenantId } : {}), ...(history ? { history } : {}) }),
    })
    text = await res.text()
  } catch (err) {
    settleAi(ticket, max)
    return { status: 0, error: err.message, answer: '', tools: [], sources: [], ms: Date.now() - t0, aiCalls: max, proposal: null }
  }
  const ms = Date.now() - t0
  const out = { status: res.status, answer: '', tools: [], toolRunning: [], sources: [], proposal: null, kind: null, catchingUp: false, error: null, ms, rateLimited: false, restricted: false }
  for (const block of text.split('\n\n')) {
    const line = block.trim()
    if (!line.startsWith('data:')) continue
    const payload = line.slice(5).trim()
    if (!payload || payload === '[DONE]') continue
    let ev
    try { ev = JSON.parse(payload) } catch { continue }
    if (ev.token !== undefined) out.answer += ev.token
    if (ev.tool) {
      if (ev.tool.status === 'running') out.toolRunning.push(ev.tool.name)
      if (ev.tool.status === 'done') out.tools.push({ name: ev.tool.name, ok: ev.tool.ok })
    }
    if (ev.sources !== undefined) { out.sources = ev.sources; out.kind = ev.kind; out.catchingUp = !!ev.catching_up; if (ev.proposal) out.proposal = ev.proposal }
    if (ev.error) out.error = ev.error
  }
  if (out.error && /lot of questions/i.test(out.error)) out.rateLimited = true
  if (res.status === 429) out.rateLimited = true
  if (/role only has access/.test(out.answer)) out.restricted = true
  out.aiCalls = out.rateLimited ? 0 : estimateChatCalls(out)
  settleAi(ticket, out.aiCalls)
  return out
}

/**
 * Confirms staging runs the graph chatbot, not older code: POST /chatbot/confirm exists only there
 * and answers a forged token with a JSON error. Somebody else can deploy the shared staging Worker,
 * and a test against old code proves nothing.
 */
export async function assertGraphDeployed(token) {
  const r = await api(token, 'POST', '/chatbot/confirm', { token: 'f'.repeat(64) })
  if (r.status !== 404 || !r.json?.error) throw new Error(`staging is not running the graph chatbot code (confirm route gave ${r.status})`)
}

export const isIdk = (answer) => /(?:^|\n)\s*(?:>[^\n]*\n\s*)*I (?:don['’]?t|do not) know/i.test(answer)

// ── logging ─────────────────────────────────────────────────────

const SECRET_SHAPES = [
  /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g,
  /\b[0-9a-f]{64}\b/gi,
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /postgres(?:ql)?:\/\/[^\s"']+/gi,
]
let knownSecrets = null
function secrets() {
  if (knownSecrets) return knownSecrets
  const c = loadCreds()
  knownSecrets = c ? [...Object.values(c.users ?? {}).flatMap(u => [u.password, u.totpSecret]), ...Object.values(c.agents ?? {}).map(a => a.apiKey)].filter(Boolean) : []
  return knownSecrets
}

/** Masks anything shaped like a credential. Applied to every line written to log.txt. */
export function scrub(text) {
  let s = String(text ?? '')
  for (const re of SECRET_SHAPES) s = s.replace(re, '[REDACTED]')
  for (const v of secrets()) if (v && s.includes(v)) s = s.split(v).join('[REDACTED]')
  return s
}

/** Appends one record to log.txt. Called for every scenario outcome, pass or fail. */
export function logRecord(rec) {
  const lines = [
    `=== ${new Date().toISOString()} | ${rec.session} | ${rec.scenario} | ${rec.result}`,
    ...(rec.user ? [`user: ${rec.user}`] : []),
    ...(rec.tenant ? [`tenant: ${rec.tenant}`] : []),
    `input: ${rec.input ?? ''}`,
    ...(rec.tools ? [`tools: ${JSON.stringify(rec.tools)}`] : []),
    ...(rec.sources ? [`sources: ${JSON.stringify(rec.sources)}`] : []),
    ...(rec.answer !== undefined ? [`answer: ${rec.answer}`] : []),
    `timing_ms: ${rec.ms ?? ''}`,
    ...(rec.ai !== undefined ? [`ai_calls_counted: ${rec.ai}`] : []),
    ...(rec.checks ? [`checks: ${rec.checks}`] : []),
    ...(rec.notes ? [`notes: ${rec.notes}`] : []),
    '',
  ]
  appendFileSync(LOG_FILE, `${scrub(lines.join('\n'))}\n`)
}

export const sessionId = (prefix) => `${prefix}-${new Date().toISOString().replace(/[:.]/g, '-')}`

export function percentile(values, p) {
  if (!values.length) return 0
  const s = [...values].sort((a, b) => a - b)
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)]
}

export const sleep = (ms) => new Promise(r => setTimeout(r, ms))

export { die, ROOT }
export { spawnSync }
