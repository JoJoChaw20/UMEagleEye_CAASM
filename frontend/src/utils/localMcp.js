// Calls to the small local server on the engineer's own machine. Plain fetch on purpose: the dashboard's
// axios client adds the dashboard bearer token, which must never reach this server. Only the local token
// and a signed grant are sent, never a command.

export const DEFAULT_ADDRESS = 'http://127.0.0.1:47831'
const TOOL = 'run_catalog_action'

/** "127.0.0.1:47831", "localhost:47831" or "http://127.0.0.1:47831" → origin string. Anything not loopback → null. */
export function normalizeAddress(input) {
  const raw = String(input ?? '').trim()
  if (!raw) return DEFAULT_ADDRESS
  const m = /^(?:http:\/\/)?(127\.0\.0\.1|localhost)(?::(\d{1,5}))?\/?$/i.exec(raw)
  if (!m) return null
  const port = m[2] ? Number(m[2]) : 47831
  if (port < 1 || port > 65535) return null
  return `http://${m[1].toLowerCase()}:${port}`
}

const MESSAGE = {
  // a 403 for a disallowed origin carries no CORS headers, so the browser shows it as no answer at all
  not_connected: "Could not reach the local tool. Check that it is running and the address is right, or this dashboard address is not in the tool's --origin list.",
  token_rejected: 'The local tool rejected the token. Copy the token it printed at start.',
  token_expired: 'The token expired. Restart the local tool and paste the new token.',
  origin_not_allowed: 'The local tool does not allow this dashboard address. Start it with --origin for this site.',
  bad_address: 'Use a local address such as 127.0.0.1:47831.',
  unconfirmed: 'We could not confirm this step. Check the device, then report it as done or failed.',
  rpc_error: 'The local tool did not accept the request.',
}

function failure(kind, extra = {}) {
  return { ok: false, kind, message: MESSAGE[kind], ...extra }
}

async function errorKind(res) {
  let body = null
  try { body = await res.json() } catch { /* no body */ }
  if (res.status === 401) return /expired/i.test(String(body?.error ?? '')) ? 'token_expired' : 'token_rejected'
  if (res.status === 403) return 'origin_not_allowed'
  return null
}

const headers = (token) => ({ 'content-type': 'application/json', 'x-eagleeye-token': token })

export async function connectLocal({ address, token, fetch: f = globalThis.fetch }) {
  const base = normalizeAddress(address)
  if (!base) return failure('bad_address')
  if (!String(token ?? '').trim()) return failure('token_rejected')
  let res
  try {
    res = await f(`${base}/health`, { method: 'GET', headers: { 'x-eagleeye-token': String(token).trim() } })
  } catch {
    return failure('not_connected')
  }
  if (res.status === 200) {
    try {
      const b = await res.json()
      return { ok: true, hostname: String(b?.hostname ?? ''), elevated: b?.elevated === true }
    } catch { return failure('not_connected') }
  }
  return failure((await errorKind(res)) ?? 'not_connected')
}

/**
 * Hand one signed grant to the local server. ran: false = it certainly did not run (the server refused
 * before the tool); 'unknown' = the reply was lost, so the step may have run and must not be run again.
 */
export async function runGrant({ address, token, grant, fetch: f = globalThis.fetch }) {
  const base = normalizeAddress(address)
  if (!base) return failure('bad_address', { ran: false })
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: TOOL, arguments: { grant } } })
  let res
  try {
    res = await f(`${base}/mcp`, { method: 'POST', headers: headers(String(token ?? '').trim()), body })
  } catch {
    return failure('unconfirmed', { ran: 'unknown' })
  }
  if (res.status === 401 || res.status === 403) return failure((await errorKind(res)) ?? 'token_rejected', { ran: false })
  if (res.status !== 200) return failure('unconfirmed', { ran: 'unknown' })
  let msg
  try { msg = await res.json() } catch { return failure('unconfirmed', { ran: 'unknown' }) }
  if (msg?.error) return failure('rpc_error', { ran: false })
  try {
    const out = JSON.parse(msg?.result?.content?.[0]?.text)
    if (['done', 'failed', 'refused'].includes(out?.status)) return { ok: true, status: out.status, detail: String(out.detail ?? '') }
  } catch { /* fall through */ }
  return failure('unconfirmed', { ran: 'unknown' })
}
