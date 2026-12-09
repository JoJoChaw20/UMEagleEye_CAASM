// Snipe-IT (open-source asset register), read through its REST API (/api/v1/hardware, Bearer token).
// Status comes from the status label: archived → retired, a label naming lost / stolen → lost,
// undeployable → inactive, the rest → active. A MAC comes from any custom field whose name says MAC.
// Pure parsing (toRecord, snipeStatus, categoryType) is tested in snipeit.test.ts.
import { normalizeMac } from '../mac'
import { emptyRecord, readCapped, str, type FetchResult, type RecordDeviceType, type RecordStatus, type SourceRecord, LIST_TOP, MAX_RECORDS } from './types'
import { liveQueryOf, type LiveQuery } from './liveQuery'

export interface SnipeSettings { url: string }

const PAGE = 500

/** https only, a host name (not an IP literal, not localhost / .local / .internal); else the reason. */
export function snipeUrlError(raw: string): string | null {
  let u: URL
  try { u = new URL(raw) } catch { return 'Not a valid URL' }
  if (u.protocol !== 'https:') return 'The URL must start with https://'
  const host = u.hostname.toLowerCase()
  if (/^[\d.]+$/.test(host) || host.includes(':') || host.startsWith('[')) return 'Use a host name, not an IP address'
  if (host === 'localhost' || /\.(local|localhost|internal|lan|home|corp)$/.test(host) || !host.includes('.')) {
    return 'The address must be reachable from the internet (a server inside your network needs the network agent, not yet available)'
  }
  if (u.username || u.password) return 'Do not put a user name or password in the URL'
  return null
}

export const snipeBase = (raw: string): string => {
  const u = new URL(raw)
  return `${u.origin}${u.pathname.replace(/\/+$/, '').replace(/\/api\/v1$/, '')}`
}

type Row = Record<string, unknown>
const obj = (v: unknown): Row => (v && typeof v === 'object' && !Array.isArray(v) ? v as Row : {})

// Snipe-IT's API returns text HTML-escaped (Macbook Pro 13&quot;): stored as the plain text.
const ENTITIES: Record<string, string> = { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', nbsp: ' ' }
export const unescapeHtml = (s: string): string =>
  s.replace(/&(#\d+|#x[0-9a-f]+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const code = e[1]?.toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : m
    }
    return ENTITIES[e.toLowerCase()] ?? m
  })
const text = (v: unknown, max = 255): string | null => str(v == null ? v : unescapeHtml(String(v)), max)

export function snipeStatus(label: Row): RecordStatus | null {
  const name = String(label['name'] ?? '').toLowerCase()
  const meta = String(label['status_meta'] ?? label['status_type'] ?? '').toLowerCase()
  if (/\b(lost|stolen|missing)\b/.test(name)) return 'lost'
  if (meta === 'archived' || /\b(retired|disposed|scrapped|decommissioned)\b/.test(name)) return 'retired'
  if (meta === 'undeployable') return 'inactive'
  if (meta || name) return 'active'
  return null
}

export function categoryType(category: string | null): RecordDeviceType | null {
  const c = (category ?? '').toLowerCase()
  if (!c) return null
  if (/laptop|desktop|notebook|workstation|computer|\bpc\b|macbook|imac/.test(c)) return 'workstation'
  if (/phone|mobile|tablet|ipad/.test(c)) return 'mobile'
  if (/server/.test(c)) return 'server'
  if (/switch|router|firewall|access point|network|\bap\b/.test(c)) return 'network'
  if (/printer|display|monitor|camera|tv|projector|iot|sensor/.test(c)) return 'iot'
  return 'unknown'
}

export function toRecord(row: Row, base: string): SourceRecord {
  const r = emptyRecord(String(row['id']))
  r.name = text(row['name'])
  r.serial = text(row['serial'], 128)
  r.asset_tag = text(row['asset_tag'])
  r.model = text(obj(row['model'])['name'])
  r.manufacturer = text(obj(row['manufacturer'])['name'])
  r.device_type = categoryType(text(obj(row['category'])['name']))
  const label = obj(row['status_label'])
  r.status = snipeStatus({ ...label, name: text(label['name']) })
  r.status_label = text(label['name'])
  const user = obj(row['assigned_to'])
  r.owner = user['type'] === 'user' || user['email'] || user['username']
    ? [text(user['name']), text(user['email'])].filter(Boolean).join(' · ') || text(user['username'])
    : null
  r.location = text(obj(row['location'])['name']) ?? text(obj(row['rtd_location'])['name'])
  const macs = new Set<string>()
  for (const [field, v] of Object.entries(obj(row['custom_fields']))) {
    if (!/mac/i.test(field)) continue
    const m = normalizeMac(String(obj(v)['value'] ?? ''))
    if (m) macs.add(m)
  }
  r.macs = [...macs]
  r.last_seen_external = str(obj(row['last_checkin'])['datetime']) ?? str(obj(row['updated_at'])['datetime'])
  r.url = `${base}/hardware/${r.external_id}`
  return r
}

// Snipe-IT's /hardware list leaves archived assets out unless asked for them (status=Archived, exact
// case), and archived is what "retired" means there: so two passes, merged by id.
const PASSES = ['', '&status=Archived']

export async function fetchSnipe(settings: SnipeSettings, token: string, limit = MAX_RECORDS): Promise<FetchResult> {
  const urlError = snipeUrlError(settings.url)
  if (urlError) return { ok: false, error: urlError }
  const base = snipeBase(settings.url)
  const byId = new Map<string, SourceRecord>()
  for (const pass of PASSES) {
    const r = await fetchPass(base, token, pass, limit)
    if (!r.ok) return r
    for (const rec of r.records) if (!byId.has(rec.external_id) && byId.size < limit) byId.set(rec.external_id, rec)
  }
  return { ok: true, records: [...byId.values()] }
}

async function fetchPass(base: string, token: string, pass: string, limit: number): Promise<FetchResult> {
  const records: SourceRecord[] = []
  for (let offset = 0; offset < limit; offset += PAGE) {
    const page = await getHardware(`${base}/api/v1/hardware?limit=${PAGE}&offset=${offset}&sort=id&order=asc${pass}`, token)
    if (!page.ok) return page
    const rows = page.rows
    records.push(...rows.filter((row) => row['id'] != null).map((row) => toRecord(row, base)))
    if (rows.length < PAGE || records.length >= (page.total ?? 0)) break
  }
  return { ok: true, records: records.slice(0, limit) }
}

/** One GET of /api/v1/hardware: its rows and total, or the reason a person can act on. */
async function getHardware(url: string, token: string): Promise<{ ok: true; rows: Row[]; total?: number } | { ok: false; error: string }> {
  let res: Response
  try {
    res = await fetch(url, {
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' }, redirect: 'manual',
    })
  } catch (err) {
    return { ok: false, error: `Snipe-IT could not be reached: ${String(err).slice(0, 200)}` }
  }
  if (res.status === 401 || res.status === 403) return { ok: false, error: 'Snipe-IT refused the API token (check it and its permissions)' }
  if (res.status >= 300 && res.status < 400) return { ok: false, error: 'Snipe-IT answered with a redirect: check the URL' }
  const text = await readCapped(res)
  if (!res.ok) return { ok: false, error: `Snipe-IT answered ${res.status}` }
  let j: { total?: number; rows?: Row[]; status?: string; messages?: unknown }
  try { j = JSON.parse(text) } catch { return { ok: false, error: 'Snipe-IT did not answer with JSON: check the URL' } }
  if (j.status === 'error') return { ok: false, error: `Snipe-IT: ${String(j.messages ?? 'error').slice(0, 200)}` }
  return { ok: true, rows: j.rows ?? [], total: j.total }
}

/** A live lookup (liveQuery.ts): ONE search of /api/v1/hardware, at most 5 rows. The value is allowlisted by
 *  liveQueryOf and URL-encoded anyway. Archived assets are not searched (Snipe-IT leaves them out by default). */
export async function findSnipe(settings: SnipeSettings, token: string, q: LiveQuery): Promise<FetchResult> {
  if (liveQueryOf(q.value)?.value !== q.value) return { ok: false, error: 'That value cannot be looked up' }
  const urlError = snipeUrlError(settings.url)
  if (urlError) return { ok: false, error: urlError }
  const base = snipeBase(settings.url)
  const page = await getHardware(`${base}/api/v1/hardware?search=${encodeURIComponent(q.value)}&limit=5`, token)
  if (!page.ok) return page
  return { ok: true, records: page.rows.filter((row) => row['id'] != null).map((row) => toRecord(row, base)).slice(0, 5) }
}

/** A live list (the chatbot's list_integration): ONE GET of /api/v1/hardware, the first LIST_TOP assets by id.
 *  total is Snipe-IT's own count (null when it gives none): a total above the rows returned is an incomplete
 *  list, never "that is all". Archived assets are left out, as Snipe-IT does by default. */
export async function listSnipe(settings: SnipeSettings, token: string): Promise<{ ok: true; records: SourceRecord[]; total: number | null } | { ok: false; error: string }> {
  const urlError = snipeUrlError(settings.url)
  if (urlError) return { ok: false, error: urlError }
  const base = snipeBase(settings.url)
  let page: Awaited<ReturnType<typeof getHardware>>
  try { page = await getHardware(`${base}/api/v1/hardware?limit=${LIST_TOP}&offset=0&sort=id&order=asc`, token) } catch (err) {
    return { ok: false, error: `Snipe-IT answer could not be read: ${String(err instanceof Error ? err.message : err).slice(0, 200)}` }
  }
  if (!page.ok) return page
  if (!Array.isArray(page.rows)) return { ok: false, error: 'Snipe-IT returned an unreadable asset list' }
  const records = page.rows.filter((row) => row['id'] != null).map((row) => toRecord(row, base)).slice(0, LIST_TOP)
  const total = typeof page.total === 'number' && Number.isFinite(page.total) ? page.total : null
  return { ok: true, records, total }
}
