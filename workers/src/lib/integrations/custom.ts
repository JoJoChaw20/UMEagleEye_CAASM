/**
 * The custom API connector (docs/plans/2026-12-21-iso27001-compliance-sla.md, step 4): any tool with a REST API
 * that answers JSON, set up from the Integrations page without code. A person gives the list endpoint and how to
 * sign in; UMEagleEye reads the first page, finds the list of devices in the answer, suggests which of the tool's
 * keys fill which field (fieldMap.ts, the same names the spreadsheet upload knows), and the person confirms the
 * mapping and how pages work. Each device becomes a SourceRecord like Snipe-IT's, so matching, "Seen by", the
 * cross-checks and Compliance treat it as any other connector.
 *
 * Safety (the Worker fetches a URL a person typed): urlRules.ts (https, a public host name); GET only; a header
 * name from a short allow-list; redirects refused; a "next" link must stay on the same site; readCapped (8 MB) per
 * page, MAX_PAGES pages and MAX_RECORDS records a sync, with the stop said in the notes. Only mapped values are kept.
 * Not covered (said on the page): OAuth 2.0, GraphQL / POST-only APIs, XML. Tested by custom.test.ts.
 */
import { normalizeMac } from '../mac'
import { normalizeSerial } from '../identityEvidence'
import { emptyRecord, readCapped, str, LIST_TOP, MAX_RECORDS, type FetchResult, type SourceRecord } from './types'
import { MAPPED_FIELDS, deviceTypeOf, fieldOfName, ipOf, statusOf, type MappedField } from './fieldMap'
import { publicHttpsUrlError } from './urlRules'

export type CustomAuth = 'bearer' | 'header' | 'basic'
export const CUSTOM_AUTHS: readonly CustomAuth[] = ['bearer', 'header', 'basic']
export type CustomPaging =
  | { type: 'none' }
  | { type: 'page'; param: string; size_param?: string; size: number; start: 0 | 1 }
  | { type: 'offset'; offset_param: string; limit_param: string; size: number }
  | { type: 'next'; path: string }
  | { type: 'link' }
/** register: it lists everything the organisation owns (absence from it is a finding); source: a partial list */
export type CustomCategory = 'register' | 'source'

/** How to reach the tool (enough for a preview). */
export interface CustomConnection { url: string; auth: CustomAuth; header_name?: string; username?: string }
/** A saved custom connector (integrations.settings; the key or password is integrations.secret, sealed). */
export interface CustomSettings extends CustomConnection {
  records_path: string
  id_path: string
  mapping: Partial<Record<MappedField, string>>
  paging: CustomPaging
  category: CustomCategory
}

export const MAX_PAGES = 40
const MAX_PAGE_SIZE = 1000
const PATH = /^[A-Za-z0-9_$@-]{1,64}(\.[A-Za-z0-9_$@-]{1,64}){0,7}$/
const PARAM = /^[A-Za-z0-9_.[\]-]{1,40}$/
const HEADER = /^[A-Za-z0-9-]{1,64}$/
// never set by a person: they change where or how the request goes, or carry the browser's identity
const FORBIDDEN_HEADERS = /^(host|cookie|connection|content-.*|transfer-encoding|te|trailer|upgrade|via|forwarded|x-forwarded-.*|x-real-ip|cf-.*|proxy-.*|origin|referer)$/i

type Json = unknown
type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v)

// ── Settings ─────────────────────────────────────────────────────

export type Cleaned<T> = { ok: true; value: T } | { ok: false; error: string }

export function cleanConnection(raw: Record<string, unknown>): Cleaned<CustomConnection> {
  const url = String(raw['url'] ?? '').trim()
  const urlError = publicHttpsUrlError(url)
  if (urlError) return { ok: false, error: urlError }
  const auth = String(raw['auth'] ?? '') as CustomAuth
  if (!CUSTOM_AUTHS.includes(auth)) return { ok: false, error: 'Choose how to sign in: a Bearer token, an API key in a header, or a user name and password' }
  const c: CustomConnection = { url, auth }
  if (auth === 'header') {
    const h = String(raw['header_name'] ?? '').trim()
    if (!HEADER.test(h)) return { ok: false, error: 'The header name may use letters, digits and dashes only (for example X-API-Key)' }
    // Authorization is allowed: some tools want "Authorization: Token <key>" (NetBox), the key then includes "Token "
    if (FORBIDDEN_HEADERS.test(h)) return { ok: false, error: `${h} cannot carry the key: choose another header` }
    c.header_name = h
  }
  if (auth === 'basic') {
    const u = String(raw['username'] ?? '').trim()
    if (!u || u.length > 200 || u.includes(':')) return { ok: false, error: 'Give the user name (without a colon)' }
    c.username = u
  }
  return { ok: true, value: c }
}

function cleanPaging(raw: unknown): Cleaned<CustomPaging> {
  const p = isObj(raw) ? raw : {}
  const size = Math.round(Number(p['size'] ?? 100))
  const sizeOk = Number.isFinite(size) && size >= 1 && size <= MAX_PAGE_SIZE
  switch (p['type']) {
    case undefined: case 'none': return { ok: true, value: { type: 'none' } }
    case 'link': return { ok: true, value: { type: 'link' } }
    case 'next': {
      const path = String(p['path'] ?? '').trim()
      return PATH.test(path) ? { ok: true, value: { type: 'next', path } } : { ok: false, error: 'Give where the next page\'s link is in the answer (for example next or links.next)' }
    }
    case 'page': {
      const param = String(p['param'] ?? 'page').trim()
      const sizeParam = String(p['size_param'] ?? '').trim()
      if (!PARAM.test(param) || (sizeParam && !PARAM.test(sizeParam))) return { ok: false, error: 'Page parameter names may use letters, digits, dots, dashes and underscores' }
      if (!sizeOk) return { ok: false, error: `The page size must be between 1 and ${MAX_PAGE_SIZE}` }
      return { ok: true, value: { type: 'page', param, ...(sizeParam ? { size_param: sizeParam } : {}), size, start: Number(p['start']) === 0 ? 0 : 1 } }
    }
    case 'offset': {
      const offsetParam = String(p['offset_param'] ?? 'offset').trim()
      const limitParam = String(p['limit_param'] ?? 'limit').trim()
      if (!PARAM.test(offsetParam) || !PARAM.test(limitParam)) return { ok: false, error: 'Offset and limit parameter names may use letters, digits, dots, dashes and underscores' }
      if (!sizeOk) return { ok: false, error: `The page size must be between 1 and ${MAX_PAGE_SIZE}` }
      return { ok: true, value: { type: 'offset', offset_param: offsetParam, limit_param: limitParam, size } }
    }
    default: return { ok: false, error: 'Unknown way of paging' }
  }
}

/** A saved connector's settings, checked and cleaned (lib/integrations/settings.ts). */
export function cleanCustomSettings(raw: Record<string, unknown>): Cleaned<CustomSettings> {
  const conn = cleanConnection(raw)
  if (!conn.ok) return conn
  const recordsPath = String(raw['records_path'] ?? '').trim()
  if (recordsPath && !PATH.test(recordsPath)) return { ok: false, error: 'Where the list is: a key path such as data or results.items' }
  const idPath = String(raw['id_path'] ?? '').trim()
  if (!PATH.test(idPath)) return { ok: false, error: 'Choose the key that identifies each device (its ID): it is how the same device is known at the next sync' }
  const mapping: Partial<Record<MappedField, string>> = {}
  const rawMap = isObj(raw['mapping']) ? raw['mapping'] : {}
  for (const [field, path] of Object.entries(rawMap)) {
    if (!(MAPPED_FIELDS as readonly string[]).includes(field)) return { ok: false, error: `${field} is not a field UMEagleEye stores` }
    const p = String(path ?? '').trim()
    if (!p) continue
    if (!PATH.test(p)) return { ok: false, error: `The key for ${field} is not a key path` }
    mapping[field as MappedField] = p
  }
  if (!Object.keys(mapping).length) return { ok: false, error: 'Map at least one field (a name, serial number, MAC or IP address)' }
  const paging = cleanPaging(raw['paging'])
  if (!paging.ok) return paging
  const category: CustomCategory = raw['category'] === 'source' ? 'source' : 'register'
  return { ok: true, value: { ...conn.value, records_path: recordsPath, id_path: idPath, mapping, paging: paging.value, category } }
}

// ── Reading JSON ─────────────────────────────────────────────────

/** The value at a dot path. Through an array, every element's value (so interfaces.mac_address is all the MACs). */
export function valueAt(v: Json, path: string): Json {
  if (!path) return v
  let cur: Json[] = [v]
  for (const seg of path.split('.')) {
    const next: Json[] = []
    for (const c of cur) {
      if (Array.isArray(c)) {
        if (/^\d+$/.test(seg)) { if (c[Number(seg)] !== undefined) next.push(c[Number(seg)]) }
        else for (const e of c) if (isObj(e) && seg in e) next.push(e[seg])
      } else if (isObj(c) && seg in c) next.push(c[seg])
    }
    cur = next
  }
  if (cur.length === 0) return undefined
  return cur.length === 1 ? cur[0] : cur
}

/** A value as text: strings, numbers and booleans; an object by its name ({name}, {display}, {label}, {value}); arrays flattened. */
export function texts(v: Json, depth = 0): string[] {
  if (v == null || depth > 4) return []
  if (typeof v === 'string') return v.trim() ? [v.trim()] : []
  if (typeof v === 'number' || typeof v === 'boolean') return [String(v)]
  if (Array.isArray(v)) return v.flatMap((x) => texts(x, depth + 1))
  if (isObj(v)) {
    for (const k of ['display', 'name', 'label', 'value', 'address', 'email', 'username']) {
      if (typeof v[k] === 'string' || typeof v[k] === 'number') return texts(v[k], depth + 1)
    }
  }
  return []
}

const COMMON_LIST_KEYS = ['data', 'results', 'items', 'assets', 'devices', 'rows', 'records', 'hardware', 'computers', 'value', 'entries']

/** Where the list of devices is: '' when the answer is the list, else the path of the first array of objects
 *  (the usual names first), or null when there is none. */
export function findRecordsPath(json: Json): string | null {
  if (Array.isArray(json)) return json.some(isObj) || json.length === 0 ? '' : null
  if (!isObj(json)) return null
  for (const k of COMMON_LIST_KEYS) if (Array.isArray(json[k]) && (json[k] as Json[]).some(isObj)) return k
  const queue: [Obj, string, number][] = [[json, '', 0]]
  while (queue.length) {
    const [o, prefix, depth] = queue.shift()!
    for (const [k, v] of Object.entries(o)) {
      const p = prefix ? `${prefix}.${k}` : k
      if (Array.isArray(v) && v.some(isObj) && PATH.test(p)) return p
      if (isObj(v) && depth < 2) queue.push([v, p, depth + 1])
    }
  }
  return null
}

/** The list at the path, or the reason it is not one. */
export function recordsAt(json: Json, path: string): { ok: true; list: Obj[] } | { ok: false; error: string } {
  let v: Json = json
  if (path) for (const seg of path.split('.')) v = isObj(v) ? v[seg] : undefined
  if (!Array.isArray(v)) return { ok: false, error: path ? `There is no list at ${path} in the answer` : 'The answer is not a list: say where the list of devices is' }
  return { ok: true, list: v.filter(isObj) }
}

/** The key paths a device has (depth 3, arrays looked into), each with a sample value, for the mapping form. */
export function keysOf(list: Obj[], max = 150): { path: string; sample: string }[] {
  const out = new Map<string, string>()
  const walk = (v: Json, path: string, depth: number) => {
    if (out.size >= max || depth > 3) return
    const t = texts(v)
    if (path && t.length && !out.has(path)) out.set(path, t.slice(0, 3).join(', ').slice(0, 80))
    if (Array.isArray(v)) { const first = v.find(isObj); if (first) walk(first, path, depth + 1); return }
    if (isObj(v)) for (const [k, x] of Object.entries(v)) if (/^[A-Za-z0-9_$@-]{1,64}$/.test(k)) walk(x, path ? `${path}.${k}` : k, depth + 1)
  }
  for (const o of list.slice(0, 20)) walk(o, '', 0)
  return [...out].map(([path, sample]) => ({ path, sample }))
}

const ID_NAMES = ['id', 'uuid', 'guid', '_id', 'deviceid', 'assetid', 'objectid']

/** A first mapping from the key names: the shallowest key whose name means each field, and the ID key. */
export function suggestMapping(keys: { path: string }[]): { id_path: string | null; mapping: Partial<Record<MappedField, string>> } {
  const mapping: Partial<Record<MappedField, string>> = {}
  const sorted = [...keys].sort((a, b) => a.path.split('.').length - b.path.split('.').length)
  for (const { path } of sorted) {
    const segs = path.split('.')
    // the key itself, else its parent (primary_ip4.address → primary_ip4)
    const field = fieldOfName(segs[segs.length - 1]!) ?? (segs.length > 1 ? fieldOfName(segs[segs.length - 2]!) : null)
    if (field && !mapping[field]) mapping[field] = path
  }
  const idKey = sorted.find((k) => k.path.split('.').length === 1 && ID_NAMES.includes(k.path.toLowerCase().replace(/[-_]/g, '')))?.path
  return { id_path: idKey ?? mapping.asset_tag ?? mapping.serial ?? null, mapping }
}

/** How pages seem to work, from the first answer: a next link in the body or a Link header, else none. */
export function suggestPaging(json: Json, linkHeader: string | null): CustomPaging {
  if (linkHeader && /rel="?next"?/i.test(linkHeader)) return { type: 'link' }
  if (isObj(json)) {
    for (const path of ['next', 'links.next', 'next_page_url', '_links.next.href', 'pagination.next', 'meta.next', 'paging.next', '@odata.nextLink']) {
      let v: Json = json
      let found = true
      for (const seg of path.split('.')) { if (isObj(v) && seg in v) v = v[seg]; else { found = false; break } }
      if (found && (typeof v === 'string' || v === null) && PATH.test(path)) return { type: 'next', path }
    }
  }
  return { type: 'none' }
}

/** One device as a record, or null when it has no ID. */
export function toCustomRecord(o: Obj, s: Pick<CustomSettings, 'id_path' | 'mapping'>): SourceRecord | null {
  const id = texts(valueAt(o, s.id_path))[0]
  if (!id) return null
  const all = (f: MappedField) => (s.mapping[f] ? texts(valueAt(o, s.mapping[f]!)) : [])
  const one = (f: MappedField, max = 255) => str(all(f)[0], max)
  const r = emptyRecord(id.slice(0, 255))
  r.name = one('name'); r.serial = normalizeSerial(one('serial', 64)); r.asset_tag = one('asset_tag', 64)
  r.model = one('model', 128); r.manufacturer = one('manufacturer'); r.owner = one('owner')
  r.location = one('location', 128); r.department = one('department', 128)
  r.os = one('os'); r.os_version = one('os_version', 64)
  r.macs = [...new Set(all('mac').map((m) => normalizeMac(m)).filter((m): m is string => !!m))].slice(0, 16)
  r.ips = [...new Set(all('ip').map(ipOf).filter((x): x is string => !!x))].slice(0, 16)
  const statusText = one('status', 64)
  r.status = statusText ? statusOf(statusText) : null
  r.status_label = statusText
  const typeText = one('device_type')
  r.device_type = typeText ? deviceTypeOf(typeText) : null
  r.tags = all('tags').map((t) => t.slice(0, 40)).slice(0, 20)
  const seen = one('last_seen', 64)
  const t = seen ? (/^\d{10}$/.test(seen) ? new Date(Number(seen) * 1000) : new Date(seen)) : null
  r.last_seen_external = t && !Number.isNaN(t.getTime()) ? t.toISOString() : null
  return r
}

// ── Fetching ─────────────────────────────────────────────────────

function authHeaders(c: CustomConnection, secret: string): Record<string, string> {
  if (c.auth === 'bearer') return { Authorization: `Bearer ${secret}` }
  if (c.auth === 'header') return { [c.header_name!]: secret }
  // UTF-8 first: btoa alone refuses a character outside Latin-1 in a password
  const bytes = new TextEncoder().encode(`${c.username}:${secret}`)
  return { Authorization: `Basic ${btoa(String.fromCharCode(...bytes))}` }
}

type Page = { ok: true; json: Json; link: string | null } | { ok: false; error: string }

async function getPage(url: string, c: CustomConnection, secret: string, fetchFn: typeof fetch): Promise<Page> {
  let res: Response
  try {
    res = await fetchFn(url, { method: 'GET', headers: { ...authHeaders(c, secret), Accept: 'application/json' }, redirect: 'manual' })
  } catch (err) {
    return { ok: false, error: `The tool could not be reached: ${String(err).slice(0, 200)}` }
  }
  if (res.status === 401 || res.status === 403) return { ok: false, error: `The tool refused the sign-in (${res.status}): check the key and its permissions` }
  if (res.status >= 300 && res.status < 400) return { ok: false, error: 'The tool answered with a redirect: use the final address of the list (redirects are not followed)' }
  let text: string
  try { text = await readCapped(res) } catch (err) { return { ok: false, error: String(err instanceof Error ? err.message : err) } }
  if (!res.ok) return { ok: false, error: `The tool answered ${res.status}` }
  try { return { ok: true, json: JSON.parse(text), link: res.headers.get('link') } } catch { return { ok: false, error: 'The tool did not answer with JSON: check the address of the list' } }
}

/** The URL of page n (0-based) for page / offset paging; the base URL otherwise. */
export function pageUrl(s: Pick<CustomSettings, 'url' | 'paging'>, n: number): string {
  const u = new URL(s.url)
  const p = s.paging
  if (p.type === 'page') { u.searchParams.set(p.param, String(p.start + n)); if (p.size_param) u.searchParams.set(p.size_param, String(p.size)) }
  if (p.type === 'offset') { u.searchParams.set(p.offset_param, String(n * p.size)); u.searchParams.set(p.limit_param, String(p.size)) }
  return u.toString()
}

/** The next page's URL from a next link or Link header: on the same site as the list, else an error. */
export function nextUrl(s: Pick<CustomSettings, 'url' | 'paging'>, current: string, json: Json, link: string | null): { url: string | null } | { error: string } {
  let raw: string | null = null
  if (s.paging.type === 'next') {
    let v: Json = json
    for (const seg of s.paging.path.split('.')) v = isObj(v) ? v[seg] : undefined
    raw = typeof v === 'string' && v.trim() ? v.trim() : null
  } else if (s.paging.type === 'link' && link) {
    raw = link.split(',').map((x) => x.trim()).find((x) => /;\s*rel="?next"?/i.test(x))?.match(/^<([^>]+)>/)?.[1] ?? null
  }
  if (!raw) return { url: null }
  let u: URL
  try { u = new URL(raw, current) } catch { return { error: 'The next page\'s link is not a URL' } }
  if (u.origin !== new URL(s.url).origin) return { error: 'The next page\'s link goes to another site: not followed' }
  return { url: u.toString() }
}

/** Every device the tool lists now (at most `limit`, MAX_PAGES pages), with notes on what was skipped. */
export async function fetchCustom(s: CustomSettings, secret: string, limit = MAX_RECORDS, fetchFn: typeof fetch = fetch, maxPages = MAX_PAGES): Promise<FetchResult> {
  const urlError = publicHttpsUrlError(s.url)
  if (urlError) return { ok: false, error: urlError }
  const byId = new Map<string, SourceRecord>()
  let noId = 0
  let partial = false
  const notes: string[] = []
  const visited = new Set<string>()
  let url: string | null = pageUrl(s, 0)
  for (let n = 0; url; n++) {
    if (n >= maxPages) { partial = true; notes.push(`Stopped after ${maxPages} pages: the rest of the list was not read this time (no device is marked removed)`); break }
    if (visited.has(url)) break
    visited.add(url)
    const page = await getPage(url, s, secret, fetchFn)
    if (!page.ok) return n === 0 ? page : { ok: false, error: `Page ${n + 1}: ${page.error}` }
    const at = recordsAt(page.json, s.records_path)
    if (!at.ok) return { ok: false, error: at.error }
    for (const o of at.list) {
      const r = toCustomRecord(o, s)
      if (!r) { noId++; continue }
      if (!byId.has(r.external_id)) byId.set(r.external_id, r)
      if (byId.size >= limit) break
    }
    if (byId.size >= limit) { partial = true; notes.push(`Stopped at ${limit.toLocaleString('en-MY')} devices`); break }
    if (at.list.length === 0) break
    const p = s.paging
    if (p.type === 'none') break
    if (p.type === 'page' || p.type === 'offset') { if (at.list.length < p.size) break; url = pageUrl(s, n + 1); continue }
    const next = nextUrl(s, url, page.json, page.link)
    if ('error' in next) return { ok: false, error: next.error }
    url = next.url
  }
  if (noId) notes.push(`${noId.toLocaleString('en-MY')} item${noId === 1 ? '' : 's'} had no value at the ID key (${s.id_path}) and were skipped`)
  return { ok: true, records: [...byId.values()], ...(partial ? { partial } : {}), ...(notes.length ? { notes } : {}) }
}

/** The assistant's live list (list_integration): the first page only, at most LIST_TOP devices. */
export async function listCustom(s: CustomSettings, secret: string, fetchFn: typeof fetch = fetch): Promise<{ ok: true; records: SourceRecord[]; total: number | null } | { ok: false; error: string }> {
  const r = await fetchCustom(s, secret, LIST_TOP, fetchFn, 1)
  return r.ok ? { ok: true, records: r.records.slice(0, LIST_TOP), total: null } : r
}

export interface CustomPreview {
  ok: true
  /** where the list was found ('' = the answer is the list) */
  records_path: string
  /** devices on the first page */
  count: number
  keys: { path: string; sample: string }[]
  suggested: { id_path: string | null; mapping: Partial<Record<MappedField, string>>; paging: CustomPaging }
  /** up to 5 devices as they will be stored, with the mapping given (or the suggested one) */
  sample: SourceRecord[]
  /** devices on the first page without an ID under that mapping */
  no_id: number
}

/** The first page of a connection not yet saved (or being changed): what came back and a mapping to start from.
 *  `draft` may carry records_path, id_path, mapping and paging already chosen; those are used when valid. */
export async function previewCustom(c: CustomConnection, secret: string, draft: Record<string, unknown>, fetchFn: typeof fetch = fetch): Promise<CustomPreview | { ok: false; error: string }> {
  const draftPaging = cleanPaging(draft['paging'])
  const paging: CustomPaging = draftPaging.ok ? draftPaging.value : { type: 'none' }
  const page = await getPage(pageUrl({ url: c.url, paging }, 0), c, secret, fetchFn)
  if (!page.ok) return page
  const wanted = String(draft['records_path'] ?? '').trim()
  const recordsPath = wanted && PATH.test(wanted) ? wanted : findRecordsPath(page.json)
  if (recordsPath == null) return { ok: false, error: 'No list of devices was found in the answer: check the address (it should be the endpoint that lists assets or devices)' }
  const at = recordsAt(page.json, recordsPath)
  if (!at.ok) return at
  const keys = keysOf(at.list)
  const suggestion = suggestMapping(keys)
  const draftMap = isObj(draft['mapping']) ? draft['mapping'] as Partial<Record<MappedField, string>> : null
  const mapping = draftMap && Object.keys(draftMap).length ? draftMap : suggestion.mapping
  const idPath = typeof draft['id_path'] === 'string' && PATH.test(draft['id_path']) ? draft['id_path'] : suggestion.id_path
  const sample: SourceRecord[] = []
  let noId = 0
  for (const o of at.list) {
    const r = idPath ? toCustomRecord(o, { id_path: idPath, mapping }) : null
    if (!r) { noId++; continue }
    if (sample.length < 5) sample.push(r)
  }
  return {
    ok: true, records_path: recordsPath, count: at.list.length, keys,
    // always the suggestion from this answer: the form sends its starting "one page", which is not a choice yet
    suggested: { id_path: suggestion.id_path, mapping: suggestion.mapping, paging: suggestPaging(page.json, page.link) },
    sample, no_id: noId,
  }
}
