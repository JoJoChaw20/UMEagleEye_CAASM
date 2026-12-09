// Azure VMs, read with Azure Resource Graph. Sign-in has no stored secret: a 5-minute assertion signed
// by UMEagleEye (lib/oidcIssuer.ts) is swapped at Microsoft's token endpoint for an Azure token of the
// customer's user-assigned managed identity, which they gave Reader on a resource group or subscription.
// Two queries (VMs, network interfaces), joined here: simpler to read and test than one KQL join.
// Pure parsing (parseVms / parseNics / toRecords) is tested in azure.test.ts.
import { normalizeMac } from '../mac'
import { emptyRecord, readCapped, str, type FetchResult, type ListFilter, type SourceRecord, LIST_FILTERS, LIST_TOP, MAX_RECORDS } from './types'
import { liveQueryOf, type LiveQuery } from './liveQuery'

export interface AzureSettings { directory_id: string; client_id: string; subscription_id: string }

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
export function azureSettingsError(s: Partial<AzureSettings>): string | null {
  if (!GUID.test(s.directory_id ?? '')) return 'Directory (tenant) ID must be a GUID'
  if (!GUID.test(s.client_id ?? '')) return 'Client ID of the managed identity must be a GUID'
  if (!GUID.test(s.subscription_id ?? '')) return 'Subscription ID must be a GUID'
  return null
}

const VM_QUERY = `resources
| where type =~ 'microsoft.compute/virtualmachines'
| project id, name, location, resourceGroup, subscriptionId,
  vmId = tostring(properties.vmId),
  size = tostring(properties.hardwareProfile.vmSize),
  osType = tostring(properties.storageProfile.osDisk.osType),
  offer = tostring(properties.storageProfile.imageReference.offer),
  sku = tostring(properties.storageProfile.imageReference.sku),
  osName = tostring(properties.extended.instanceView.osName),
  osVersion = tostring(properties.extended.instanceView.osVersion),
  computerName = tostring(properties.osProfile.computerName),
  power = tostring(properties.extended.instanceView.powerState.code),
  timeCreated = tostring(properties.timeCreated)`

const NIC_QUERY = `resources
| where type =~ 'microsoft.network/networkinterfaces'
| project vm = tolower(tostring(properties.virtualMachine.id)),
  mac = tostring(properties.macAddress),
  ips = properties.ipConfigurations`

export interface AzureVm {
  id: string; name: string; location: string; resourceGroup: string; subscriptionId: string
  vmId: string; size: string; osType: string; offer: string; sku: string; osName: string; osVersion: string
  computerName: string; power: string; timeCreated: string
}
export interface AzureNic { vm: string; mac: string | null; ips: string[] }

type Row = Record<string, unknown>
const s = (v: unknown) => (typeof v === 'string' ? v : v == null ? '' : String(v))

export function parseVms(rows: Row[]): AzureVm[] {
  return rows.filter((r) => s(r['id'])).map((r) => ({
    id: s(r['id']), name: s(r['name']), location: s(r['location']), resourceGroup: s(r['resourceGroup']),
    subscriptionId: s(r['subscriptionId']), vmId: s(r['vmId']), size: s(r['size']), osType: s(r['osType']),
    offer: s(r['offer']), sku: s(r['sku']), osName: s(r['osName']), osVersion: s(r['osVersion']),
    computerName: s(r['computerName']), power: s(r['power']), timeCreated: s(r['timeCreated']),
  }))
}

export function parseNics(rows: Row[]): AzureNic[] {
  return rows.filter((r) => s(r['vm'])).map((r) => {
    const ips = (Array.isArray(r['ips']) ? r['ips'] : []) as Row[]
    return {
      vm: s(r['vm']).toLowerCase(),
      mac: normalizeMac(s(r['mac'])),   // Azure writes 00-0D-3A-…
      ips: ips.map((c) => s((c['properties'] as Row | undefined)?.['privateIPAddress'])).filter(Boolean),
    }
  })
}

/** PowerState/running → active; stopped / deallocated → inactive (still listed, still the company's). */
export function powerStatus(code: string): 'active' | 'inactive' | null {
  const c = code.toLowerCase()
  if (!c) return null
  return c.endsWith('/running') || c.endsWith('/starting') ? 'active' : 'inactive'
}

export function toRecords(vms: AzureVm[], nics: AzureNic[], directoryId: string): SourceRecord[] {
  const byVm = new Map<string, AzureNic[]>()
  for (const n of nics) byVm.set(n.vm, [...(byVm.get(n.vm) ?? []), n])
  return vms.map((vm) => {
    const mine = byVm.get(vm.id.toLowerCase()) ?? []
    const r = emptyRecord(vm.id.toLowerCase())
    r.name = str(vm.computerName) ?? str(vm.name)
    r.hardware_uuid = str(vm.vmId)
    r.manufacturer = 'Microsoft Azure'
    r.model = str(vm.size)
    r.macs = [...new Set(mine.map((n) => n.mac).filter((m): m is string => !!m))]
    r.ips = [...new Set(mine.flatMap((n) => n.ips))]
    r.os = str(vm.osName) ?? (vm.offer ? `${vm.osType} (${vm.offer}${vm.sku ? ` ${vm.sku}` : ''})` : str(vm.osType))
    r.os_version = str(vm.osVersion)
    r.device_type = 'server'
    r.status = powerStatus(vm.power)
    r.status_label = str(vm.power)
    r.location = str(vm.location)
    r.cloud = { provider: 'azure', subscription: vm.subscriptionId, resource_group: vm.resourceGroup, region: vm.location, size: str(vm.size) }
    r.url = `https://portal.azure.com/#@${directoryId}/resource${vm.id}`
    return r
  })
}

/** Microsoft's error text, shortened, with the usual causes spelled out. */
function explain(status: number, body: string, step: 'sign-in' | 'query'): string {
  let detail = body.slice(0, 300)
  try {
    const j = JSON.parse(body) as { error?: string | { code?: string; message?: string }; error_description?: string }
    detail = j.error_description ?? (typeof j.error === 'object' ? `${j.error.code}: ${j.error.message}` : j.error) ?? detail
  } catch { /* not JSON */ }
  detail = String(detail).split('\r\n')[0]!.slice(0, 300)
  if (step === 'sign-in' && /AADSTS70021|AADSTS700213|AADSTS700211/.test(detail)) {
    return `Azure did not accept UMEagleEye's token: check the managed identity's federated credential (issuer, subject and audience must match this page exactly). ${detail}`
  }
  if (step === 'sign-in') return `Azure sign-in failed (${status}): ${detail}`
  if (status === 403) return `The managed identity may not read this subscription: give it the Reader role on the resource group or subscription. ${detail}`
  return `Azure Resource Graph failed (${status}): ${detail}`
}

export async function azureToken(settings: AzureSettings, assertion: string): Promise<{ ok: true; token: string } | { ok: false; error: string }> {
  const body = new URLSearchParams({
    client_id: settings.client_id,
    scope: 'https://management.azure.com/.default',
    grant_type: 'client_credentials',
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: assertion,
  })
  const res = await fetch(`https://login.microsoftonline.com/${settings.directory_id}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body,
  })
  const text = await readCapped(res)
  if (!res.ok) return { ok: false, error: explain(res.status, text, 'sign-in') }
  const token = (JSON.parse(text) as { access_token?: string }).access_token
  return token ? { ok: true, token } : { ok: false, error: 'Azure sign-in returned no token' }
}

// top / maxPages: a sync keeps the defaults (1000 a page, every page up to limit); a lookup reads one small page.
async function graph(token: string, subscription: string, query: string, limit: number, top = 1000, maxPages = Infinity): Promise<{ ok: true; rows: Row[] } | { ok: false; error: string }> {
  const rows: Row[] = []
  let skipToken: string | undefined
  let pages = 0
  do {
    const res = await fetch('https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ subscriptions: [subscription], query, options: { $top: top, resultFormat: 'objectArray', ...(skipToken ? { $skipToken: skipToken } : {}) } }),
    })
    const text = await readCapped(res)
    if (!res.ok) return { ok: false, error: explain(res.status, text, 'query') }
    const j = JSON.parse(text) as { data?: Row[]; $skipToken?: string }
    rows.push(...(j.data ?? []))
    skipToken = j.$skipToken
    pages++
  } while (skipToken && rows.length < limit && pages < maxPages)
  return { ok: true, rows }
}

export async function fetchAzure(settings: AzureSettings, assertion: string, limit = MAX_RECORDS): Promise<FetchResult> {
  const t = await azureToken(settings, assertion)
  if (!t.ok) return t
  const vms = await graph(t.token, settings.subscription_id, VM_QUERY, limit)
  if (!vms.ok) return vms
  const nics = await graph(t.token, settings.subscription_id, NIC_QUERY, limit * 4)
  if (!nics.ok) return nics
  return { ok: true, records: toRecords(parseVms(vms.rows), parseNics(nics.rows), settings.directory_id).slice(0, limit) }
}

// A live lookup of one VM (liveQuery.ts): the token, then two first-page-only queries ($top 20), so at most
// 3 fetches. The value is allowlisted by liveQueryOf (no quote can close the KQL string); the resource ids
// taken from Azure's own answer are checked again before they go into the second query.
const FIND_TOP = 20
const RESOURCE_ID = /^[A-Za-z0-9\/._()-]{1,512}$/
const kqlList = (ids: string[]): string | null => {
  const safe = [...new Set(ids.map((i) => i.toLowerCase()).filter((i) => RESOURCE_ID.test(i)))].slice(0, FIND_TOP)
  return safe.length ? safe.map((i) => `'${i}'`).join(', ') : null
}
const NIC_BY_IP = (ip: string) => `resources
| where type =~ 'microsoft.network/networkinterfaces'
| mv-expand cfg = properties.ipConfigurations
| where tostring(cfg.properties.privateIPAddress) == '${ip}'
| project vm = tolower(tostring(properties.virtualMachine.id)),
  mac = tostring(properties.macAddress),
  ips = properties.ipConfigurations`

export async function findAzure(settings: AzureSettings, assertion: string, q: LiveQuery): Promise<FetchResult> {
  if (liveQueryOf(q.value)?.value !== q.value) return { ok: false, error: 'That value cannot be looked up' }
  const v = q.value
  const t = await azureToken(settings, assertion)
  if (!t.ok) return t
  const page = (query: string) => graph(t.token, settings.subscription_id, query, FIND_TOP, FIND_TOP, 1)

  if (q.kind === 'ip') {
    const nicRows = await page(NIC_BY_IP(v))
    if (!nicRows.ok) return nicRows
    const nics = parseNics(nicRows.rows)
    const ids = kqlList(nics.map((n) => n.vm))
    if (!ids) return { ok: true, records: [] }
    const vmRows = await page(`${VM_QUERY}\n| where tolower(id) in (${ids})`)
    if (!vmRows.ok) return vmRows
    return { ok: true, records: toRecords(parseVms(vmRows.rows), nics, settings.directory_id) }
  }

  const where = q.kind === 'id' ? `vmId =~ '${v}' or id =~ '${v}'` : `name =~ '${v}' or computerName =~ '${v}'`
  const vmRows = await page(`${VM_QUERY}\n| where ${where}`)
  if (!vmRows.ok) return vmRows
  const vms = parseVms(vmRows.rows)
  const ids = kqlList(vms.map((vm) => vm.id))
  if (!ids) return { ok: true, records: [] }
  const nicRows = await page(`${NIC_QUERY}\n| where vm in (${ids})`)
  if (!nicRows.ok) return nicRows
  return { ok: true, records: toRecords(vms, parseNics(nicRows.rows), settings.directory_id) }
}

// A live list (the chatbot's list_integration): the token, then at most 3 first-page queries ($top 25), so at
// most 4 fetches. Nothing here may be read as "none": complete is false when any page has more rows, or when a
// resource id Azure gave could not go into the next query. Public IPs: each network interface's IP
// configurations name a public IP address resource (properties.publicIPAddress.id), whose address is its
// properties.ipAddress; Resource Graph joins the two (join kind=inner, one join in the query).
const LIST_POWER: Record<ListFilter, string> = {
  all: '',
  public: '',
  running: `\n| where power =~ 'PowerState/running'`,
  stopped: `\n| where power in~ ('PowerState/stopping', 'PowerState/stopped', 'PowerState/deallocating', 'PowerState/deallocated')`,
}
const publicNicQuery = (vmIds: string | null) => `resources
| where type =~ 'microsoft.network/networkinterfaces'
| mv-expand cfg = properties.ipConfigurations
| project vm = tolower(tostring(properties.virtualMachine.id)),
  pip = tolower(tostring(cfg.properties.publicIPAddress.id))
| where isnotempty(vm) and isnotempty(pip)${vmIds ? `\n| where vm in (${vmIds})` : ''}
| join kind=inner (
    resources
    | where type =~ 'microsoft.network/publicipaddresses'
    | project pip = tolower(id), ip = tostring(properties.ipAddress))
  on pip
| where isnotempty(ip)
| project vm, ip`

/** Resource ids for a KQL in (...) list: allowlisted (as kqlList), at most LIST_TOP; sent = the ids in the list,
 *  dropped says one was left out. */
const listIds = (ids: string[]): { list: string | null; sent: string[]; dropped: boolean } => {
  const all = [...new Set(ids.map((i) => i.toLowerCase()))]
  const safe = all.filter((i) => RESOURCE_ID.test(i)).slice(0, LIST_TOP)
  return { list: safe.length ? safe.map((i) => `'${i}'`).join(', ') : null, sent: safe, dropped: safe.length < all.length }
}

/** ONE Resource Graph page: its rows, and whether Azure has more ($skipToken). Never asks for a second page. */
async function graphFirstPage(token: string, subscription: string, query: string, top: number): Promise<{ ok: true; rows: Row[]; more: boolean } | { ok: false; error: string }> {
  let res: Response
  let text: string
  try {
    res = await fetch('https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ subscriptions: [subscription], query, options: { $top: top, resultFormat: 'objectArray' } }),
    })
    text = await readCapped(res)
  } catch (err) {
    return { ok: false, error: `Azure Resource Graph could not be read: ${String(err instanceof Error ? err.message : err).slice(0, 200)}` }
  }
  if (!res.ok) return { ok: false, error: explain(res.status, text, 'query') }
  let j: { data?: unknown; $skipToken?: unknown; resultTruncated?: unknown; totalRecords?: unknown }
  try { j = JSON.parse(text) } catch { return { ok: false, error: 'Azure Resource Graph returned an unreadable answer' } }
  if (!Array.isArray(j.data)) return { ok: false, error: 'Azure Resource Graph returned an unreadable answer' }
  const rows = j.data as Row[]
  // QueryResponse: $skipToken (a next page), resultTruncated ("true" / "false"), totalRecords (all matching rows)
  const more = (typeof j.$skipToken === 'string' && j.$skipToken !== '') || j.resultTruncated === 'true' || j.resultTruncated === true
    || (typeof j.totalRecords === 'number' && j.totalRecords > rows.length)
  return { ok: true, rows, more }
}

export async function listAzure(settings: AzureSettings, assertion: string, filter: ListFilter): Promise<{ ok: true; records: SourceRecord[]; publicIps: Record<string, string[]>; complete: boolean } | { ok: false; error: string }> {
  if (!(LIST_FILTERS as readonly string[]).includes(filter)) return { ok: false, error: 'That list filter is not supported' }
  let t: Awaited<ReturnType<typeof azureToken>>
  try { t = await azureToken(settings, assertion) } catch (err) {
    return { ok: false, error: `Azure sign-in could not be completed: ${String(err instanceof Error ? err.message : err).slice(0, 200)}` }
  }
  if (!t.ok) return t
  const token = t.token
  const page = (query: string) => graphFirstPage(token, settings.subscription_id, query, LIST_TOP)
  let complete = true
  const ips = new Map<string, string[]>()
  const addIps = (rows: Row[]) => {
    for (const r of rows) {
      const vm = s(r['vm']).toLowerCase()
      const ip = s(r['ip'])
      if (vm && ip) ips.set(vm, [...new Set([...(ips.get(vm) ?? []), ip])])
    }
  }

  let vms: AzureVm[]
  let ids: { list: string | null; sent: string[]; dropped: boolean }
  if (filter === 'public') {
    const pub = await page(publicNicQuery(null))
    if (!pub.ok) return pub
    if (pub.more) complete = false
    addIps(pub.rows)
    ids = listIds([...ips.keys()])
    if (ids.dropped) complete = false
    if (!ids.list) return { ok: true, records: [], publicIps: {}, complete }
    const vmRows = await page(`${VM_QUERY}\n| where tolower(id) in (${ids.list})\n| order by name asc`)
    if (!vmRows.ok) return vmRows
    if (vmRows.more) complete = false
    vms = parseVms(vmRows.rows)
    // a public NIC whose VM did not come back (not readable, or being deleted): its VM is not in the list
    const got = new Set(vms.map((vm) => vm.id.toLowerCase()))
    if (ids.sent.some((id) => !got.has(id))) complete = false
  } else {
    const vmRows = await page(`${VM_QUERY}${LIST_POWER[filter]}\n| order by name asc`)
    if (!vmRows.ok) return vmRows
    if (vmRows.more) complete = false
    vms = parseVms(vmRows.rows)
    ids = listIds(vms.map((vm) => vm.id))
    if (ids.dropped) complete = false
    if (!ids.list) return { ok: true, records: toRecords(vms, [], settings.directory_id), publicIps: {}, complete }
    const pub = await page(publicNicQuery(ids.list))
    if (!pub.ok) return pub
    if (pub.more) complete = false
    addIps(pub.rows)
  }

  const nicRows = await page(`${NIC_QUERY}\n| where vm in (${ids.list})`)
  if (!nicRows.ok) return nicRows
  if (nicRows.more) complete = false
  const nics = parseNics(nicRows.rows)
  // every Azure VM has at least one NIC: a listed VM without one here was not fully read (its IPs, public or not)
  const withNic = new Set(nics.map((n) => n.vm))
  if (vms.some((vm) => !withNic.has(vm.id.toLowerCase()))) complete = false
  const records = toRecords(vms, nics, settings.directory_id)
  const publicIps: Record<string, string[]> = {}
  for (const r of records) { const p = ips.get(r.external_id); if (p) publicIps[r.external_id] = p }
  return { ok: true, records, publicIps, complete }
}
