// AWS HTTP client: STS sign-in (unsigned, OIDC token in), then SigV4-signed EC2 reads per region.
// Parsing lives in aws.ts. An unparseable 2xx body is never an empty list: it fails, so a sync
// cannot mark every instance removed.
import { awsQuery, signRequest, type AwsCredentials } from './awsSign'
import { parseEc2Error, parseInstances, parsePublicIps, parseRegions, parseStsCredentials, stsErrorText, toAwsRecords } from './aws'
import { LIST_FILTERS, LIST_TOP, MAX_RECORDS, readCapped, type ListFilter, type SourceRecord } from './types'
import { liveQueryOf, type LiveQuery } from './liveQuery'

export const SEARCH_MAX_CALLS = 36
export const SYNC_MAX_CALLS = 12
const TOO_MANY = "Too many regions or pages for one run: list the regions to read in the connection's settings"
const STATES = ['pending', 'running', 'stopping', 'stopped']
const CONCURRENCY = 4

// n: the filter's number (1 for every existing call; a lookup puts its own filter first and this one second)
const stateFilter = (n = 1): Record<string, string> => ({
  [`Filter.${n}.Name`]: 'instance-state-name',
  ...Object.fromEntries(STATES.map((s, i) => [`Filter.${n}.Value.${i + 1}`, s])),
})

class Budget {
  private n = 0
  constructor(private max: number) {}
  take(): boolean { if (this.n >= this.max) return false; this.n++; return true }
}

export async function assumeRole(
  roleArn: string, assertion: string, tenantId: string, fetcher: typeof fetch = fetch,
): Promise<{ ok: true; creds: AwsCredentials } | { ok: false; error: string }> {
  const body = new URLSearchParams({
    Action: 'AssumeRoleWithWebIdentity',
    Version: '2011-06-15',
    RoleArn: roleArn,
    RoleSessionName: 'umeagleeye-' + tenantId.slice(0, 8),
    WebIdentityToken: assertion,
    DurationSeconds: '900',
  }).toString()
  let res: Response
  let text: string
  try {
    res = await fetcher('https://sts.us-east-1.amazonaws.com/', {
      method: 'POST',
      headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
      body,
    })
    text = await readCapped(res)
  } catch {
    return { ok: false, error: 'Could not reach AWS sign-in (STS)' }
  }
  if (!res.ok) {
    try {
      const j = JSON.parse(text) as Record<string, any>
      const err = j?.ErrorResponse?.Error ?? j?.Error
      const code = err?.Code
      // AWS's own reason (e.g. which provider URL it looked for) tells the customer which setting is wrong
      const why = typeof err?.Message === 'string' ? err.Message.replace(/\s+/g, ' ').trim().slice(0, 200) : ''
      if (typeof code === 'string' && code) return { ok: false, error: stsErrorText(code) + (why ? ` (AWS: ${why})` : '') }
    } catch { /* not JSON */ }
    return { ok: false, error: `AWS sign-in failed (HTTP ${res.status})` }
  }
  try {
    const { expiration: _expiration, ...creds } = parseStsCredentials(text)
    return { ok: true, creds }
  } catch {
    return { ok: false, error: 'AWS sign-in returned an unreadable answer' }
  }
}

type Ec2Call =
  | { ok: true; xml: string }
  | { ok: false; network: false; code: string; status: number }
  | { ok: false; network: true }
  | { ok: false; network: false; code: ''; status: 0; message: string }

async function ec2(
  creds: AwsCredentials, region: string, params: Record<string, string>, fetcher: typeof fetch,
): Promise<Ec2Call> {
  const url = `https://ec2.${region}.amazonaws.com/?${awsQuery({ ...params, Version: '2016-11-15' })}`
  let res: Response
  let text: string
  try {
    const headers = await signRequest({ method: 'GET', url }, creds, region, 'ec2')
    delete headers['host']   // signed, but fetch sets Host from the URL itself
    res = await fetcher(url, { method: 'GET', headers })
    text = await readCapped(res)
  } catch (e) {
    // Only a fetch TypeError is a network failure; a signer error or an oversized answer says what it is.
    if (e instanceof TypeError) return { ok: false, network: true }
    return { ok: false, network: false, code: '', status: 0, message: e instanceof Error ? e.message : 'AWS request failed' }
  }
  if (!res.ok) return { ok: false, network: false, code: parseEc2Error(text)?.code ?? '', status: res.status }
  return { ok: true, xml: text }
}

const why = (r: { code: string; status: number }) => r.code || `HTTP ${r.status}`

export async function searchRegions(
  creds: AwsCredentials, fetcher: typeof fetch = fetch,
): Promise<{ ok: true; regions: string[]; skipped: string[] } | { ok: false; error: string }> {
  const budget = new Budget(SEARCH_MAX_CALLS)
  budget.take()
  const list = await ec2(creds, 'us-east-1', { Action: 'DescribeRegions' }, fetcher)
  if (!list.ok) return { ok: false, error: list.network ? 'Could not reach AWS to list regions' : 'message' in list ? `Could not list AWS regions: ${list.message}` : `Could not list AWS regions (${why(list)})` }
  if (!list.xml.includes('DescribeRegionsResponse')) return { ok: false, error: 'AWS returned an unreadable region list' }
  const all = parseRegions(list.xml)
  if (all.length + 1 > SEARCH_MAX_CALLS) return { ok: false, error: TOO_MANY }

  const found = new Set<string>()
  const skipped = new Set<string>()
  let failure: string | null = null
  let next = 0
  const worker = async () => {
    while (!failure && next < all.length) {
      const region = all[next++]!
      if (!budget.take()) { failure = TOO_MANY; return }
      let token: string | null = null
      let seen = false
      do {
        if (token !== null && !budget.take()) { failure ??= TOO_MANY; break }
        const params: Record<string, string> = { Action: 'DescribeInstances', MaxResults: '5', ...stateFilter() }
        if (token) params['NextToken'] = token
        const r = await ec2(creds, region, params, fetcher)
        if (!r.ok) {
          if (r.network) failure ??= `Could not reach AWS region ${region}`
          else if ('message' in r) failure ??= `AWS region ${region}: ${r.message}`
          else if (['UnauthorizedOperation', 'AccessDenied', 'AuthFailure'].includes(r.code)) skipped.add(region)
          else failure ??= `AWS region ${region} failed (${why(r)})`
          break
        }
        if (!r.xml.includes('DescribeInstancesResponse')) { failure ??= `AWS region ${region} returned an unreadable answer`; break }
        const page = parseInstances(r.xml)
        if (page.instances.length >= 1) { seen = true; break }
        token = page.nextToken
      } while (token)
      if (seen) found.add(region)
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker))
  if (failure) return { ok: false, error: failure }
  return { ok: true, regions: all.filter((r) => found.has(r)), skipped: all.filter((r) => skipped.has(r)) }
}

export async function readInstances(
  creds: AwsCredentials, account: string, regions: string[], limit: number = MAX_RECORDS, fetcher: typeof fetch = fetch,
  opts: { maxCalls?: number; partial?: boolean } = {},
): Promise<{ ok: true; records: SourceRecord[]; skipped: string[]; truncated?: boolean } | { ok: false; error: string }> {
  // partial (the Test preview): out of calls is not a failure, what was read so far is returned. A sync never
  // sets it: a partial list there would mark the unread instances removed.
  const budget = new Budget(opts.maxCalls ?? SYNC_MAX_CALLS)
  const records: SourceRecord[] = []
  const skipped: string[] = []
  for (const region of new Set(regions)) {
    if (records.length >= limit) break
    let token: string | null = null
    do {
      if (!budget.take()) {
        if (opts.partial) return { ok: true, records: records.slice(0, limit), skipped, truncated: true }
        return { ok: false, error: TOO_MANY }
      }
      const params: Record<string, string> = { Action: 'DescribeInstances', MaxResults: '1000', ...stateFilter() }
      if (token) params['NextToken'] = token
      const r = await ec2(creds, region, params, fetcher)
      if (!r.ok) {
        if ('message' in r) return { ok: false, error: `AWS region ${region}: ${r.message}` }
        if (r.network || r.code === 'AuthFailure') return { ok: false, error: `Region ${region} is not enabled for this account` }
        if (r.code === 'UnauthorizedOperation' || r.code === 'AccessDenied') { skipped.push(region); token = null; break }
        return { ok: false, error: `AWS region ${region} failed (${why(r)})` }
      }
      if (!r.xml.includes('DescribeInstancesResponse')) return { ok: false, error: `AWS region ${region} returned an unreadable answer` }
      const page = parseInstances(r.xml)
      records.push(...toAwsRecords(page.instances, account, region))
      token = page.nextToken
    } while (token && records.length < limit)
  }
  return { ok: true, records: records.slice(0, limit), skipped }
}

const FIND_FILTER: Record<LiveQuery['kind'], string> = { name: 'tag:Name', id: 'instance-id', ip: 'private-ip-address' }
const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/

/** A live lookup of one instance (liveQuery.ts): ONE DescribeInstances per region given (the caller orders and
 *  caps them, liveQuery.ts regionOrder), first page only, filtered on the value plus the usual states. A region
 *  that could not be read, or whose first page matched nothing but has more pages, is returned as unchecked,
 *  not as a failure: the others still answer. */
export async function findInstances(
  creds: AwsCredentials, account: string, regions: string[], q: LiveQuery, fetcher: typeof fetch = fetch,
): Promise<{ ok: true; records: SourceRecord[]; unchecked: string[] } | { ok: false; error: string }> {
  if (liveQueryOf(q.value)?.value !== q.value) return { ok: false, error: 'That value cannot be looked up' }
  const records: SourceRecord[] = []
  const unchecked: string[] = []
  for (const region of new Set(regions)) {
    if (!REGION.test(region)) { unchecked.push(region); continue }
    const params: Record<string, string> = {
      Action: 'DescribeInstances', MaxResults: '1000',
      'Filter.1.Name': FIND_FILTER[q.kind], 'Filter.1.Value.1': q.value, ...stateFilter(2),
    }
    const r = await ec2(creds, region, params, fetcher)
    if (!r.ok) {
      if ('message' in r) return { ok: false, error: `AWS region ${region}: ${r.message}` }
      unchecked.push(region)
      continue
    }
    if (!r.xml.includes('DescribeInstancesResponse')) { unchecked.push(region); continue }
    const page = parseInstances(r.xml)
    const found = toAwsRecords(page.instances, account, region)
    records.push(...found)
    // EC2 may filter after paging: a page with more to come and no match is not "not found" there
    if (page.nextToken && !found.length) unchecked.push(region)
  }
  return { ok: true, records, unchecked }
}

const LIST_STATES: Record<ListFilter, string[]> = { all: STATES, public: STATES, running: ['running'], stopped: ['stopped', 'stopping'] }
/** Regions a live list reads at most (one call each); the rest are returned as unchecked. */
export const LIST_MAX_REGIONS = 4

/** A live list (the chatbot's list_integration): ONE DescribeInstances per region, first page only
 *  (MaxResults 25), in the order given, at most LIST_MAX_REGIONS. Nothing here may be read as "none": a region
 *  past the cap, not valid, denied or unreadable is unchecked; a page with a nextToken is truncated. `public`
 *  keeps the instances that have a public IPv4 (`ipAddress`); publicIps holds it for every listed instance. */
export async function listInstances(
  creds: AwsCredentials, account: string, regions: string[], filter: ListFilter, fetcher: typeof fetch = fetch,
): Promise<{ ok: true; records: SourceRecord[]; publicIps: Record<string, string>; unchecked: string[]; truncated: string[] } | { ok: false; error: string }> {
  if (!(LIST_FILTERS as readonly string[]).includes(filter)) return { ok: false, error: 'That list filter is not supported' }
  const records: SourceRecord[] = []
  const publicIps: Record<string, string> = {}
  const unchecked: string[] = []
  const truncated: string[] = []
  const all = [...new Set(regions)]
  for (const region of all.slice(0, LIST_MAX_REGIONS)) {
    if (!REGION.test(region)) { unchecked.push(region); continue }
    const params: Record<string, string> = {
      Action: 'DescribeInstances', MaxResults: String(LIST_TOP), 'Filter.1.Name': 'instance-state-name',
      ...Object.fromEntries(LIST_STATES[filter].map((s, i) => [`Filter.1.Value.${i + 1}`, s])),
    }
    const r = await ec2(creds, region, params, fetcher)
    if (!r.ok || !r.xml.includes('DescribeInstancesResponse')) { unchecked.push(region); continue }
    let page: ReturnType<typeof parseInstances>
    let ips: Record<string, string>
    try { page = parseInstances(r.xml); ips = parsePublicIps(r.xml) } catch { unchecked.push(region); continue }
    const found = toAwsRecords(page.instances, account, region)
    for (const rec of found) {
      const ip = ips[rec.external_id]
      if (ip) publicIps[rec.external_id] = ip
      if (filter !== 'public' || ip) records.push(rec)
    }
    if (page.nextToken) truncated.push(region)
  }
  unchecked.push(...all.slice(LIST_MAX_REGIONS))
  return { ok: true, records, publicIps, unchecked, truncated }
}
