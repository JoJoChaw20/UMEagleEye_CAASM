// The chatbot's live list (list_integration): the FIRST PAGE of one integration's VMs, EC2 instances or Snipe-IT
// assets, read now. No database writes. Sign-in exactly as findRecords (services/integrationSync.ts), then the
// first-page list functions (lib/integrations: listAzure, listInstances, listSnipe). Nothing here may be read as
// "none": complete is false, with the reason, whenever the provider has more or a part could not be read.
//
// Fetches, at most: Azure = token + 3 Resource Graph pages = 4; AWS = STS + 4 regions = 5; Snipe-IT = 1.
// signAssertion and openSecret run locally (Web Crypto) and fetch nothing.
//
// The settings and the secret are used here to sign in and are never returned. A failure's text is cut to 300
// characters like findRecords; the chat runner (kg/integrationList.ts) never shows it, only a generic message.
import type { Env } from '../types'
import { connectorOf } from '../lib/integrations/registry'
import { AZURE_AUDIENCE, signAssertion, tenantSubject } from '../lib/oidcIssuer'
import { openSecret } from '../lib/secretBox'
import { listAzure, type AzureSettings } from '../lib/integrations/azure'
import { listInstances } from '../lib/integrations/awsClient'
import { accountOf, regionsToRead, type AwsSettings } from '../lib/integrations/aws'
import { listSnipe, type SnipeSettings } from '../lib/integrations/snipeit'
import { listCustom, type CustomSettings } from '../lib/integrations/custom'
import { regionOrder } from '../lib/integrations/liveQuery'
import type { ListFilter, SourceRecord } from '../lib/integrations/types'
import { awsCredentials } from './awsRegions'
import type { IntegrationRow } from './integrationSync'

/** A live list. publicIps: external id → its public addresses. unchecked: AWS regions not read or not readable.
 *  reasons: why the list is not complete (short, our own words; no provider text, no settings). */
export type ListResult =
  | { ok: true; records: SourceRecord[]; publicIps: Record<string, string[]>; complete: boolean; unchecked?: string[]; reasons?: string[] }
  | { ok: false; error: string }

const incomplete = (reasons: string[]) => (reasons.length ? { complete: false, reasons } : { complete: true })

/** The first page of the integration's resources now. A disabled integration or a spreadsheet: no fetch. */
export async function listRecords(env: Env, row: IntegrationRow, filter: ListFilter): Promise<ListResult> {
  try {
    if (!row.enabled) return { ok: false, error: 'This integration is turned off' }
    if (row.kind === 'azure') {
      if (!env.OIDC_ISSUER || !env.OIDC_SIGNING_KEY) return { ok: false, error: 'Azure integrations are not set up on this server (token issuer missing)' }
      const assertion = await signAssertion({
        keyJson: env.OIDC_SIGNING_KEY, issuer: env.OIDC_ISSUER, subject: tenantSubject(row.tenantId), audience: AZURE_AUDIENCE,
      })
      const r = await listAzure(row.settings as AzureSettings, assertion, filter)
      if (!r.ok) return r
      return {
        ok: true, records: r.records, publicIps: r.publicIps,
        ...incomplete(r.complete ? [] : ['Azure has more than one page of results, or some VM details could not be read']),
      }
    }
    if (row.kind === 'aws') {
      const settings = row.settings as AwsSettings
      const regions = regionsToRead(settings)
      if (!regions) return { ok: false, error: 'Run Test to find the regions with servers' }
      // No region to read: nothing was read live, so this is not "none" (and no STS call is spent on it).
      if (!regions.length) {
        return { ok: true, records: [], publicIps: {}, unchecked: [], ...incomplete(['the region search found no AWS region with servers, so no region was read live']) }
      }
      const a = await awsCredentials(env, row)
      if (!a.ok) return a
      const { read, unchecked } = regionOrder(regions, null)
      const r = await listInstances(a.creds, accountOf(settings.role_arn), read, filter)
      if (!r.ok) return r
      const notRead = [...new Set([...r.unchecked, ...unchecked])]
      const reasons: string[] = []
      const readNone = read.every((region) => r.unchecked.includes(region))
      if (readNone) reasons.push(`no AWS region could be read; not read: ${notRead.join(', ')}`)
      else if (notRead.length) reasons.push(`these AWS regions were not read or could not be read: ${notRead.join(', ')}`)
      if (r.truncated.length) reasons.push(`these AWS regions have more instances than one page: ${r.truncated.join(', ')}`)
      const publicIps = Object.fromEntries(Object.entries(r.publicIps).map(([id, ip]) => [id, [ip]]))
      return { ok: true, records: r.records, publicIps, unchecked: notRead, ...incomplete(reasons) }
    }
    if (row.kind === 'snipeit') {
      if (!row.secret) return { ok: false, error: 'No API token stored' }
      const r = await listSnipe(row.settings as SnipeSettings, await openSecret(row.secret, env.INTEGRATION_KEY))
      if (!r.ok) return r
      const reasons = r.total === null ? ['Snipe-IT did not say how many assets it has']
        : r.total > r.records.length ? [`Snipe-IT has ${r.total} assets; only the first ${r.records.length} were read`] : []
      return { ok: true, records: r.records, publicIps: {}, ...incomplete(reasons) }
    }
    if (row.kind === 'custom') {
      if (!row.secret) return { ok: false, error: 'No key stored' }
      const r = await listCustom(row.settings as unknown as CustomSettings, await openSecret(row.secret, env.INTEGRATION_KEY))
      if (!r.ok) return r
      // the first page only: an arbitrary API seldom says how many it has
      return { ok: true, records: r.records, publicIps: {}, ...incomplete(['only the first page of the tool\'s list was read']) }
    }
    if (connectorOf(row.kind)?.uploaded) return { ok: false, error: 'A spreadsheet is not read live: its rows are the uploaded file' }
    return { ok: false, error: `Unknown integration kind ${row.kind}` }
  } catch (err) {
    return { ok: false, error: String(err instanceof Error ? err.message : err).slice(0, 300) }
  }
}
