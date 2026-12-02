// Which AWS regions hold servers. A sync reads only those (a Worker run has a 50-subrequest budget), so
// a search over every region runs on its own: from Test, and once a day from the cron for one stale
// connection. The result is saved with ONE update (found_regions + regions_checked_at).
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import type { Env } from '../types'
import { integrations } from '../db/schema'
import { AWS_AUDIENCE, signAssertion, tenantSubject } from '../lib/oidcIssuer'
import type { AwsSettings } from '../lib/integrations/aws'
import { assumeRole, searchRegions } from '../lib/integrations/awsClient'
import type { AwsCredentials } from '../lib/integrations/awsSign'

type IntegrationRow = typeof integrations.$inferSelect

export const REGION_SEARCH_DAYS = 7

/** No person-chosen regions AND (nothing found yet OR the last search is older than 7 days). */
export function needsRegionSearch(settings: AwsSettings, now: Date): boolean {
  if (settings.regions?.length) return false
  if (!Array.isArray(settings.found_regions) || !settings.regions_checked_at) return true
  const at = Date.parse(settings.regions_checked_at)
  return Number.isNaN(at) || now.getTime() - at > REGION_SEARCH_DAYS * 86400_000
}

/** Signs UMEagleEye's token and swaps it for the role's short-lived credentials. */
export async function awsCredentials(env: Env, row: IntegrationRow): Promise<{ ok: true; creds: AwsCredentials } | { ok: false; error: string }> {
  if (!env.OIDC_ISSUER || !env.OIDC_SIGNING_KEY) return { ok: false, error: 'AWS integrations are not set up on this server (token issuer missing)' }
  const assertion = await signAssertion({
    keyJson: env.OIDC_SIGNING_KEY, issuer: env.OIDC_ISSUER, subject: tenantSubject(row.tenantId), audience: AWS_AUDIENCE,
  })
  return assumeRole((row.settings as AwsSettings).role_arn, assertion, row.tenantId)
}

export async function refreshAwsRegions(env: Env, db: DB, row: IntegrationRow, creds?: AwsCredentials):
  Promise<{ ok: true; regions: string[]; skipped: string[] } | { ok: false; error: string }> {
  let use = creds
  if (!use) {
    const a = await awsCredentials(env, row)
    if (!a.ok) return a
    use = a.creds
  }
  const found = await searchRegions(use)
  if (!found.ok) return found
  const patch = { found_regions: found.regions, regions_checked_at: new Date().toISOString() }
  // merged into the stored settings, and only while the role is still the one searched
  await db.update(integrations)
    .set({ settings: sql`${integrations.settings} || ${JSON.stringify(patch)}::jsonb`, updatedAt: new Date() })
    .where(sql`${integrations.integrationId} = ${row.integrationId} AND ${integrations.settings}->>'role_arn' = ${(row.settings as AwsSettings).role_arn}`)
  return { ok: true, regions: found.regions, skipped: found.skipped }
}

const checkedAt = (s: AwsSettings): number => Date.parse(s.regions_checked_at ?? '') || 0   // never searched sorts first

/** The cron step: the enabled connection whose search is oldest (never searched first). One per run. */
export async function searchOneStaleAwsConnection(env: Env, db: DB, now: Date = new Date()): Promise<string> {
  const rows = await db.select().from(integrations).where(sql`${integrations.kind} = 'aws' AND ${integrations.enabled} = true`)
  const due = rows.filter((r) => needsRegionSearch(r.settings as AwsSettings, now))
    .sort((a, b) => checkedAt(a.settings as AwsSettings) - checkedAt(b.settings as AwsSettings))
  const row = due[0]
  if (!row) return 'No AWS connection needs a region search'
  const r = await refreshAwsRegions(env, db, row)
  return r.ok ? `Region search for ${row.name}: ${r.regions.length} region(s) with servers, ${r.skipped.length} skipped`
    : `Region search for ${row.name} failed: ${r.error}`
}
