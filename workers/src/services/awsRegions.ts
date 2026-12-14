// Which AWS regions hold servers. A sync reads only those (a Worker run has a 50-subrequest budget), so
// a search over every region runs on its own: from Test, and once a day from the cron for one stale
// connection. The result is saved with ONE update (found_regions + regions_checked_at).
import { and, eq, sql } from 'drizzle-orm'
import { jsonMerge } from '../db/d1Sql'
import type { DB } from '../db/client'
import type { Env } from '../types'
import { integrations } from '../db/schema.d1'
import { AWS_AUDIENCE, signAssertion, tenantSubject } from '../lib/oidcIssuer'
import type { AwsSettings } from '../lib/integrations/aws'
import { assumeRole, searchRegions } from '../lib/integrations/awsClient'
import type { AwsCredentials } from '../lib/integrations/awsSign'

type IntegrationRow = typeof integrations.$inferSelect

export const REGION_SEARCH_DAYS = 7

/** No person-chosen regions AND: nothing found yet (retry daily, a failed search is stamped too) or the last
 *  search is older than 7 days. */
export function needsRegionSearch(settings: AwsSettings, now: Date): boolean {
  if (settings.regions?.length) return false
  const at = Date.parse(settings.regions_checked_at ?? '')
  const age = Number.isNaN(at) ? Infinity : now.getTime() - at
  return age > (Array.isArray(settings.found_regions) ? REGION_SEARCH_DAYS : 1) * 86400_000
}

/** found regions, plus blocked ones that held instances before (their stored records must stay). */
export function savedRegions(previous: string[] | undefined, found: string[], skipped: string[]): string[] {
  const prev = new Set(previous ?? [])
  return [...new Set([...found, ...skipped.filter((r) => prev.has(r))])]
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
  const settings = row.settings as AwsSettings
  // ONE update either way, merged into the stored settings and only while the role is still the one searched.
  // A failure only stamps the time (found_regions kept) so one broken connection cannot hog every night.
  const save = (patch: Record<string, unknown>) => db.update(integrations)
    .set({ settings: jsonMerge(integrations.settings, patch), updatedAt: new Date() })
    .where(sql`${integrations.integrationId} = ${row.integrationId} AND ${integrations.settings}->>'role_arn' = ${settings.role_arn}`)
  const checked = new Date().toISOString()
  let use = creds
  if (!use) {
    const a = await awsCredentials(env, row)
    if (!a.ok) { await save({ regions_checked_at: checked }); return a }
    use = a.creds
  }
  const found = await searchRegions(use)
  if (!found.ok) { await save({ regions_checked_at: checked }); return found }
  await save({ found_regions: savedRegions(settings.found_regions, found.regions, found.skipped), regions_checked_at: checked })
  return { ok: true, regions: found.regions, skipped: found.skipped }
}

const checkedAt = (s: AwsSettings): number => Date.parse(s.regions_checked_at ?? '') || 0   // never searched sorts first

/** The connection to search tonight: due ones only, never-searched first, then the oldest search. */
export function pickStale<T extends { settings: unknown }>(rows: T[], now: Date): T | null {
  const due = rows.filter((r) => needsRegionSearch(r.settings as AwsSettings, now))
    .sort((a, b) => checkedAt(a.settings as AwsSettings) - checkedAt(b.settings as AwsSettings))
  return due[0] ?? null
}

/** The cron step: one connection per run. */
export async function searchOneStaleAwsConnection(env: Env, db: DB, now: Date = new Date()): Promise<string> {
  const rows = await db.select().from(integrations).where(and(eq(integrations.kind, 'aws'), eq(integrations.enabled, true)))
  const row = pickStale(rows, now)
  if (!row) return 'No AWS connection needs a region search'
  const r = await refreshAwsRegions(env, db, row)
  return r.ok ? `Region search for ${row.name}: ${r.regions.length} region(s) with servers, ${r.skipped.length} skipped`
    : `Region search for ${row.name} failed: ${r.error}`
}
