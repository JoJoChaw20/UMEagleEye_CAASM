// A seeded organisation for the report tests (services/report*.ts): every priority, late fixes and late reviews,
// an owner by the alert and one by its advisory, a device owner name and an email that must never reach a report,
// fixes inside and outside a period, and another organisation whose alerts never count.
import { testDb } from './sqliteDb'
import { authHeaders, callApi, testEnv } from './appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from './seed'
import { advisories } from '../schema.d1'

export const HOUR = 3_600_000
export const DAY = 24 * HOUR
export const ago = (ms: number, from = Date.now()) => new Date(from - ms)

export const DEVICE_OWNER = 'Device Owner Name'
export const HANDLER_EMAIL = 'alice@example.com'

export async function seedReportWorld() {
  const t = testDb()
  const env = testEnv(t, { REPORTS_BUCKET: { get: async () => null, put: async () => null } as never })
  const tenantId = await seedTenant(t.db, { name: 'Lab network' })
  const other = await seedTenant(t.db, { name: 'Other org' })
  const boss = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const alice = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'alice', email: HANDLER_EMAIL } as never)
  const headers = await authHeaders(env, { userId: boss, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })

  const srv = await seedAsset(t.db, { tenantId, hostname: 'srv-01', ipAddress: '10.0.0.5', deviceType: 'server', isInternetFacing: true, criticalityScore: 8, owner: DEVICE_OWNER })
  const pc = await seedAsset(t.db, { tenantId, hostname: 'pc-01', ipAddress: '10.0.0.9', deviceType: 'workstation', isInternetFacing: false, owner: DEVICE_OWNER })
  const otherAsset = await seedAsset(t.db, { tenantId: other, hostname: 'other-01' })

  const ev = (assetId: string, over: Record<string, unknown>) =>
    seedEvent(t.db, { assetId, eventType: 'exposure', severity: 'medium', details: {}, ...over } as never)
  const e: Record<string, string> = {}
  // P1: a threat-intel match (high, an indicator) on the internet-facing server, 2 days old: past its 24-hour SLA, no owner
  e.p1 = await ev(srv, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc' }, firstSeen: ago(2 * DAY) })
  // P2: an exploited package (KEV) on the internal PC, 1 day old, handled by alice
  e.p2 = await ev(pc, { eventType: 'cve_detected', severity: 'high', assignedTo: alice, firstSeen: ago(DAY), details: {
    shape: 'package', package_name: 'openssl', package_version: '1.1.1', fix_to: '3.0.13', cve_count: 2, fixable_count: 2, kev: true, kev_count: 1,
    top_cves: [{ id: 'CVE-2024-0001', kev: true }] } })
  // P3 fixes past SLA (medium: 90 days; high: 30 days): alice's; the advisory's owner (alice); no one's
  e.lateAlice = await ev(srv, { assignedTo: alice, firstSeen: ago(100 * DAY) })
  e.lateAdvisory = await ev(pc, { firstSeen: ago(95 * DAY) })
  e.lateNobody = await ev(pc, { severity: 'high', firstSeen: ago(40 * DAY) })
  // P3 due in 3 days
  e.dueSoon = await ev(srv, { firstSeen: ago(87 * DAY) })
  // P4 reviews: one past its 7 days, one new
  e.lateReview = await ev(pc, { eventType: 'new_device', severity: 'low', firstSeen: ago(10 * DAY) })
  e.newReview = await ev(pc, { eventType: 'new_device', severity: 'low', firstSeen: ago(HOUR) })
  // closed: fixed on time 3 days ago; a review closed late 5 days ago
  e.fixed = await ev(srv, { status: 'resolved', firstSeen: ago(20 * DAY), resolvedAt: ago(3 * DAY) })
  e.closedLate = await ev(pc, { eventType: 'new_device', severity: 'low', status: 'resolved', firstSeen: ago(30 * DAY), resolvedAt: ago(5 * DAY) })
  // another organisation's possible compromise: never in this organisation's figures
  e.otherP1 = await seedEvent(t.db, { assetId: otherAsset, eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc' }, firstSeen: ago(2 * DAY) } as never)

  await t.db.insert(advisories).values({ eventId: e.lateAdvisory, summary: 'Patch it', recommendedAction: 'Update the package', status: 'open', assignedTo: alice } as never)

  const api = (path: string, h = headers) => callApi(env, 'GET', `/api/v1${path}`, { headers: h })
  const json = async (path: string, h = headers) => (await (await api(path, h)).json()) as any
  return { t, env, tenantId, other, boss, alice, headers, saHeaders, srv, pc, otherAsset, e, api, json }
}
export type ReportWorld = Awaited<ReturnType<typeof seedReportWorld>>
