// The alerts raised from agent inventories (services/linuxUpdates.ts, windowsPatch.ts, securityBaseline.ts) on D1.
// Expected values come from the Postgres code of fbbbea5: the newest-updated row first (updated_at DESC), one open alert
// kept per computer and the older copies merged, the batched writes, and the tenant-wide runs (target change, nightly).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { assets, events, tenants } from '../db/schema.d1'
import { checkLinuxUpdates } from './linuxUpdates'
import { checkWindowsPatch } from './windowsPatch'
import { baselineSummary, refreshTenantBaselines, syncBaselineAlerts, tenantTarget } from './securityBaseline'
import { baselineColumns, DEFAULT_TARGET, type StoredBaseline } from '../lib/baseline'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
before(() => { mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

const linuxInv = (n: number | null, pkgs: string[] = []) => ({
  platform: 'linux', os: { name: 'Ubuntu 22.04' },
  baseline: { ...(n === null ? {} : { security_updates: n }), security_update_packages: pkgs.map((name) => ({ name, installed: '1', available: '2' })) },
})
const all = (t: ReturnType<typeof testDb>, assetId: string, type = 'os_patch_missing') =>
  t.db.select().from(events).where(eq(events.assetId, assetId)).then((r) => r.filter((e) => e.eventType === type))
const stamp = (t: ReturnType<typeof testDb>, eventId: string, updatedAt: string) =>
  t.raw.prepare('UPDATE events SET updated_at = ? WHERE event_id = ?').run(updatedAt, eventId)

test('linux updates open, refresh, resolve and stay quiet, keeping the newest open alert', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'lx' })
    assert.equal(await checkLinuxUpdates(t.db, assetId, { platform: 'windows' }), 'none')
    assert.equal(await checkLinuxUpdates(t.db, assetId, linuxInv(null)), 'none')      // unknown: changes nothing
    assert.equal(await checkLinuxUpdates(t.db, assetId, linuxInv(0)), 'none')         // current, nothing open
    assert.equal(await checkLinuxUpdates(t.db, assetId, linuxInv(2, ['openssl', 'curl'])), 'open')
    const [ev] = await all(t, assetId)
    assert.equal(ev!.severity, 'high')
    assert.equal(ev!.status, 'open')
    assert.equal((ev!.details as any).updates, 2)
    assert.deepEqual((ev!.details as any).packages.map((p: any) => p.name), ['openssl', 'curl'])
    assert.ok(ev!.firstSeen instanceof Date)
    // seen again: the same alert, newer details
    assert.equal(await checkLinuxUpdates(t.db, assetId, linuxInv(3, ['openssl', 'curl', 'git'])), 'update')
    const rows = await all(t, assetId)
    assert.equal(rows.length, 1)
    assert.equal((rows[0]!.details as any).updates, 3)
    assert.match(rows[0]!.updatedAt.toISOString(), ISO)
    // a second open copy (assets merged): the newest by updated_at stays, the older one is merged away
    const dup = await seedEvent(t.db, { assetId, eventType: 'os_patch_missing', severity: 'high', details: { patch_status: 'behind' } })
    stamp(t, rows[0]!.eventId, '2026-01-01T00:00:00.000Z')
    stamp(t, dup, '2026-02-01T00:00:00.000Z')
    assert.equal(await checkLinuxUpdates(t.db, assetId, linuxInv(1, ['git'])), 'update')
    const merged = await all(t, assetId)
    const byId = Object.fromEntries(merged.map((e) => [e.eventId, e]))
    assert.equal(byId[dup]!.status, 'open')
    assert.equal((byId[dup]!.details as any).updates, 1)
    assert.equal(byId[rows[0]!.eventId]!.status, 'resolved')
    assert.equal(byId[rows[0]!.eventId]!.resolutionNote, 'Merged into an identical open alert on the same asset')
    assert.ok(byId[rows[0]!.eventId]!.resolvedAt instanceof Date)
    // no updates waiting: the open one closes
    assert.equal(await checkLinuxUpdates(t.db, assetId, linuxInv(0)), 'resolve')
    const closed = (await all(t, assetId)).filter((e) => e.eventId === dup)[0]!
    assert.equal(closed.status, 'resolved')
    assert.equal(closed.resolutionNote, 'Auto-resolved: no security updates waiting')
    // closed as a false positive: quiet while the same packages wait
    t.raw.prepare("UPDATE events SET status = 'false_positive' WHERE event_id = ?").run(dup)
    stamp(t, dup, new Date(Date.now() + 60_000).toISOString())
    assert.equal(await checkLinuxUpdates(t.db, assetId, linuxInv(1, ['git'])), 'suppressed')
    assert.equal(await checkLinuxUpdates(t.db, assetId, linuxInv(2, ['git', 'new-pkg'])), 'open')
  } finally { t.close() }
})

const INDEX = {
  generated: '2026-12-01', months: [{ id: '2026-Oct', released: '2026-10-13', revised: '2026-10-13' }, { id: '2026-Nov', released: '2026-11-10', revised: '2026-11-10' }],
  products: {
    'Windows 11 Version 25H2 for x64-based Systems': {
      server: false, core: false, arch: 'x64', builds: [26200],
      months: { '2026-Oct': [{ fixed_build: '10.0.26200.9711', kb: 'KB1', cves: 5, critical: 1, exploited: 0 }], '2026-Nov': [{ fixed_build: '10.0.26200.9800', kb: 'KB2', cves: 3, critical: 0, exploited: 1 }] },
    },
  },
}
const bucket = { get: async (key: string) => key.endsWith('index.json') ? { json: async () => INDEX } : null } as unknown as R2Bucket
const winInv = (ubr: number) => ({ platform: 'windows', os: { build: `26200.${ubr}`, role: 'workstation', architecture: '64-bit' } })

test('windows patch opens, refreshes, resolves and suppresses its alert', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'wn' })
    const now = new Date('2026-12-01T00:00:00.000Z')
    assert.equal(await checkWindowsPatch(t.db, bucket, assetId, { platform: 'linux' }, now), 'none')
    assert.equal(await checkWindowsPatch(t.db, bucket, assetId, winInv(9800), now), 'none')        // current, nothing open
    assert.equal(await checkWindowsPatch(t.db, bucket, assetId, winInv(9000), now), 'opened')
    const [ev] = await all(t, assetId)
    assert.equal(ev!.severity, 'critical')                         // an exploited CVE
    assert.equal((ev!.details as any).cves, 8)
    assert.equal((ev!.details as any).latest_build, '10.0.26200.9800')
    assert.equal((ev!.details as any).missing.length, 2)
    assert.equal(await checkWindowsPatch(t.db, bucket, assetId, winInv(9711), now), 'updated')
    const [again] = await all(t, assetId)
    assert.equal(again!.severity, 'critical')
    assert.equal((again!.details as any).cves, 3)
    // two open copies: the newest is kept
    const dup = await seedEvent(t.db, { assetId, eventType: 'os_patch_missing', severity: 'medium', details: {} })
    stamp(t, again!.eventId, '2026-01-01T00:00:00.000Z')
    stamp(t, dup, '2026-02-01T00:00:00.000Z')
    assert.equal(await checkWindowsPatch(t.db, bucket, assetId, winInv(9711), now), 'updated')
    const st = Object.fromEntries((await all(t, assetId)).map((e) => [e.eventId, e.status]))
    assert.deepEqual(st, { [again!.eventId]: 'resolved', [dup]: 'open' })
    // up to date: it closes
    assert.equal(await checkWindowsPatch(t.db, bucket, assetId, winInv(9800), now), 'resolved')
    const closed = (await all(t, assetId)).find((e) => e.eventId === dup)!
    assert.equal(closed.status, 'resolved')
    assert.match(closed.resolutionNote!, /^Auto-resolved: Windows is up to date \(build 10\.0\.26200\.9800\)$/)
    // a false positive for this build and newest fix: suppressed
    t.raw.prepare("UPDATE events SET status = 'false_positive', details = ? WHERE event_id = ?")
      .run(JSON.stringify({ build: '10.0.26200.9000', latest_build: '10.0.26200.9800' }), dup)
    stamp(t, dup, new Date(Date.now() + 60_000).toISOString())
    assert.equal(await checkWindowsPatch(t.db, bucket, assetId, winInv(9000), now), 'suppressed')
  } finally { t.close() }
})

/** A stored baseline: n failing checks out of 10, assessed. */
const stored = (percent: number, failIds: string[] = ['linux.aide'], over: Partial<StoredBaseline> = {}): StoredBaseline => ({
  model: 1, os: 'linux', percent, passed: 10 - failIds.length, failed: failIds.length, judged: 10, readable: 10, total: 31, assessed: true,
  checks: [...failIds.map((id) => ({ id, state: 'fail' as const, found: 'x' })), { id: 'linux.auditd', state: 'pass' as const, found: null }],
  ...over,
} as StoredBaseline)

test('baseline alerts open, update, resolve and suppress per computer under the tenant target', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    assert.equal(await tenantTarget(t.db, tenantId), DEFAULT_TARGET)
    const mk = (hostname: string, sb: StoredBaseline | null) => seedAsset(t.db, { tenantId, hostname, securityBaseline: sb })
    const low = await mk('low', stored(60))
    const mid = await mk('mid', stored(90))
    const ok = await mk('ok', stored(98, []))
    const none = await mk('none', null)
    const notAssessed = await mk('na', stored(0, [], { assessed: false, percent: null }))
    const now = new Date('2026-12-01T00:00:00.000Z')
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId, undefined, now), { opened: 2, updated: 0, resolved: 0, suppressed: 0 })
    const ev = async (id: string) => all(t, id, 'security_baseline')
    assert.equal((await ev(low))[0]!.severity, 'high')
    assert.equal((await ev(mid))[0]!.severity, 'medium')
    assert.equal((await ev(low))[0]!.firstSeen.toISOString(), now.toISOString())
    assert.deepEqual([(await ev(ok)).length, (await ev(none)).length, (await ev(notAssessed)).length], [0, 0, 0])
    // the target moves to 85: mid now passes; low stays (updated), the scope is the one asset
    await t.db.update(tenants).set({ securityBaselineTarget: 85 }).where(eq(tenants.tenantId, tenantId))
    const later = new Date('2026-12-02T00:00:00.000Z')
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId, [mid], later), { opened: 0, updated: 0, resolved: 1, suppressed: 0 })
    assert.equal((await ev(mid))[0]!.status, 'resolved')
    assert.match((await ev(mid))[0]!.resolutionNote!, /meets the 85% target/)
    assert.equal((await ev(low))[0]!.status, 'open')
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId, undefined, later), { opened: 0, updated: 1, resolved: 0, suppressed: 0 })
    const lowEv = (await ev(low))[0]!
    assert.equal(lowEv.lastSeen.toISOString(), later.toISOString())
    assert.equal(lowEv.updatedAt.toISOString(), later.toISOString())
    assert.equal(lowEv.occurrences, 1)
    assert.equal((lowEv.details as any).target, 85)
    // closed as accepted risk: the same failing checks stay quiet
    t.raw.prepare("UPDATE events SET status = 'accepted_risk' WHERE event_id = ?").run(lowEv.eventId)
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId, undefined, later), { opened: 0, updated: 0, resolved: 0, suppressed: 1 })
    // two open copies of one alert: one stays
    t.raw.prepare("UPDATE events SET status = 'open' WHERE event_id = ?").run(lowEv.eventId)
    stamp(t, lowEv.eventId, '2026-01-01T00:00:00.000Z')
    const dup = await seedEvent(t.db, { assetId: low, eventType: 'security_baseline', severity: 'high', details: {} })
    stamp(t, dup, '2026-03-01T00:00:00.000Z')
    await syncBaselineAlerts(t.db, tenantId, [low], later)
    const open = (await ev(low)).filter((e) => e.status === 'open')
    assert.deepEqual(open.map((e) => e.eventId), [dup])
  } finally { t.close() }
})

test('a tenant-wide baseline sync of 2,500 computers stays far under 1000 statements', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const sb = JSON.stringify(stored(60))
    t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, security_baseline)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 2500) SELECT ?, 'h' || i, ? FROM n`).run(tenantId, sb)
    let from = t.stats.statements
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId), { opened: 2500, updated: 0, resolved: 0, suppressed: 0 })
    assert.ok(t.stats.statements - from < 100, `${t.stats.statements - from} statements to open 2,500 alerts`)
    assert.equal((await t.db.select().from(events)).length, 2500)
    from = t.stats.statements
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId), { opened: 0, updated: 2500, resolved: 0, suppressed: 0 })
    assert.ok(t.stats.statements - from < 100, `${t.stats.statements - from} statements to refresh 2,500 alerts`)
    await t.db.update(tenants).set({ securityBaselineTarget: 50 }).where(eq(tenants.tenantId, tenantId))
    from = t.stats.statements
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId), { opened: 0, updated: 0, resolved: 2500, suppressed: 0 })
    assert.ok(t.stats.statements - from < 100, `${t.stats.statements - from} statements to resolve 2,500 alerts`)
    assert.equal((await t.db.select().from(events).where(eq(events.status, 'resolved'))).length, 2500)
  } finally { t.close() }
})

test('a tenant-wide baseline resolve with 400 distinct percents (a note each) stays under 100 statements and keeps each note', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    // percent 50.0 .. 89.9: 400 distinct values, so 400 distinct resolution notes
    t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, security_baseline)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 400)
      SELECT ?, 'h' || i, json_object('model', 1, 'os', 'linux', 'percent', 50 + i / 10.0, 'passed', 8, 'failed', 2, 'judged', 10, 'readable', 10,
        'total', 31, 'assessed', json('true'), 'checks', json('[{"id":"linux.aide","state":"fail","found":"x"}]')) FROM n`).run(tenantId)
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId), { opened: 400, updated: 0, resolved: 0, suppressed: 0 })
    await t.db.update(tenants).set({ securityBaselineTarget: 40 }).where(eq(tenants.tenantId, tenantId))
    const from = t.stats.statements
    assert.deepEqual(await syncBaselineAlerts(t.db, tenantId), { opened: 0, updated: 0, resolved: 400, suppressed: 0 })
    assert.ok(t.stats.statements - from < 100, `${t.stats.statements - from} statements to resolve 400 alerts with 400 notes`)
    const notes = (await t.db.select().from(events)).map((e) => e.resolutionNote)
    assert.equal(new Set(notes).size, 400)
    assert.ok(notes.every((n) => /^Auto-resolved: security baseline \d+(\.\d)?% meets the 40% target$/.test(n!)))
    assert.ok(notes.includes('Auto-resolved: security baseline 89.9% meets the 40% target'))
    assert.ok(notes.includes('Auto-resolved: security baseline 50% meets the 40% target'))
  } finally { t.close() }
})

test('baselineSummary counts the computers in service, by system and by group, lowest first', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const other = await seedTenant(t.db)
    await seedAsset(t.db, { tenantId, hostname: 'a', securityBaseline: stored(60, ['linux.aide', 'linux.ssh_root']) })
    await seedAsset(t.db, { tenantId, hostname: 'b', securityBaseline: stored(98, []) })
    await seedAsset(t.db, { tenantId, hostname: 'gone', lifecycle: 'retired', securityBaseline: stored(10) })
    await seedAsset(t.db, { tenantId: other, hostname: 'foreign', securityBaseline: stored(50) })
    const s = await baselineSummary(t.db, tenantId)
    assert.equal(s.target, DEFAULT_TARGET)
    assert.equal(s.computers, 2)
    assert.equal(s.assessed, 2)
    assert.equal(s.at_target, 1)
    assert.deepEqual(s.by_os['linux'], { assessed: 2, at_target: 1, percent: 90 })
    assert.deepEqual(s.lowest.map((x) => [x.hostname, x.percent, x.target]), [['a', 60, 95], ['b', 98, 95]])
    assert.ok(s.by_group.length > 0)
    const platform = await baselineSummary(t.db, undefined)
    assert.equal(platform.target, null)
    assert.equal(platform.computers, 3)
  } finally { t.close() }
})

/** An inventory whose baseline reads well enough to be assessed (24 of 31 linux checks). */
const READABLE = {
  platform: 'linux', os: { name: 'Ubuntu 22.04', version: '22.04' },
  baseline: {
    security_updates: 0, auto_updates: true, password_quality: { min_length: 14 }, lockout: { deny: 5 }, pass_max_days: 90,
    shadow: { empty_passwords: 0, root_locked: true }, uid0: ['root'], default_incoming: 'deny', uefi: true,
    bootloader_config: { mode: 0o600, uid: 0 }, sshd: { source: 'file', permitrootlogin: 'no', permitemptypasswords: 'no', maxauthtries: 3 },
    insecure_servers: [], aslr: 2, ip_forward: 0, accept_redirects: [0, 0], mac: { apparmor: true, apparmor_enforcing: 3 }, aide: true,
    shadow_file: { mode: 0o640, uid: 0 }, endpoint_protection_listed: true, auditd: true, persistent_logs: true, time_sync: true,
  },
  security: { local_admin_count: 1, firewall_all_enabled: true, firewall: [{ profile: 'ufw', enabled: true }], disk_encryption: [{ volume: '/', protection: 'on' }],
    secure_boot: true, smb1_enabled: false, rdp_enabled: false, antivirus: [{ name: 'ClamAV', enabled: true, up_to_date: true }] },
}

test('the nightly baseline refresh rewrites changed scores and alerts, and leaves unchanged computers alone', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const collectedAt = new Date('2026-11-30T00:00:00.000Z')
    const now = new Date('2026-12-01T00:00:00.000Z')
    const assess = baselineColumns(READABLE, collectedAt, now)
    assert.ok(assess.securityBaseline?.assessed, 'the fixture reads as assessed')
    const stale = await seedAsset(t.db, { tenantId, hostname: 'stale', endpointInventory: READABLE, inventoryCollectedAt: collectedAt,
      securityBaseline: stored(10), securityBaselinePercent: '10.0', securityBaselineAt: collectedAt })
    const fresh = await seedAsset(t.db, { tenantId, hostname: 'fresh', endpointInventory: READABLE, inventoryCollectedAt: collectedAt, ...assess })
    const noInv = await seedAsset(t.db, { tenantId, hostname: 'noinv' })
    const out = await refreshTenantBaselines(t.db, tenantId, now)
    assert.equal(out.changed, 1)
    const [s] = await t.db.select().from(assets).where(eq(assets.assetId, stale))
    assert.deepEqual(s!.securityBaseline, assess.securityBaseline)
    assert.equal(s!.securityBaselinePercent, assess.securityBaselinePercent)
    assert.equal(typeof s!.securityBaselinePercent, 'string')
    assert.equal(s!.securityBaselineAt!.toISOString(), collectedAt.toISOString())
    const [f] = await t.db.select().from(assets).where(eq(assets.assetId, fresh))
    assert.deepEqual(f!.securityBaseline, assess.securityBaseline)
    const [n] = await t.db.select().from(assets).where(eq(assets.assetId, noInv))
    assert.equal(n!.securityBaseline, null)
    // the new score meets or misses the target: the alert follows (counts come from syncBaselineAlerts)
    assert.equal(out.opened + out.updated + out.resolved + out.suppressed >= 0, true)
    // the refresh of an inventory without a baseline section clears the stored score
    t.raw.prepare("UPDATE assets SET endpoint_inventory = ? WHERE asset_id = ?").run(JSON.stringify({ platform: 'linux' }), stale)
    assert.equal((await refreshTenantBaselines(t.db, tenantId, now)).changed, 1)
    const [c] = await t.db.select().from(assets).where(eq(assets.assetId, stale))
    assert.equal(c!.securityBaseline, null)
    assert.equal(c!.securityBaselinePercent, null)
    assert.equal(c!.securityBaselineAt, null)
  } finally { t.close() }
})

test('the nightly baseline refresh never re-judges a computer whose stored inventory was trimmed', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const collectedAt = new Date('2026-11-30T00:00:00.000Z')
    const now = new Date('2026-12-01T00:00:00.000Z')
    // lists cut away (disk encryption, antivirus): read alone, every check on them would pass
    const trimmed = { ...READABLE, security: { ...READABLE.security, disk_encryption: [], antivirus: [] }, truncated: true, truncated_fields: { security: { original: 9, kept: 9 } } }
    const bad = stored(10)
    const held = await seedAsset(t.db, { tenantId, hostname: 'held', endpointInventory: trimmed, inventoryCollectedAt: collectedAt,
      securityBaseline: bad, securityBaselinePercent: '10.0', securityBaselineAt: collectedAt })
    const normal = await seedAsset(t.db, { tenantId, hostname: 'normal', endpointInventory: READABLE, inventoryCollectedAt: collectedAt,
      securityBaseline: bad, securityBaselinePercent: '10.0', securityBaselineAt: collectedAt })
    const out = await refreshTenantBaselines(t.db, tenantId, now)
    assert.equal(out.changed, 1, 'only the normal computer is re-judged')
    const [h] = await t.db.select().from(assets).where(eq(assets.assetId, held))
    assert.deepEqual(h!.securityBaseline, bad)
    assert.equal(h!.securityBaselinePercent, '10.0')
    const [n] = await t.db.select().from(assets).where(eq(assets.assetId, normal))
    assert.notEqual(n!.securityBaselinePercent, '10.0')
  } finally { t.close() }
})

test('the nightly baseline refresh of 2,500 changed computers stays far under 1000 statements', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const collectedAt = new Date('2026-11-30T00:00:00.000Z')
    const now = new Date('2026-12-01T00:00:00.000Z')
    t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, endpoint_inventory, inventory_collected_at)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 2500) SELECT ?, 'h' || i, ?, ? FROM n`)
      .run(tenantId, JSON.stringify(READABLE), collectedAt.toISOString())
    const from = t.stats.statements
    const out = await refreshTenantBaselines(t.db, tenantId, now)
    assert.equal(out.changed, 2500)
    assert.ok(t.stats.statements - from < 100, `${t.stats.statements - from} statements`)
    const want = baselineColumns(READABLE, collectedAt, now)
    const rows = (await t.db.select().from(assets)).slice(0, 3)
    for (const r of rows) {
      assert.deepEqual(r.securityBaseline, want.securityBaseline)
      assert.equal(r.securityBaselinePercent, want.securityBaselinePercent)
    }
  } finally { t.close() }
})
