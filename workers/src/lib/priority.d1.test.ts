// lib/priority.ts on D1: the SQL tier, score, priority, fix-time target, effort and due status agree with the
// pure rules of lib/alertRank.ts (the Postgres originals are a323d95:lib/priority.ts and alertRank.test.ts).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { assets, events, tenants } from '../db/schema.d1'
import {
  clockStartExpr, dueAtExpr, dueStatusExpr, effortHoursExpr, effortKeyExpr, priorityExpr, rankScoreExpr, slaHoursExpr, slaKeyExpr, tierExpr,
} from './priority'
import { EFFORT_HOURS, SLA_DEFAULTS, dueOf, effortKeyOf, priorityOf, rankScore, slaKeyOf, tierOf, type RankInput } from './alertRank'
import { testEnv } from '../db/testing/appEnv'
import { kgQuery } from '../kg/store'
import { SOURCES_FOR_TEST as SOURCES } from '../kg/sync'
import { extractEvent } from '../kg/extract'

const HOUR = 3_600_000
type Case = { name: string; type: RankInput['type']; severity: RankInput['severity']; details: Record<string, unknown>; score?: string }

const CASES: Case[] = [
  { name: 'kev json true', type: 'cve_detected', severity: 'critical', details: { kev: true, shape: 'package' }, score: '9.80' },
  { name: 'kev false, no fix, package', type: 'cve_detected', severity: 'high', details: { kev: false, shape: 'package', fixable_count: 0 }, score: '7.35' },
  { name: 'package with fixes', type: 'cve_detected', severity: 'medium', details: { shape: 'package', fixable_count: 3 }, score: '6.45' },
  // offline AI triage (lib/aiTriage.ts): "unlikely here" is review (P4) at half the score, unless exploited
  { name: 'ai unlikely', type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 2, ai_triage: { exploitability: 'unlikely_on_this_host', confidence: 'medium' } }, score: '7.10' },
  { name: 'ai unlikely but kev', type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 2, kev_count: 1, ai_triage: { exploitability: 'unlikely_on_this_host' } }, score: '7.10' },
  { name: 'ai likely', type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 2, ai_triage: { exploitability: 'likely' } }, score: '7.10' },
  // an AI "likely" verdict lifts the score within the tier (high 85, medium 70); malware is P2 at 90 or more
  { name: 'ai likely high', type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 0, ai_triage: { exploitability: 'likely', confidence: 'high' } }, score: '7.10' },
  { name: 'ai likely medium', type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 2, ai_triage: { exploitability: 'likely', confidence: 'medium' } }, score: '7.10' },
  { name: 'malware release', type: 'cve_detected', severity: 'critical', details: { shape: 'package', fixable_count: 0, kev: false, malware: true, malware_scope: 'version' }, score: '6.00' },
  { name: 'malware release, ai unlikely', type: 'cve_detected', severity: 'critical', details: { shape: 'package', fixable_count: 0, malware: true, malware_scope: 'version', ai_triage: { exploitability: 'unlikely_on_this_host' } }, score: '6.00' },
  // a malware record covering every version of the name: a review (P4) at its own score, not halved
  { name: 'malware name match', type: 'cve_detected', severity: 'critical', details: { shape: 'package', fixable_count: 0, kev: false, malware: true, malware_scope: 'name' }, score: '6.00' },
  { name: 'malware, no scope stored', type: 'cve_detected', severity: 'critical', details: { shape: 'package', fixable_count: 0, malware: true }, score: '6.00' },
  { name: 'malware name match, ai likely high', type: 'cve_detected', severity: 'critical', details: { shape: 'package', fixable_count: 0, malware: true, malware_scope: 'name', ai_triage: { exploitability: 'likely', confidence: 'high' } }, score: '6.00' },
  { name: 'malware name match, ai unlikely', type: 'cve_detected', severity: 'critical', details: { shape: 'package', fixable_count: 0, malware: true, malware_scope: 'name', ai_triage: { exploitability: 'unlikely_on_this_host' } }, score: '6.00' },
  // a MyCERT advisory carried by the package alert (R12 folded in): exploited makes it P2 like KEV, even with no fix or an
  // AI "unlikely"; not exploited changes nothing
  { name: 'advisory exploited, no fix', type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 0, advisories: [{ id: 'x', exploited: true }] }, score: '6.20' },
  { name: 'advisory exploited, ai unlikely', type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 2, advisories: [{ id: 'x', exploited: true }], ai_triage: { exploitability: 'unlikely_on_this_host' } }, score: '6.20' },
  { name: 'advisory not exploited', type: 'cve_detected', severity: 'high', details: { shape: 'package', fixable_count: 2, advisories: [{ id: 'x', exploited: false }] }, score: '6.20' },
  { name: 'cve without score', type: 'cve_detected', severity: 'low', details: {} },
  { name: 'kev_count', type: 'vulnerable_service', severity: 'high', details: { kev_count: 2, max_cvss: 8.1 } },
  { name: 'service no cvss', type: 'vulnerable_service', severity: 'medium', details: {} },
  { name: 'service with cvss', type: 'vulnerable_service', severity: 'high', details: { max_cvss: 7.5 } },
  { name: 'patch exploited', type: 'os_patch_missing', severity: 'high', details: { exploited: 2, critical: 0 } },
  { name: 'patch critical', type: 'os_patch_missing', severity: 'high', details: { exploited: 0, critical: 1 } },
  { name: 'patch plain', type: 'os_patch_missing', severity: 'medium', details: {} },
  { name: 'watchlist', type: 'cti_match', severity: 'critical', details: { match_kind: 'watchlist' } },
  { name: 'advisory product (R12)', type: 'cti_match', severity: 'high', details: { match_kind: 'watchlist', rule: 'R12', exploited: false } },
  { name: 'advisory product exploited (R12)', type: 'cti_match', severity: 'high', details: { match_kind: 'watchlist', rule: 'R12', exploited: true } },
  { name: 'cti high', type: 'cti_match', severity: 'high', details: { match_kind: 'ioc' } },
  { name: 'cti medium', type: 'cti_match', severity: 'medium', details: {} },
  { name: 'exposure', type: 'exposure', severity: 'critical', details: {} },
  { name: 'baseline', type: 'security_baseline', severity: 'low', details: {} },
  { name: 'risky port number', type: 'port_opened', severity: 'high', details: { port: 23 } },
  { name: 'risky port text', type: 'port_opened', severity: 'medium', details: { port: '445' } },
  { name: 'plain port', type: 'port_opened', severity: 'low', details: { port: 8080 } },
  { name: 'port with letters', type: 'port_opened', severity: 'low', details: { port: '23x' } },
  { name: 'no port', type: 'port_opened', severity: 'low', details: {} },
  { name: 'new device', type: 'new_device', severity: 'medium', details: {} },
  { name: 'config change', type: 'config_change', severity: 'high', details: {} },
  { name: 'retired active', type: 'retired_active', severity: 'critical', details: {} },
  // a fix check (playbooks/learn.ts) found the fix did not work, or the problem came back: +15 within its tier, capped
  { name: 'fix failed', type: 'exposure', severity: 'medium', details: { fix_failed: true } },
  { name: 'fix failed, capped', type: 'cve_detected', severity: 'critical', details: { kev: true, shape: 'package', fix_failed: true }, score: '9.80' },
  { name: 'fix failed false', type: 'exposure', severity: 'medium', details: { fix_failed: false } },
]

async function world() {
  const t = testDb()
  const plain = await seedTenant(t.db)
  const custom = await seedTenant(t.db, { slaPolicy: { critical: 10, high: 20, review: 5, kev: 100, compromise: 2 } })
  return { t, plain, custom }
}

test('SQL tier, score, priority, SLA key and effort equal alertRank.ts for every alert shape, criticality and exposure', async () => {
  const { t, plain } = await world()
  try {
    const seen: { id: string; input: RankInput; name: string }[] = []
    for (const [crit, net] of [[3, false], [1, true], [5, false], [8, true], [10, true]] as const) {
      const assetId = await seedAsset(t.db, { tenantId: plain, hostname: `h-${crit}-${net}`, criticalityScore: crit, isInternetFacing: net })
      for (const c of CASES) {
        const id = await seedEvent(t.db, { assetId, eventType: c.type, severity: c.severity, details: c.details, compositeRiskScore: c.score })
        seen.push({ id, name: c.name, input: { type: c.type, severity: c.severity, details: c.details, compositeRiskScore: c.score ? Number(c.score) : null, internetFacing: net, criticality: crit } })
      }
    }
    const rows = await t.db.select({
      id: events.eventId, tier: tierExpr, rank: rankScoreExpr, priority: priorityExpr, slaKey: slaKeyExpr, slaHours: slaHoursExpr,
      effortKey: effortKeyExpr, effortHours: effortHoursExpr,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    assert.equal(rows.length, seen.length)
    const byId = new Map(rows.map((r) => [r.id, r]))
    for (const s of seen) {
      const r = byId.get(s.id)!
      const label = `${s.name} crit=${s.input.criticality} net=${s.input.internetFacing}`
      const tier = tierOf(s.input)
      assert.equal(Number(r.tier), tier, `tier ${label}`)
      assert.equal(Number(r.rank), rankScore(s.input), `rank ${label}`)
      assert.equal(Number(r.priority), priorityOf(s.input), `priority ${label}`)
      const key = slaKeyOf(tier, s.input.severity, s.input.internetFacing)
      assert.equal(r.slaKey, key, `slaKey ${label}`)
      assert.equal(Number(r.slaHours), SLA_DEFAULTS[key], `slaHours ${label}`)
      const ek = effortKeyOf(s.input)
      assert.equal(r.effortKey, ek, `effortKey ${label}`)
      assert.equal(Number(r.effortHours), EFFORT_HOURS[ek], `effortHours ${label}`)
      assert.equal(typeof r.tier, 'number')
      assert.equal(typeof r.priority, 'number')
    }
  } finally { t.close() }
})

test('a kev stored as the string "true" is exploited, as Postgres ->> read it (the pure rule wants a boolean)', async () => {
  const { t, plain } = await world()
  try {
    const assetId = await seedAsset(t.db, { tenantId: plain, hostname: 'a', criticalityScore: 5 })
    const stringKev = await seedEvent(t.db, { assetId, eventType: 'cve_detected', severity: 'high', details: { kev: 'true' }, compositeRiskScore: '10.00' })
    const falseKev = await seedEvent(t.db, { assetId, eventType: 'cve_detected', severity: 'high', details: { kev: 'false' }, compositeRiskScore: '10.00' })
    const rows = await t.db.select({ id: events.eventId, tier: tierExpr }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    assert.equal(Number(rows.find((r) => r.id === stringKev)!.tier), 2)
    assert.equal(Number(rows.find((r) => r.id === falseKev)!.tier), 3)
  } finally { t.close() }
})

test('rank score rounds half away from zero like Postgres numeric (72.25 + 7.5 = 79.75 -> 79.8)', async () => {
  const { t, plain } = await world()
  try {
    const assetId = await seedAsset(t.db, { tenantId: plain, hostname: 'a', criticalityScore: 5 })
    await seedEvent(t.db, { assetId, eventType: 'new_device', severity: 'critical', details: {} })
    const [r] = await t.db.select({ rank: rankScoreExpr }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    assert.equal(Number(r!.rank), 79.8)
  } finally { t.close() }
})

test('the tenant fix-time policy overrides the default; a key it lacks falls back; due_at and status follow the clock start', async () => {
  const { t, plain, custom } = await world()
  try {
    const now = Date.now()
    const mk = async (tenantId: string, severity: RankInput['severity'], type: RankInput['type'], hoursAgo: number, over: Record<string, unknown> = {}) => {
      const assetId = await seedAsset(t.db, { tenantId, hostname: `x${Math.random()}`, criticalityScore: 5 })
      return seedEvent(t.db, { assetId, eventType: type, severity, details: {}, firstSeen: new Date(now - hoursAgo * HOUR), ...over })
    }
    const crit = await mk(custom, 'critical', 'exposure', 5)                // custom critical = 10 h: 5 h old -> due_soon? 10h window, 5 h left of 10: on_track
    const soon = await mk(custom, 'critical', 'exposure', 8.5)              // 1.5 h left <= 2.5 h: due_soon
    const late = await mk(custom, 'critical', 'exposure', 12)               // past 10 h: overdue
    const med = await mk(custom, 'medium', 'exposure', 1)                   // custom has no medium: default 90 days = 2160 h
    const plainHigh = await mk(plain, 'high', 'exposure', 24 * 29)          // default 720 h: 29 days old -> 24 h left <= 180 h: due_soon
    const reopened = await mk(plain, 'high', 'exposure', 24 * 100, { reopenedAt: new Date(now - 2 * HOUR) }) // clock restarts at reopen
    const rows = await t.db.select({ id: events.eventId, hours: slaHoursExpr, due: dueAtExpr, status: dueStatusExpr, start: clockStartExpr, first: events.firstSeen, tier: tierExpr })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    const by = new Map(rows.map((r) => [r.id, r]))
    const expect = async (id: string, hours: number, status: string) => {
      const r = by.get(id)!
      assert.equal(Number(r.hours), hours)
      const start = new Date(String(r.start))
      const want = dueOf(start, hours, new Date())
      assert.equal(typeof r.due, 'string')
      assert.equal(r.due, want.dueAt.toISOString())
      assert.equal(r.status, status)
      assert.equal(want.status, status)
    }
    await expect(crit, 10, 'on_track')
    await expect(soon, 10, 'due_soon')
    await expect(late, 10, 'overdue')
    await expect(med, 2160, 'on_track')
    await expect(plainHigh, 720, 'due_soon')
    await expect(reopened, 720, 'on_track')
    assert.equal(new Date(String(by.get(reopened)!.start)).getTime(), now - 2 * HOUR)
    // tier 2 (KEV) uses kev / kev_exposed
    const k = await mk(custom, 'high', 'cve_detected', 1, { details: { kev: true }, compositeRiskScore: '9.00' })
    const [kr] = await t.db.select({ hours: slaHoursExpr }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(eq(events.eventId, k))
    assert.equal(Number(kr!.hours), 100)
    // a tenant without a row falls back to the default (assets without a tenant)
    const noTenant = await seedAsset(t.db, { tenantId: plain, hostname: 'nt' })
    await t.db.update(tenants).set({ slaPolicy: {} }).where(eq(tenants.tenantId, plain))
    const e = await seedEvent(t.db, { assetId: noTenant, eventType: 'exposure', severity: 'low', details: {} })
    const [er] = await t.db.select({ hours: slaHoursExpr }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(eq(events.eventId, e))
    assert.equal(Number(er!.hours), SLA_DEFAULTS.low)
  } finally { t.close() }
})

test('the graph\'s alert facts equal the SQL tier, score and due for every case', async () => {
  const { t, plain, custom } = await world()
  try {
    const ids: { id: string; label: string }[] = []
    for (const tenant of [plain, custom]) {
      for (const [crit, net] of [[3, false], [8, true]] as const) {
        const assetId = await seedAsset(t.db, { tenantId: tenant, hostname: `g-${crit}-${net}`, criticalityScore: crit, isInternetFacing: net })
        for (const c of CASES) {
          const id = await seedEvent(t.db, { assetId, eventType: c.type, severity: c.severity, details: c.details, compositeRiskScore: c.score })
          ids.push({ id, label: `${c.name} crit=${crit} net=${net} tenant=${tenant === plain ? 'plain' : 'custom'}` })
        }
      }
    }
    const sqlRows = await t.db.select({ id: events.eventId, tier: tierExpr, rank: rankScoreExpr, due: dueAtExpr })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    const byId = new Map(sqlRows.map((r) => [r.id, r]))
    const q = kgQuery(testEnv(t))
    for (let i = 0; i < ids.length; i += 50) {
      const chunk = ids.slice(i, i + 50)
      const rows = await q(SOURCES.events!.sql, [chunk.map((x) => x.id)], SOURCES.events!.decode)
      for (const row of rows) {
        const label = chunk.find((x) => x.id === row.event_id)!.label
        const node = extractEvent(row).nodes[0]!
        const r = byId.get(String(row.event_id))!
        assert.equal(node.props.priority, `P${Number(r.tier)}`, label)
        assert.equal(node.props.priorityScore, Number(r.rank), label)
        assert.equal(node.props.due, r.due, label)
      }
    }
  } finally { t.close() }
})
