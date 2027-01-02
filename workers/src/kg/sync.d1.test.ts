// The outbox drain on D1: every SOURCES query runs on the engine and decodes to the Neon driver's JS types, the claim and the
// finish are keyed by what the claim saw, and a drain stays within D1's statement budget. Postgres originals: ANY($1::uuid[]),
// json_agg, jsonb_build_object, FOR UPDATE SKIP LOCKED, DELETE ... USING unnest, GREATEST.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedEverySource, seedTenant } from '../db/testing/seed'
import { drainOutbox, runKgSync, SOURCES_FOR_TEST as SOURCES, MAX_ATTEMPTS } from './sync'
import { kgQuery, type Q, type Stmt } from './store'
import { refreshProblems } from './problems'
import type { Env } from '../types'

interface CatalogColumn { name: string; kind: string; numericScale?: number }
const catalog = new Map((JSON.parse(readFileSync(path.join(process.cwd(), 'scripts', 'd1', 'catalog.staging.json'), 'utf8')) as { tables: Array<{ name: string; columns: CatalogColumn[] }> })
  .tables.map(t => [t.name, new Map(t.columns.map(c => [c.name, c]))]))
const CATALOG_TABLE: Record<string, string> = { asset_identification: 'assets' }

const raw = (t: ReturnType<typeof testDb>, sql: string, ...p: unknown[]) => t.raw.prepare(sql).all(...(p as never[])) as Array<Record<string, unknown>>
const outbox = (t: ReturnType<typeof testDb>) => raw(t, `SELECT table_name, row_pk, tenant_id, changed_at, claimed_until, attempts FROM kg_outbox ORDER BY table_name, row_pk`)

/** What the Neon driver gave for a catalog kind. */
function expectKind(col: CatalogColumn, v: unknown, where: string) {
  switch (col.kind) {
    case 'text': assert.equal(typeof v, 'string', where); break
    case 'timestamptz': assert.ok(v instanceof Date && !Number.isNaN(v.getTime()), `${where}: ${String(v)} is not a Date`); break
    case 'bool': assert.equal(typeof v, 'boolean', where); break
    case 'int': assert.equal(typeof v, 'number', where); assert.ok(Number.isInteger(v), where); break
    case 'decimal': assert.match(String(v), new RegExp(`^-?\\d+\\.\\d{${col.numericScale}}$`), where); assert.equal(typeof v, 'string', where); break
    case 'json': assert.equal(typeof v, 'object', where); break
    case 'array': assert.ok(Array.isArray(v), where); break
    default: assert.fail(`${where}: no expectation for kind ${col.kind}`)
  }
}

test('every source query runs on D1 and its decoded row has the Neon driver\'s JS types', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const ids = await seedEverySource(t.db, tenantId)
  const q = kgQuery(testEnv(t))
  assert.equal(Object.keys(SOURCES).length, 20)
  for (const [table, source] of Object.entries(SOURCES)) {
    const rows = await q(source.sql, [[ids[table as keyof typeof ids]]], source.decode)
    assert.equal(rows.length, 1, `${table}: one row`)
    const row = rows[0]!
    const cols = catalog.get(CATALOG_TABLE[table] ?? table)!
    assert.ok(Object.keys(row).includes(source.pk), `${table}: selects its key ${source.pk}`)
    for (const [name, v] of Object.entries(row)) {
      assert.ok(v !== null && v !== undefined, `${table}.${name} is NULL in the seed`)
      const col = cols.get(name)
      if (col) expectKind(col, v, `${table}.${name}`)
    }
  }
  // computed columns, by hand
  const asset = (await q(SOURCES.assets!.sql, [[ids.assets]], SOURCES.assets!.decode))[0]!
  assert.deepEqual(asset.inv_os, { name: 'Ubuntu', version: '22.04' })
  assert.deepEqual(asset.id_inventory, { os: { name: 'Ubuntu', version: '22.04' }, hardware: { cpu: 'Xeon', ram_gb: 64 } })
  assert.equal(typeof asset.security_baseline_target, 'number')
  assert.equal(asset.security_baseline_percent, '72.5')
  assert.ok(Array.isArray(asset.seen_by) && asset.seen_by.length === 3)
  const ev = (await q(SOURCES.events!.sql, [[ids.events]], SOURCES.events!.decode))[0]!
  assert.equal(ev.composite_risk_score, '7.50')
  assert.equal(ev.indicators.length, 2)
  assert.deepEqual(Object.keys(ev.indicators[0]).sort(), ['attack_software', 'attack_techniques', 'indicator_id', 'indicator_type', 'malware_family', 'source', 'value'])
  assert.equal(typeof ev.internet_facing, 'boolean')
  assert.ok(ev.clock_start instanceof Date)
  assert.equal(typeof ev.sla_policy, 'object')
  assert.equal(typeof ev.criticality_score, 'number')
  const adv = (await q(SOURCES.advisories!.sql, [[ids.advisories]], SOURCES.advisories!.decode))[0]!
  assert.equal(typeof adv.internet_facing, 'boolean')
  assert.ok(adv.clock_start instanceof Date)
  assert.equal(typeof adv.sla_policy, 'object')
  assert.equal(typeof adv.details, 'object')
  const sensors = (await q(SOURCES.discovery_sensors!.sql, [[tenantId]], SOURCES.discovery_sensors!.decode))[0]!
  assert.deepEqual(sensors.sensors.map((s: Record<string, unknown>) => ({ ...s, agent_id: 'x' })), [{ network: '10.0.0.0/24', agent_id: 'x', agent_name: 'agent-1', manual: true }])
  const breach = (await q(SOURCES.breach_register!.sql, [[ids.breach_register]], SOURCES.breach_register!.decode))[0]!
  assert.equal(breach.notice_reason_recorded, true)
  assert.equal(breach.event_type, 'cve_detected')
  assert.deepEqual(breach.harm_criteria, ['identity_theft'])
  const ident = (await q(SOURCES.asset_identification!.sql, [[ids.assets]], SOURCES.asset_identification!.decode))[0]!
  assert.deepEqual(ident.device_type_hint, { guess: 'server', score: 0.9 })
  assert.deepEqual(ident.id_inventory.hardware, { cpu: 'Xeon', ram_gb: 64 })
  t.close()
})

test('no source query selects a secret, settings or SNMP column', () => {
  for (const [table, s] of Object.entries(SOURCES)) assert.doesNotMatch(s.sql, /\b(secret|secret_hint|settings|snmp_communities|api_key_hash|password_hash)\b/i, table)
})

test('json_agg replacements give null, not [], when there are no rows', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'lonely' })
  const eventId = await seedEvent(t.db, { assetId })
  const q = kgQuery(testEnv(t))
  const [a] = await q(SOURCES.assets!.sql, [[assetId]], SOURCES.assets!.decode)
  assert.equal(a!.seen_by, null)
  assert.equal(a!.inv_os, null, 'no endpoint inventory')
  assert.deepEqual(a!.id_inventory, { os: null, hardware: null })
  const [e] = await q(SOURCES.events!.sql, [[eventId]], SOURCES.events!.decode)
  assert.equal(e!.indicators, null)
  t.close()
})

test('seen_by keeps newest-first order and names an integration, else the plain reference', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const ids = await seedEverySource(t.db, tenantId)
  const q = kgQuery(testEnv(t))
  const [a] = await q(SOURCES.assets!.sql, [[ids.assets]], SOURCES.assets!.decode)
  assert.deepEqual(a!.seen_by.map((s: Record<string, unknown>) => [s.kind, s.ref]), [['intune', 'Intune prod'], ['scan', 'nmap'], ['agent', '']])
  assert.deepEqual(a!.seen_by.map((s: Record<string, unknown>) => s.last_seen), ['2026-12-03T00:00:00.000Z', '2026-12-02T00:00:00.000Z', '2026-12-01T00:00:00.000Z'])
  t.close()
})

test('a relationship across two companies is not read', async () => {
  const t = testDb()
  const a = await seedTenant(t.db), b = await seedTenant(t.db)
  const ids = await seedEverySource(t.db, a)
  const other = await seedAsset(t.db, { tenantId: b })
  t.raw.prepare(`UPDATE asset_relationships SET target_asset_id = ? WHERE relationship_id = ?`).run(other, ids.asset_relationships)
  const q = kgQuery(testEnv(t))
  assert.equal((await q(SOURCES.asset_relationships!.sql, [[ids.asset_relationships]], SOURCES.asset_relationships!.decode)).length, 0)
  t.close()
})

test('a drain applies asset, software, event, advisory and breach changes and empties the outbox', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const ids = await seedEverySource(t.db, tenantId)
  const q = kgQuery(testEnv(t))
  const queued = outbox(t).length
  assert.ok(queued >= 19)
  const r = await drainOutbox(q, testEnv(t))
  assert.equal(r.processed, queued)
  assert.equal(r.remaining, 0)
  assert.equal(r.quarantined, 0)
  assert.deepEqual(outbox(t), [])
  assert.ok(r.tenants.includes(tenantId))
  const keys = new Set(raw(t, `SELECT key FROM kg_nodes`).map(n => String(n.key)))
  for (const k of [`asset:${ids.assets}`, `software:${ids.asset_software}`, `event:${ids.events}`, `advisory:${ids.advisories}`, `breach:${ids.breach_register}`,
    `agent:${ids.agents}`, `topology:${ids.topology_nodes}`, `scan:${ids.scan_results}`, `sbom:${ids.sboms}`]) assert.ok(keys.has(k), k)
  const asset = raw(t, `SELECT props, body FROM kg_nodes WHERE key = ?`, `asset:${ids.assets}`)[0]!
  assert.match(String(asset.body), /web-01/)
  assert.equal(JSON.parse(String(asset.props)).inMyAssets, true)
  // an unchanged second pass writes nothing new and leaves nothing queued
  await drainOutbox(q, testEnv(t))
  assert.deepEqual(outbox(t), [])
  t.close()
})

test('a deleted source row removes its node and its company is still refreshed', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const ids = await seedEverySource(t.db, tenantId)
  const q = kgQuery(testEnv(t))
  await drainOutbox(q, testEnv(t))
  t.raw.prepare(`DELETE FROM asset_software WHERE software_id = ?`).run(ids.asset_software)
  const r = await drainOutbox(q, testEnv(t))
  assert.equal(raw(t, `SELECT key FROM kg_nodes WHERE key = ?`, `software:${ids.asset_software}`).length, 0)
  assert.deepEqual(r.tenants, [tenantId])
  t.close()
})

/** A Q whose batch runs `before` once, just before the first batch that reads asset rows (the claim is already made then). */
function interfering(base: Q, before: () => void): Q {
  const q = ((text, params, decode) => base(text, params, decode)) as Q
  let done = false
  q.batch = async (stmts: Stmt[]) => {
    if (!done && stmts.some(s => s.text.includes('FROM assets WHERE'))) { done = true; before() }
    return base.batch!(stmts)
  }
  q.stats = base.stats
  return q
}

test('a change in the same millisecond as the claim is not deleted by the finish', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'racy' })
  t.raw.prepare(`DELETE FROM kg_outbox WHERE table_name <> 'assets'`).run()
  const before = outbox(t)[0]!
  // The trigger's ON CONFLICT: same changed_at (same millisecond), claim cleared, attempts reset.
  const q = interfering(kgQuery(testEnv(t)), () => {
    t.raw.prepare(`UPDATE kg_outbox SET claimed_until = NULL, attempts = 0 WHERE row_pk = ?`).run(assetId)
  })
  await drainOutbox(q, testEnv(t))
  const after = outbox(t)
  assert.equal(after.length, 1, 'the row stays queued')
  assert.equal(after[0]!.row_pk, assetId)
  assert.equal(after[0]!.attempts, 0)
  assert.equal(after[0]!.claimed_until, null)
  assert.equal(after[0]!.changed_at, before.changed_at)
  t.close()
})

test('a row reclaimed by another drain after this claim expired is not deleted by the first drain', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId })
  t.raw.prepare(`DELETE FROM kg_outbox WHERE table_name <> 'assets'`).run()
  const q = interfering(kgQuery(testEnv(t)), () => {
    t.raw.prepare(`UPDATE kg_outbox SET claimed_until = '2099-01-01T00:00:00.000Z', attempts = attempts + 1 WHERE row_pk = ?`).run(assetId)
  })
  await drainOutbox(q, testEnv(t))
  const after = outbox(t)
  assert.equal(after.length, 1)
  assert.equal(after[0]!.claimed_until, '2099-01-01T00:00:00.000Z')
  t.close()
})

test('the claim skips claimed and quarantined rows and counts the attempt', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const ids = await Promise.all([1, 2, 3].map(() => seedAsset(t.db, { tenantId })))
  t.raw.prepare(`DELETE FROM kg_outbox WHERE table_name <> 'assets'`).run()
  t.raw.prepare(`UPDATE kg_outbox SET claimed_until = '2099-01-01T00:00:00.000Z' WHERE row_pk = ?`).run(ids[0]!)
  t.raw.prepare(`UPDATE kg_outbox SET attempts = ? WHERE row_pk = ?`).run(MAX_ATTEMPTS, ids[1]!)
  const q = kgQuery(testEnv(t))
  const claimed = await q(`UPDATE kg_outbox SET claimed_until = strftime('%Y-%m-%dT%H:%M:%fZ','now','+90 seconds'), attempts = attempts + 1
    WHERE rowid IN (SELECT rowid FROM kg_outbox WHERE (claimed_until IS NULL OR claimed_until < strftime('%Y-%m-%dT%H:%M:%fZ','now')) AND attempts < ${MAX_ATTEMPTS}
      AND (?2 IS NULL OR tenant_id = ?2) ORDER BY changed_at LIMIT ?1) RETURNING row_pk`, [10, null])
  assert.deepEqual(claimed.map(c => c.row_pk), [ids[2]])
  t.close()
})

test('a tenant drain claims only that company\'s rows and counts unresolved ones', async () => {
  const t = testDb()
  const a = await seedTenant(t.db), b = await seedTenant(t.db)
  const ia = await seedAsset(t.db, { tenantId: a, hostname: 'a-host' })
  const ib = await seedAsset(t.db, { tenantId: b, hostname: 'b-host' })
  t.raw.prepare(`DELETE FROM kg_outbox`).run()
  t.raw.prepare(`INSERT INTO kg_outbox (table_name, row_pk, tenant_id) VALUES ('assets', ?, ?), ('assets', ?, ?), ('assets', 'unknown-company', NULL)`).run(ia, a, ib, b)
  const q = kgQuery(testEnv(t))
  const r = await drainOutbox(q, testEnv(t), 500, a)
  assert.equal(r.processed, 1)
  assert.equal(r.remaining, 1, 'the company of the third row is not known yet; the other company\'s row is not counted')
  assert.deepEqual(outbox(t).map(o => [o.row_pk, o.claimed_until, o.attempts]).sort(), [[ib, null, 0], ['unknown-company', null, 0]].sort())
  assert.equal(raw(t, `SELECT key FROM kg_nodes WHERE key = ?`, `asset:${ib}`).length, 0)
  t.close()
})

test('a drain of 500 outbox rows across every source stays within 60 D1 statements', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  await seedEverySource(t.db, tenantId)
  const tables = Object.keys(SOURCES)
  const ins = t.raw.prepare(`INSERT OR IGNORE INTO kg_outbox (table_name, row_pk, tenant_id) VALUES (?, ?, ?)`)
  for (let i = 0; outbox(t).length < 500; i++) ins.run(tables[i % tables.length]!, `ghost-${i}`, tenantId)
  assert.equal(outbox(t).length, 500)
  const q = kgQuery(testEnv(t))
  const r = await drainOutbox(q, testEnv(t), 500)
  assert.equal(r.processed, 500)
  assert.equal(r.remaining, 0)
  assert.deepEqual(outbox(t), [])
  assert.ok(q.stats!.statements <= 60, `${q.stats!.statements} statements`)
  console.log(`[measure] 500-row drain: ${q.stats!.statements} statements`)
  t.close()
})

/** The queue as runKgSync uses it: messages sent are collected for the next job. */
function queueEnv(t: ReturnType<typeof testDb>, over: Partial<Env> = {}) {
  const sent: Array<Record<string, unknown>> = []
  const env = testEnv(t, { ...over, ADVISORY_QUEUE: { send: async (m: Record<string, unknown>) => { sent.push(m) } } as unknown as Env['ADVISORY_QUEUE'] })
  return { env, sent }
}

test('a 560-node topology rescan drains in 3 jobs, each under 1000 statements, leaving 560 topology nodes', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  t.raw.prepare(`DELETE FROM kg_outbox`).run()
  const ins = t.raw.prepare(`INSERT INTO topology_nodes (node_id, asset_id, tenant_id, node_type, layer, label) VALUES (?, NULL, ?, 'host', 4, ?)`)
  for (let i = 0; i < 560; i++) ins.run(`n${String(i).padStart(4, '0')}`, tenantId, `host-${i}`)
  assert.equal(outbox(t).filter(o => o.table_name === 'topology_nodes').length, 560)
  const { env, sent } = queueEnv(t)
  const jobs: number[] = []
  let flags: Record<string, unknown> = { signalled: true }
  for (let guard = 0; guard < 6; guard++) {
    const q = kgQuery(env)
    await runKgSync(q, env, async () => {}, flags)
    jobs.push(q.stats!.statements)
    const next = sent.shift()
    if (!next) break
    flags = { signalled: !next.followUp, owesSweep: !!next.owesSweep }
  }
  assert.equal(jobs.length, 3, `jobs: ${jobs}`)
  for (const n of jobs) assert.ok(n < 1000, `${n} statements`)
  console.log(`[measure] 560-node rescan jobs: ${jobs.join(', ')} statements`)
  assert.equal((raw(t, `SELECT count(*) AS n FROM kg_nodes WHERE type = 'topology'`)[0]!.n), 560)
  assert.deepEqual(outbox(t), [])
  t.close()
})

test('runKgSync with 6 touched companies and a backfill stays within 400 statements', async () => {
  const t = testDb()
  for (let i = 0; i < 6; i++) {
    const tenantId = await seedTenant(t.db)
    for (let k = 0; k < 4; k++) await seedAsset(t.db, { tenantId, hostname: `h${i}-${k}`, ipAddress: `10.${i}.0.${k}`, criticalityScore: 9, isInternetFacing: true })
  }
  // nodes already in the graph that have no vector yet: the backfill's work
  for (let i = 0; i < 40; i++) t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, body) VALUES (?, 'platform', 'doc', 't', 'b')`).run(`doc:${i}`)
  t.raw.prepare(`DELETE FROM kg_outbox WHERE table_name <> 'assets'`).run()
  // The AI is asked for each batch of nodes; a failing first call would leave the drained nodes to the backfill too.
  let calls = 0
  const ai = { run: async (_m: string, i: { text: string[] }) => { calls++; return calls === 1 ? {} : { data: i.text.map(() => [0.1, 0.2]) } } } as unknown as Env['AI']
  const { env } = queueEnv(t, { AI: ai })
  const q = kgQuery(env)
  await runKgSync(q, env, tenantId => refreshProblems(q, env, tenantId), { signalled: true })
  assert.ok(q.stats!.statements <= 400, `${q.stats!.statements} statements`)
  console.log(`[measure] runKgSync, 6 companies + backfill: ${q.stats!.statements} statements, AI calls ${calls}`)
  assert.equal(raw(t, `SELECT count(*) AS n FROM kg_nodes WHERE type = 'status'`)[0]!.n, 6, 'every touched company was refreshed')
  assert.ok(Number(raw(t, `SELECT count(*) AS n FROM kg_nodes WHERE embedding IS NOT NULL`)[0]!.n) > 0, 'the backfill filled vectors')
  t.close()
})

test('the D1 query-limit error leaves rows for the next drain without counting attempts', async () => {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const ids = await Promise.all([1, 2, 3].map(i => seedAsset(t.db, { tenantId, hostname: `h${i}` })))
  t.raw.prepare(`DELETE FROM kg_outbox WHERE table_name <> 'assets'`).run()
  const base = kgQuery(testEnv(t))
  const q = ((text, params, decode) => base(text, params, decode)) as Q
  q.batch = async (stmts: Stmt[]) => {
    if (stmts.some(s => s.text.includes('INSERT INTO kg_nodes'))) throw new Error('D1_ERROR: Too many API requests by single Worker invocation.')
    return base.batch!(stmts)
  }
  const r = await drainOutbox(q, testEnv(t))
  assert.equal(r.processed, 0)
  const rows = outbox(t)
  assert.equal(rows.length, 3)
  for (const o of rows) { assert.equal(o.attempts, 0, 'no attempt counted'); assert.equal(o.claimed_until, null, 'free to claim again') }
  assert.equal(r.remaining, 3)
  // and the next drain, with the limit lifted, applies them
  const next = await drainOutbox(kgQuery(testEnv(t)), testEnv(t))
  assert.equal(next.processed, 3)
  assert.deepEqual(outbox(t), [])
  t.close()
})
