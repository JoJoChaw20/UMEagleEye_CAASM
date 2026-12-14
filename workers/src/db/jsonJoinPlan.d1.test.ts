// UPDATE ... FROM json_each(?) on D1: the plan must drive from the JSON rows and reach the target table by its key.
// Without table statistics (D1 does not guarantee them) SQLite may plan `SEARCH <table> USING INDEX idx_<table>_tenant`
// and then scan json_each once per row of the table: measured 10,270 ms for 50,000 assets, 8 ms with
// `WITH v AS MATERIALIZED (SELECT ... FROM json_each(?)) UPDATE ... FROM v`. These tests run EXPLAIN QUERY PLAN on a database
// with no ANALYZE for every such statement shape, and check the source for one that was written another way.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { testDb } from './testing/sqliteDb'
import { seedAsset, seedTenant } from './testing/seed'
import { refreshEvents, resolveEventsWithNotes } from '../services/eventWrites'
import { planStatements } from '../services/packageAlerts'
import { ingestStatements } from '../services/ingestWrites'

type T = ReturnType<typeof testDb>
const SRC = join(process.cwd(), 'src')

/** Statements are only built by the callback; run them against the database (empty tables) to have them captured. */
async function exec(t: T, build: () => unknown[]): Promise<{ sql: string; table: string }[]> {
  const stmts = build()
  const seen: { sql: string; table: string }[] = []
  const orig = t.raw.prepare.bind(t.raw)
  ;(t.raw as unknown as { prepare: unknown }).prepare = (s: string) => {
    const m = /\bUPDATE\s+(\w+)/.exec(s)
    if (m && /json_each/.test(s)) seen.push({ sql: s, table: m[1]! })
    return orig(s)
  }
  try { await t.db.batch(stmts as never) } finally { (t.raw as unknown as { prepare: unknown }).prepare = orig }
  return seen
}

function plan(t: T, sqlText: string): string[] {
  const params = (sqlText.match(/\?/g) ?? []).map(() => '[]')
  return (t.raw.prepare(`EXPLAIN QUERY PLAN ${sqlText}`).all(...params) as { detail: string }[]).map((r) => r.detail)
}

// advisories has no index on event_id: its move is a scan of that table by nature, with the JSON rows materialized once (never a json_each scan per row)
const NO_KEY_INDEX = new Set(['advisories'])

function assertDrivenFromJson(t: T, s: { sql: string; table: string }) {
  const detail = plan(t, s.sql)
  if (NO_KEY_INDEX.has(s.table)) {
    assert.ok(detail.some((d) => /^MATERIALIZE/.test(d)), `rows not materialized: ${detail.join(' | ')}`)
    assert.equal(detail.filter((d) => /SCAN json_each/.test(d)).length, 1, `json_each scanned more than once: ${detail.join(' | ')}`)
    return
  }
  const lines = detail.filter((d) => new RegExp(`\\b(SEARCH|SCAN) ${s.table}\\b`).test(d))
  assert.ok(lines.length > 0, `no plan line for ${s.table}: ${detail.join(' | ')}`)
  for (const l of lines) {
    assert.match(l, /^SEARCH .* USING (INTEGER PRIMARY KEY|(COVERING )?INDEX sqlite_autoindex_|PRIMARY KEY)/,
      `${s.table} is not reached by its key: ${detail.join(' | ')}`)
  }
}

test('the alert writers reach events by key, driven from the JSON rows', async () => {
  const t = testDb()
  try {
    const found = await exec(t, () => [
      ...refreshEvents(t.db, [{ eventId: crypto.randomUUID(), severity: 'high', details: { a: 1 }, bump: true, reopen: true, note: 'n' } as never], new Date(), ['open']),
      ...resolveEventsWithNotes(t.db, [{ id: crypto.randomUUID(), note: 'x' }], new Date()),
    ])
    assert.ok(found.length >= 2)
    for (const s of found) assertDrivenFromJson(t, s)
  } finally { t.close() }
})

test('the package alert writers reach events, and advisories by their alert, driven from the JSON rows', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'h' })
    const details = { packages: [], summary: 's' } as never
    const planned = {
      alerts: [{ eventId: crypto.randomUUID(), isNew: false, key: 'k', severity: 'high', score: 5, details, status: 'open', note: 'n' }],
      resolve: [], merge: [{ from: crypto.randomUUID(), into: crypto.randomUUID(), moveAdvisory: true }], owner: new Map(), dismiss: new Set(),
    } as never
    const found = await exec(t, () => planStatements(t.db, assetId, planned, [], new Date()))
    assert.ok(found.some((s) => s.table === 'advisories'), 'the advisory move was built')
    assert.ok(found.some((s) => s.table === 'events'))
    for (const s of found) assertDrivenFromJson(t, s)
  } finally { t.close() }
})

test('the scan upload writers reach assets and addresses by key, driven from the JSON rows', async () => {
  const t = testDb()
  try {
    const now = new Date()
    const assetId = crypto.randomUUID(); const addressId = crypto.randomUUID()
    const found = await exec(t, () => ingestStatements(t.db, [
      { k: 'updateAsset', assetId, set: { ipAddress: '10.0.0.1', macAddress: null, hostname: 'h', hostKey: null, hardwareVendor: null, osInfo: {}, deviceType: 'unknown',
        deviceTypeSource: 'auto', deviceTypeHint: null, isInternetFacing: false, criticalityScore: 5, criticalityModel: 2, source: 'scan_active', lastScanned: now, updatedAt: now } },
      { k: 'updateAddress', addressId, set: { lastSeen: now, macAddress: null, networkKey: null } },
    ], now))
    assert.deepEqual(found.map((s) => s.table).sort(), ['asset_addresses', 'assets'])
    for (const s of found) assertDrivenFromJson(t, s)
  } finally { t.close() }
})

test('the network crawl writers reach assets by key even with the tenant predicate', async () => {
  const t = testDb()
  try {
    // the statements of routes/network.ts are built inline; their text is the shape under test
    const src = readFileSync(join(SRC, 'routes/network.ts'), 'utf8')
    assert.equal((src.match(/WITH j AS MATERIALIZED/g) ?? []).length, 2)
    // control: the shape without MATERIALIZED does get the slow plan on a database without statistics (else these tests prove nothing)
    const old = plan(t, `UPDATE assets SET network_location = j.loc FROM (SELECT json_extract(j.value, '$.assetId') AS id, json_extract(j.value, '$.loc') AS loc FROM json_each(?) j) AS j WHERE assets.asset_id = j.id AND assets.tenant_id = ?`)
    assert.match(old[0]!, /SEARCH assets USING INDEX idx_assets_tenant/)
    for (const col of ['network_device = j.record', 'network_location = j.loc']) {
      const s = { sql: `WITH j AS MATERIALIZED (SELECT json_extract(j.value, '$.assetId') AS id, json_extract(j.value, '$.x') AS record, json_extract(j.value, '$.x') AS loc FROM json_each(?) j)
        UPDATE assets SET ${col} FROM j WHERE assets.asset_id = j.id AND assets.tenant_id = ?`, table: 'assets' }
      assertDrivenFromJson(t, s)
    }
  } finally { t.close() }
})

// A statement of another shape (agent heartbeats, baselines, drift patches, merge undo, public addresses, EPSS) is checked in the source:
// any UPDATE ... FROM over json_each must put the rows in a MATERIALIZED CTE.
function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    return statSync(p).isDirectory() ? sources(p) : /\.ts$/.test(n) && !/\.test\.ts$/.test(n) ? [p] : []
  })
}

test('every UPDATE ... FROM over json_each in the Worker source is driven from a MATERIALIZED CTE', () => {
  const bad: string[] = []
  for (const file of sources(SRC)) {
    const lines = readFileSync(file, 'utf8').split(/\r?\n/)
    lines.forEach((line, i) => {
      if (!/\bUPDATE\s+([a-z_]+|\$\{)/.test(line) || !/(sql`|`)\s*UPDATE|^\s*UPDATE/.test(line)) return
      const own: string[] = []
      for (let k = i; k < lines.length && k < i + 14; k++) { own.push(lines[k]!); if (/`\)/.test(lines[k]!)) break }
      const text = own.join('\n')
      if (!/json_each\(\$\{/.test(text) || !/\bFROM\s+(\(SELECT|json_each|j\b|v\b|x\b)/.test(text)) return
      // the WITH comes before the UPDATE, on the lines above
      if (!/MATERIALIZED/.test(lines.slice(Math.max(0, i - 6), i).join('\n') + text)) bad.push(`${file.replace(SRC, 'src')}:${i + 1}`)
    })
  }
  assert.deepEqual(bad, [])
})
