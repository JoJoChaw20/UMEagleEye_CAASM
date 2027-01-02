// Post-load SQL (kg triggers, criticality/reopen rules, FTS5) run on node:sqlite in memory with the
// real D1 migration (drizzle-d1/) and the staging catalog, so every rule is proved on real tables.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { Catalog } from './catalog'
import { KG_TRIGGERS, PRIORITY_SQL, migrationRebuilds, postloadSql, postloadTriggerNames, preloadDropSql } from './postload'

const WORKERS = process.cwd()
const catalog = JSON.parse(readFileSync(path.join(WORKERS, 'scripts/d1/catalog.staging.json'), 'utf8')) as Catalog
const migrationDir = path.join(WORKERS, 'drizzle-d1')
const migration = readdirSync(migrationDir).filter((f) => f.endsWith('.sql')).sort()
  .map((f) => readFileSync(path.join(migrationDir, f), 'utf8')).join('\n')

const T1 = '11111111-1111-4111-8111-111111111111'
const T2 = '22222222-2222-4222-8222-222222222222'
const A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1'
const A2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2'
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

function freshDb(): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  for (const st of migration.split('--> statement-breakpoint')) if (st.trim()) db.exec(st)
  db.exec('PRAGMA foreign_keys = ON')
  db.exec(postloadSql(catalog))
  db.exec(`INSERT INTO tenants (tenant_id, name, slug) VALUES ('${T1}', 'one', 'one'), ('${T2}', 'two', 'two')`)
  db.exec(`INSERT INTO assets (asset_id, tenant_id) VALUES ('${A1}', '${T1}'), ('${A2}', '${T2}')`)
  db.exec('DELETE FROM kg_outbox')
  return db
}

type Row = Record<string, unknown>
const outbox = (db: DatabaseSync, table: string) =>
  db.prepare('SELECT * FROM kg_outbox WHERE table_name = ? ORDER BY row_pk').all(table) as Row[]

function newEvent(db: DatabaseSync, assetId = A1): string {
  return (db.prepare(`INSERT INTO events (asset_id, event_type, severity) VALUES (?, 'cti_match', 'high') RETURNING event_id`)
    .get(assetId) as Row).event_id as string
}

test('every kg_* trigger in the staging catalog has a KG_TRIGGERS entry and no extra', () => {
  const kg = (catalog.triggers ?? []).filter((t) => t.name.startsWith('kg_'))
  assert.equal(kg.length, 30)
  assert.deepEqual(KG_TRIGGERS.map((k) => k.name).sort(), kg.map((t) => t.name).sort())
  for (const t of kg) {
    const k = KG_TRIGGERS.find((x) => x.name === t.name)!
    assert.equal(k.table, t.table, t.name)
    assert.deepEqual([...k.events].sort(), [...t.events].sort(), t.name)
    const when = [...t.def.matchAll(/old\.([a-z_]+)\)?(?:::text)? IS DISTINCT FROM/g)].map((m) => m[1]).sort()
    assert.deepEqual([...(k.when ?? [])].sort(), when, `${t.name} WHEN columns`)
    const args = t.def.match(/kg_capture\('([a-z_]+)'(?:, '([a-z_]+)')?\)/)
    if (args) {
      assert.equal(k.pk, args[1], `${t.name} pk`)
      assert.equal(k.alias, args[2], `${t.name} alias`)
    }
  }
})

test('an asset insert, update and delete each leave one outbox row for assets with the asset\'s tenant', () => {
  const db = freshDb()
  const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3'
  db.exec(`INSERT INTO assets (asset_id, tenant_id) VALUES ('${id}', '${T1}')`)
  let rows = outbox(db, 'assets').filter((r) => r.row_pk === id)
  assert.equal(rows.length, 1)
  assert.equal(rows[0]!.tenant_id, T1)
  db.exec('DELETE FROM kg_outbox')
  db.exec(`UPDATE assets SET hostname = 'h' WHERE asset_id = '${id}'`)
  rows = outbox(db, 'assets')
  assert.deepEqual(rows.map((r) => [r.row_pk, r.tenant_id]), [[id, T1]])
  db.exec('DELETE FROM kg_outbox')
  db.exec(`DELETE FROM assets WHERE asset_id = '${id}'`)
  rows = outbox(db, 'assets')
  assert.deepEqual(rows.map((r) => [r.row_pk, r.tenant_id]), [[id, T1]])
})

test('an asset_software insert resolves tenant through assets', () => {
  const db = freshDb()
  const sw = db.prepare(`INSERT INTO asset_software (asset_id, name) VALUES (?, 'openssl') RETURNING software_id`).get(A2) as Row
  const rows = outbox(db, 'asset_software')
  assert.deepEqual(rows.map((r) => [r.row_pk, r.tenant_id]), [[sw.software_id, T2]])
})

test('an events update that changes only updated_at writes no outbox row (WHEN filter)', () => {
  const db = freshDb()
  const ev = newEvent(db)
  db.exec('DELETE FROM kg_outbox')
  db.exec(`UPDATE events SET updated_at = '2030-01-01T00:00:00.000Z' WHERE event_id = '${ev}'`)
  assert.equal(outbox(db, 'events').length, 0)
  db.exec(`UPDATE events SET severity = 'low' WHERE event_id = '${ev}'`)
  assert.deepEqual(outbox(db, 'events').map((r) => [r.row_pk, r.tenant_id]), [[ev, T1]])
})

test('two changes to one row leave one outbox row with the later changed_at, attempts 0, claimed_until NULL', () => {
  const db = freshDb()
  db.exec(`INSERT INTO kg_outbox (table_name, row_pk, changed_at, attempts, claimed_until, tenant_id)
           VALUES ('assets', '${A1}', '2000-01-01T00:00:00.000Z', 3, 'x', NULL)`)
  db.exec(`UPDATE assets SET hostname = 'a' WHERE asset_id = '${A1}'`)
  const first = outbox(db, 'assets')[0]!.changed_at as string
  db.exec(`UPDATE assets SET hostname = 'b' WHERE asset_id = '${A1}'`)
  const rows = outbox(db, 'assets')
  assert.equal(rows.length, 1)
  assert.match(rows[0]!.changed_at as string, ISO_MS)
  assert.ok((rows[0]!.changed_at as string) >= first && first > '2000-01-01T00:00:00.000Z')
  assert.equal(rows[0]!.attempts, 0)
  assert.equal(rows[0]!.claimed_until, null)
  assert.equal(rows[0]!.tenant_id, T1)
})

test('moving an event to another asset queues its advisories', () => {
  const db = freshDb()
  const ev = newEvent(db)
  const adv = db.prepare(`INSERT INTO advisories (event_id, summary, recommended_action) VALUES (?, 's', 'r') RETURNING advisory_id`)
    .get(ev) as Row
  db.exec('DELETE FROM kg_outbox')
  db.exec(`UPDATE events SET asset_id = '${A2}' WHERE event_id = '${ev}'`)
  assert.deepEqual(outbox(db, 'advisories').map((r) => [r.row_pk, r.tenant_id]), [[adv.advisory_id, T2]])
})

test('criticality_override wins over criticality_score on insert and on update', () => {
  const db = freshDb()
  const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4'
  db.exec(`INSERT INTO assets (asset_id, tenant_id, criticality_score, criticality_override) VALUES ('${id}', '${T1}', 10, 90)`)
  const score = () => (db.prepare('SELECT criticality_score AS s FROM assets WHERE asset_id = ?').get(id) as Row).s
  assert.equal(score(), 90)
  db.exec(`UPDATE assets SET criticality_score = 20 WHERE asset_id = '${id}'`)
  assert.equal(score(), 90)
  db.exec(`UPDATE assets SET criticality_override = NULL, criticality_score = 30 WHERE asset_id = '${id}'`)
  assert.equal(score(), 30)
})

test('resolved -> open sets reopened_at and increments reopen_count; open -> in_progress does not', () => {
  const db = freshDb()
  const ev = newEvent(db)
  const get = () => db.prepare('SELECT reopened_at, reopen_count FROM events WHERE event_id = ?').get(ev) as Row
  db.exec(`UPDATE events SET status = 'in_progress' WHERE event_id = '${ev}'`)
  assert.deepEqual({ ...get() }, { reopened_at: null, reopen_count: 0 })
  db.exec(`UPDATE events SET status = 'resolved' WHERE event_id = '${ev}'`)
  db.exec(`UPDATE events SET status = 'open' WHERE event_id = '${ev}'`)
  const r = get()
  assert.match(r.reopened_at as string, ISO_MS)
  assert.equal(r.reopen_count, 1)
})

test('a raw INSERT into audit_logs and events with only the columns iocMatch.ts gives gets a UUID-shaped id, an ISO ms timestamp, status open and occurrences 1', () => {
  const db = freshDb()
  const ev = db.prepare(`INSERT INTO events (asset_id, event_type, severity, details) VALUES (?, 'cti_match', 'high', '{}') RETURNING *`)
    .get(A1) as Row
  assert.match(ev.event_id as string, UUID)
  assert.match(ev.timestamp as string, ISO_MS)
  assert.equal(ev.status, 'open')
  assert.equal(ev.occurrences, 1)
  const log = db.prepare(`INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
    VALUES (NULL, ?, 'alert_auto', ?, '{}', '{}') RETURNING *`).get(T1, ev.event_id as string) as Row
  assert.match(log.log_id as string, UUID)
  assert.match(log.timestamp as string, ISO_MS)
})

test('kg_nodes_fts finds a node by a word in its body after insert, and not after delete', () => {
  const db = freshDb()
  const find = (w: string) => db.prepare(`SELECT n.key FROM kg_nodes_fts f JOIN kg_nodes n ON n.rowid = f.rowid
    WHERE kg_nodes_fts MATCH ?`).all(w) as Row[]
  db.exec(`INSERT INTO kg_nodes (key, visibility, type, title, body) VALUES ('k1', 'platform', 'doc', 'Title', 'the zebra protocol')`)
  assert.deepEqual(find('zebra').map((r) => r.key), ['k1'])
  db.exec(`UPDATE kg_nodes SET body = 'the walrus protocol' WHERE key = 'k1'`)
  assert.deepEqual(find('zebra'), [])
  assert.deepEqual(find('walrus').map((r) => r.key), ['k1'])
  db.exec(`DELETE FROM kg_nodes WHERE key = 'k1'`)
  assert.deepEqual(find('walrus'), [])
})

test('postloadSql applied twice is harmless (idempotent)', () => {
  const db = freshDb()
  const count = () => (db.prepare(`SELECT count(*) AS n FROM sqlite_schema WHERE type = 'trigger'`).get() as Row).n
  const before = count()
  db.exec(postloadSql(catalog))
  assert.equal(count(), before)
  db.exec(`UPDATE assets SET hostname = 'x' WHERE asset_id = '${A1}'`)
  assert.equal(outbox(db, 'assets').length, 1)
})

test('preloadDropSql removes every trigger postloadSql made', () => {
  const db = freshDb()
  const count = () => (db.prepare(`SELECT count(*) AS n FROM sqlite_schema WHERE type = 'trigger'`).get() as Row).n
  assert.equal(count(), postloadTriggerNames(catalog).length)
  db.exec(preloadDropSql(catalog))
  assert.equal(count(), 0)
})

test('migrationRebuilds finds the tables a drizzle-kit migration rebuilds (final review I4)', () => {
  const rebuild = 'PRAGMA foreign_keys=OFF;--> statement-breakpoint\nCREATE TABLE `__new_assets` (\n\t`asset_id` text\n);\n' +
    '--> statement-breakpoint\nINSERT INTO `__new_assets`("asset_id") SELECT "asset_id" FROM `assets`;--> statement-breakpoint\n' +
    'DROP TABLE `assets`;--> statement-breakpoint\nALTER TABLE `__new_assets` RENAME TO `assets`;'
  assert.deepEqual(migrationRebuilds(rebuild), ['assets'])
  assert.deepEqual(migrationRebuilds('ALTER TABLE `assets` ADD `x` text;'), [])
})

test('no D1 migration after the first rebuilds a table that has triggers, an FTS index or FK children', () => {
  // A rebuild is the only way SQLite drops a NOT NULL (0004: cve_findings.event_id). It is safe only for a table
  // nothing hangs off: on D1 a rebuild drops the table's triggers (until npm run d1:postload), renumbers kg_nodes
  // rowids (FTS rebuild) and can cascade-delete child rows. Checked on the migrated database with postload's triggers.
  const db = freshDb()
  const files = readdirSync(migrationDir).filter((f) => f.endsWith('.sql')).sort().slice(1)
  for (const f of files) {
    for (const table of migrationRebuilds(readFileSync(path.join(migrationDir, f), 'utf8'))) {
      const triggers = db.prepare(`SELECT name FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = ?`).all(table) as Row[]
      const children = (db.prepare(`SELECT name FROM sqlite_schema WHERE type = 'table'`).all() as Row[])
        .filter((t) => (db.prepare(`SELECT "table" AS parent FROM pragma_foreign_key_list(?)`).all(t.name) as { parent: string }[])
          .some((k) => k.parent === table))
      assert.deepEqual([triggers.map((t) => t.name), children.map((t) => t.name), table === 'kg_nodes'], [[], [], false],
        `${f} rebuilds ${table}, which has triggers, FK children or the FTS index: hand-write it instead.`)
    }
  }
})

test('postload creates kg_vector_outbox and its three triggers idempotently, and predrop removes them', () => {
  const db = freshDb()
  const vec = () => (db.prepare(`SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name LIKE 'kg_nodes_vec_%' ORDER BY name`).all() as Row[]).map((r) => r.name)
  const table = () => db.prepare(`SELECT name FROM sqlite_schema WHERE type = 'table' AND name = 'kg_vector_outbox'`).all().length
  assert.deepEqual(vec(), ['kg_nodes_vec_ad', 'kg_nodes_vec_ai', 'kg_nodes_vec_au'])
  assert.equal(table(), 1)
  db.exec(postloadSql(catalog))
  assert.equal(vec().length, 3)
  assert.ok(postloadTriggerNames(catalog).includes('kg_nodes_vec_au'))
  db.exec(preloadDropSql(catalog))
  assert.deepEqual(vec(), [])
  assert.equal(table(), 1, 'the queue table stays; only the triggers go')
})

// Final review (2 Jan 2027): `wrangler d1 migrations apply` never runs postload, so the priority re-queue triggers also ship
// in migration 0012, word for word (CREATE TRIGGER IF NOT EXISTS: the copy tooling's postload then changes nothing).
test('migration 0012 creates every priority re-queue trigger, exactly as postload does', () => {
  const m = readFileSync(path.join(process.cwd(), 'drizzle-d1', '0012_knowledge_grows_with_data.sql'), 'utf8').replace(/\r\n/g, '\n')
  assert.equal(PRIORITY_SQL.length, 3)
  for (const s of PRIORITY_SQL) assert.ok(m.includes(s), s.slice(0, 80))
})
