import test from 'node:test'
import assert from 'node:assert/strict'
import { catalogDiff, copiedColumns, kindOf, loadOrder, sqliteDefault, sqlitePredicate, subsetDiff } from './catalog'
import { fixture, fx, withCycle } from './fixtures/fx'

test('kindOf maps every type found on staging', () => {
  assert.equal(kindOf('uuid', 'uuid', false), 'text')
  assert.equal(kindOf('varchar', 'character varying', false), 'text')
  assert.equal(kindOf('text', 'text', false), 'text')
  assert.equal(kindOf('bpchar', 'character', false), 'text')
  assert.equal(kindOf('numeric', 'numeric', false), 'decimal')
  assert.equal(kindOf('date', 'date', false), 'text')
  assert.equal(kindOf('severity', 'USER-DEFINED', false), 'text')
  assert.equal(kindOf('timestamptz', 'timestamp with time zone', false), 'timestamptz')
  assert.equal(kindOf('jsonb', 'jsonb', false), 'json')
  assert.equal(kindOf('_text', 'ARRAY', false), 'array')
  assert.equal(kindOf('_uuid', 'ARRAY', false), 'array')
  assert.equal(kindOf('bool', 'boolean', false), 'bool')
  for (const t of ['int2', 'int4', 'int8']) assert.equal(kindOf(t, 'x', false), 'int')
  assert.equal(kindOf('vector', 'USER-DEFINED', false), 'vector')
  assert.equal(kindOf('tsvector', 'tsvector', true), 'skip')
})

test('kindOf refuses an unknown type', () => assert.throws(() => kindOf('point', 'point', false), /unmapped type point/))

test('kindOf refuses a generated column of a type it would copy', () =>
  assert.throws(() => kindOf('text', 'text', true), /generated column of type text/))

test('copiedColumns drops only the generated tsvector', () =>
  assert.deepEqual(copiedColumns(fx('nodes')).map((c) => c.name), ['key', 'embedding']))

test('loadOrder puts parent before child', () => {
  const o = loadOrder(fixture)
  assert.ok(o.indexOf('parent') < o.indexOf('child'))
  assert.equal(o.length, 5)
})

test('loadOrder throws on a cycle', () => assert.throws(() => loadOrder(withCycle), /FK cycle/))

test('sqlitePredicate keeps plain predicates and drops Postgres casts', () => {
  assert.equal(sqlitePredicate('(ended_at IS NULL) AND (network_key IS NOT NULL)'), '(ended_at IS NULL) AND (network_key IS NOT NULL)')
  assert.equal(sqlitePredicate('(ti_event_id IS NOT NULL)'), 'ti_event_id IS NOT NULL')
  assert.equal(sqlitePredicate("((status)::text = 'pending'::text)"), "status = 'pending'")
  assert.equal(sqlitePredicate("(role = 'tenant_superadmin'::user_role)"), "role = 'tenant_superadmin'")
})

test('sqlitePredicate turns = ANY (ARRAY[...]) into IN (...)', () =>
  assert.equal(
    sqlitePredicate("((status)::text = ANY ((ARRAY['running'::character varying, 'waiting_approval'::character varying])::text[]))"),
    "status IN ('running', 'waiting_approval')"))

test('sqlitePredicate refuses other Postgres-only syntax', () => {
  assert.equal(sqlitePredicate("(props @> '{}'::jsonb)"), null)
  assert.equal(sqlitePredicate('(name ~~ ANY (patterns))'), null)
})

test('catalogDiff is empty for the same structure, whatever capturedAt says', () =>
  assert.deepEqual(catalogDiff(fixture, { ...fixture, capturedAt: 'later' }), []))

test('catalogDiff names tables added, dropped or with changed columns or keys', () => {
  const changed = {
    ...fixture,
    tables: [
      ...fixture.tables.filter((t) => t.name !== 'nopk').map((t) => t.name !== 'pair' ? t : {
        ...t, columns: t.columns.map((c) => c.name === 'b' ? { ...c, notNull: false } : c),
      }),
      { ...fx('nopk'), name: 'added' },
    ],
  }
  assert.deepEqual(catalogDiff(fixture, changed), ['added', 'nopk', 'pair'])
})

test('subsetDiff accepts a source with fewer tables of the same shape', () =>
  assert.deepEqual(subsetDiff(fixture, { ...fixture, tables: fixture.tables.filter((t) => t.name !== 'nodes') }), []))

test('subsetDiff names source tables missing from the schema or shaped differently', () => {
  const source = {
    ...fixture,
    tables: [
      ...fixture.tables.map((t) => t.name !== 'pair' ? t : { ...t, primaryKey: ['a'] }),
      { ...fx('nopk'), name: 'extra' },
    ],
  }
  assert.deepEqual(subsetDiff(fixture, source), ['extra', 'pair'])
})

test('sqliteDefault maps every default kind found on staging', () => {
  assert.match(sqliteDefault('gen_random_uuid()', 'text'), /^\(lower\(hex\(randomblob\(4\)\)\)/)
  for (const d of ['now()', 'clock_timestamp()', 'CURRENT_TIMESTAMP'])
    assert.equal(sqliteDefault(d, 'timestamptz'), "(strftime('%Y-%m-%dT%H:%M:%fZ','now'))")
  assert.equal(sqliteDefault("'open'::event_status", 'text'), "'open'")
  assert.equal(sqliteDefault("'x'::character varying", 'text'), "'x'")
  assert.equal(sqliteDefault('true', 'bool'), '1')
  assert.equal(sqliteDefault('false', 'bool'), '0')
  assert.equal(sqliteDefault('0', 'int'), '0')
  assert.equal(sqliteDefault("'{}'::text[]", 'array'), "'[]'")
  assert.equal(sqliteDefault("'{}'::uuid[]", 'array'), "'[]'")
  assert.equal(sqliteDefault("'{}'::jsonb", 'json'), "'{}'")
  assert.equal(sqliteDefault("'[]'::jsonb", 'json'), "'[]'")
})

test('sqliteDefault refuses an unknown default', () =>
  assert.throws(() => sqliteDefault("nextval('s'::regclass)", 'int'), /unmapped default/))

test('sqlitePredicate also turns = ANY (ARRAY[...]) without an outer cast into IN (...)', () =>
  assert.equal(sqlitePredicate("(role_group = ANY (ARRAY['all'::text, 'analyst'::text]))"), "role_group IN ('all', 'analyst')"))

test('sqliteDefault gives a decimal column a bare number (final review I3)', () => {
  assert.equal(sqliteDefault("'0'::numeric", 'decimal'), '0')
  assert.equal(sqliteDefault('2.5', 'decimal'), '2.5')
})
