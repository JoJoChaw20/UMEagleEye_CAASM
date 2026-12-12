// Spec 7.10: the D1 schema exposes the same exports, keys and column names as schema.ts, so the
// query port (sub-plan 2b) changes imports, not names.
import test from 'node:test'
import assert from 'node:assert/strict'
import { getTableColumns, is } from 'drizzle-orm'
import { PgTable, getTableConfig } from 'drizzle-orm/pg-core'
import { SQLiteTable, getTableConfig as getSqliteConfig } from 'drizzle-orm/sqlite-core'
import * as pg from './schema'
import * as d1 from './schema.d1'

const pgMod = pg as Record<string, unknown>
const d1Mod = d1 as Record<string, unknown>

test('every schema.ts table has a D1 table with the same export name, keys and column names', () => {
  for (const [name, t] of Object.entries(pgMod)) {
    if (!is(t, PgTable)) continue
    const d = d1Mod[name]
    assert.ok(is(d, SQLiteTable), `${name} missing from schema.d1`)
    assert.equal(getSqliteConfig(d as SQLiteTable).name, getTableConfig(t).name, name)
    const dCols = getTableColumns(d as SQLiteTable)
    for (const [key, col] of Object.entries(getTableColumns(t))) {
      assert.ok(dCols[key], `${name}.${key} missing from schema.d1`)
      assert.equal(dCols[key]!.name, col.name, `${name}.${key}`)
    }
  }
})

test('every schema.ts enum has a D1 const with the same name and values', () => {
  for (const [name, e] of Object.entries(pgMod)) {
    if (typeof e !== 'function' || !('enumName' in e)) continue
    const d = d1Mod[name] as { enumValues?: readonly string[] } | undefined
    assert.ok(d?.enumValues, `${name} missing from schema.d1`)
    assert.deepEqual([...d.enumValues], [...(e as unknown as { enumValues: string[] }).enumValues], name)
  }
})
