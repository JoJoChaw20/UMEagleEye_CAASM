import { test } from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { closeNoticesStatement } from './ownership'

const { db } = testDb()   // builds queries only; nothing is run
const T = '11111111-1111-1111-1111-111111111111'

test('closeNoticesStatement ends only open notices of the given kinds, under the guard', () => {
  const q = (closeNoticesStatement(db, T, ['recovery_request', 'recovery_hold'], sql`exists (select 1 from marker)`) as any).toSQL()
  assert.match(q.sql, /^update "tenant_notices" set "expires_at" = strftime\('%Y-%m-%dT%H:%M:%fZ','now'\) where/)
  assert.match(q.sql, /"kind" IN \(SELECT value FROM json_each\(\?\)\)/)   // one parameter, however many kinds
  assert.match(q.sql, /"expires_at" is null or "tenant_notices"."expires_at" > strftime\('%Y-%m-%dT%H:%M:%fZ','now'\)/)
  assert.match(q.sql, /exists \(select 1 from marker\)/)
  assert.deepEqual(q.params, [T, JSON.stringify(['recovery_request', 'recovery_hold'])])
})
