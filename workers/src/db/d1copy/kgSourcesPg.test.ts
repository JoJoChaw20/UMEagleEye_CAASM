import test from 'node:test'
import assert from 'node:assert/strict'
import { SOURCES_FOR_TEST } from '../../kg/sync'
import { SOURCES_PG, accessSqlPg, keywordQueryPg } from '../../../scripts/d1/kgSourcesPg'

test('kgSourcesPg covers every SOURCES table', () => {
  assert.deepEqual(Object.keys(SOURCES_PG).sort(), Object.keys(SOURCES_FOR_TEST).sort())
  for (const [table, s] of Object.entries(SOURCES_FOR_TEST)) {
    assert.equal(SOURCES_PG[table]!.pk, s.pk, `${table} pk`)
    assert.equal(SOURCES_PG[table]!.prefix, s.prefix, `${table} prefix`)
  }
})

test('kgSourcesPg is the Postgres original: ANY($1::uuid[]) lists, no SQLite functions', () => {
  for (const [table, s] of Object.entries(SOURCES_PG)) {
    assert.match(s.sql, /ANY\(\$1::uuid\[\]\)/, table)
    assert.doesNotMatch(s.sql, /json_each|\?1|json_group_array|strftime/, table)
  }
})

test('kgSourcesPg keeps the Postgres access and keyword helpers', () => {
  const params: unknown[] = []
  assert.match(accessSqlPg({ tenantId: 't', platform: false, analyst: false, none: false }, 'n', params), /n\.tenant_id = \$1::uuid\).*role_group = 'all'.*type <> 'breach'/)
  assert.equal(keywordQueryPg('which servers are internet facing'), "'servers' | 'internet' | 'facing'")
})
