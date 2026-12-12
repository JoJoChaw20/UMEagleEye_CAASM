import test from 'node:test'
import assert from 'node:assert/strict'
import { pgEnum, pgTable, timestamp, uuid } from 'drizzle-orm/pg-core'
import { schemaNames } from './schemaNames'

const mod = {
  myThings: pgTable('my_things', { thingId: uuid('thing_id'), createdAt: timestamp('created_at') }),
  colourEnum: pgEnum('colour', ['red']),
  helper: () => 1,
}

test('schemaNames maps each pg table to its export name and column keys', () => {
  assert.deepEqual(schemaNames(mod).tables.my_things, {
    exportName: 'myThings', keys: { thing_id: 'thingId', created_at: 'createdAt' },
  })
})

test('schemaNames maps each pg enum type to its export name', () => {
  assert.equal(schemaNames(mod).enums.colour, 'colourEnum')
})
