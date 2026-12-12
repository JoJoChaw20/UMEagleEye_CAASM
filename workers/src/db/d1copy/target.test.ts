import test from 'node:test'
import assert from 'node:assert/strict'
import { assertNoTriggers, checkTarget } from './target'

const PROD = 'ep-orange-tree-apsuadoy.x'
const STAGING = 'ep-red-flower-apslpk3f.x'

test('staging refuses a production host', () =>
  assert.throws(() => checkTarget({ target: 'staging', host: PROD, prodHost: PROD, dbTarget: 'staging', confirmProduction: false }), /REFUSED/))

test('production needs --confirm-production', () =>
  assert.throws(() => checkTarget({ target: 'production', host: PROD, prodHost: PROD, dbTarget: 'production', confirmProduction: false }), /--confirm-production/))

test('staging accepts only ep-red-flower-apslpk3f', () => {
  assert.doesNotThrow(() => checkTarget({ target: 'staging', host: STAGING, prodHost: PROD, dbTarget: 'staging', confirmProduction: false }))
  assert.throws(() => checkTarget({ target: 'staging', host: 'ep-other-branch.x', prodHost: PROD, dbTarget: 'staging', confirmProduction: false }), /REFUSED/)
})

test('staging refuses when the production host is unknown', () =>
  assert.throws(() => checkTarget({ target: 'staging', host: STAGING, prodHost: null, dbTarget: 'staging', confirmProduction: false }), /REFUSED/))

test('the env file DB_TARGET must equal the target', () =>
  assert.throws(() => checkTarget({ target: 'staging', host: STAGING, prodHost: PROD, dbTarget: 'production', confirmProduction: false }), /REFUSED/))

test('production accepts only ep-orange-tree-apsuadoy, with the flag', () => {
  assert.doesNotThrow(() => checkTarget({ target: 'production', host: PROD, prodHost: PROD, dbTarget: 'production', confirmProduction: true }))
  assert.throws(() => checkTarget({ target: 'production', host: STAGING, prodHost: PROD, dbTarget: 'production', confirmProduction: true }), /REFUSED/)
})

test('assertNoTriggers passes 0 and refuses a D1 that has triggers', () => {
  assert.doesNotThrow(() => assertNoTriggers(0, 'umeagleeye-staging'))
  assert.throws(() => assertNoTriggers(3, 'umeagleeye-staging'),
    /REFUSED: umeagleeye-staging has 3 triggers; run predrop\.sql first \(a load must not fire them\)/)
})
