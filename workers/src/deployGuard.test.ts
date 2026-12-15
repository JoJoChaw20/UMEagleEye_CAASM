import test from 'node:test'
import assert from 'node:assert/strict'
import { deployRefusal } from '../scripts/deploy-guard-lib.mjs'

test('deploy guard refuses on d1-migration unless D1_SWITCH_APPROVED=1', () => {
  assert.match(String(deployRefusal('d1-migration', {})), /Refusing to deploy/)
  assert.match(String(deployRefusal('d1-migration', { D1_SWITCH_APPROVED: '0' })), /Refusing/)
  assert.match(String(deployRefusal('d1-migration', { D1_SWITCH_APPROVED: 'true' })), /Refusing/)
  assert.equal(deployRefusal('d1-migration', { D1_SWITCH_APPROVED: '1' }), null)
})

test('deploy guard leaves every other branch alone', () => {
  assert.equal(deployRefusal('main', {}), null)
  assert.equal(deployRefusal('feature/x', {}), null)
  assert.equal(deployRefusal('', {}), null)
})
