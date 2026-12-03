import { test } from 'node:test'
import assert from 'node:assert/strict'
import { connectorOf, registerKinds, lifecycleOfStatus } from './registry'
import { INTEGRATION_KINDS } from './types'
import { AWS_AUDIENCE } from '../oidcIssuer'

test('aws connector is a secretless cloud kind', () => {
  const c = connectorOf('aws')
  assert.equal(c?.category, 'cloud')
  assert.equal(c?.hasSecret, false)
  assert.equal(c?.label, 'Amazon Web Services')
  assert.ok(!registerKinds().includes('aws' as never))
  assert.equal(lifecycleOfStatus('aws', 'inactive'), null)
  assert.ok((INTEGRATION_KINDS as readonly string[]).includes('aws'))
  assert.equal(AWS_AUDIENCE, 'sts.amazonaws.com')
})
