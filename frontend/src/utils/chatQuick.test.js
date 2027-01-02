import test from 'node:test'
import assert from 'node:assert/strict'
import { visibleQuick } from './chatQuick.js'

const Q = [{ label: 'Status', action: 'dashboard.view' }, { label: 'Assets', action: 'asset.view' }, { label: 'Fix first', action: null, noPlatformSuperadmin: true }]

test('Fix first is hidden for the Platform Superadmin only', () => {
  assert.deepEqual(visibleQuick(Q, { can: () => true, isPlatformSuperadmin: true }).map(b => b.label), ['Status', 'Assets'])
  assert.deepEqual(visibleQuick(Q, { can: () => true, isPlatformSuperadmin: false }).map(b => b.label), ['Status', 'Assets', 'Fix first'])
})

test('a button needing an action the user lacks is hidden', () => {
  assert.deepEqual(visibleQuick(Q, { can: (a) => a === 'asset.view', isPlatformSuperadmin: false }).map(b => b.label), ['Assets', 'Fix first'])
})
