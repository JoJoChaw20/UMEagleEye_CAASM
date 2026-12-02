import { test } from 'node:test'
import assert from 'node:assert/strict'
import { groupSeenBy } from './seenBy.js'

test('one entry per kind of sensor, however many agents saw the device', () => {
  const rows = [
    { kind: 'passive', ref: 'a1', name: 'LAB-WIN11', lastSeen: '2026-12-02T03:00:00Z' },
    { kind: 'active_scan', ref: 'a1', name: 'LAB-WIN11', lastSeen: '2026-12-02T01:00:00Z' },
    { kind: 'passive', ref: 'a2', name: 'agent-test-ubuntu', lastSeen: '2026-12-02T04:00:00Z' },
    { kind: 'active_scan', ref: 'a2', name: 'agent-test-ubuntu', lastSeen: '2026-12-01T01:00:00Z' },
    { kind: 'active_scan', ref: 'a3', name: 'jo agent', lastSeen: null },
    { kind: 'agent', ref: 'x', name: 'umeagleeye' },
  ]
  const g = groupSeenBy(rows)
  assert.deepEqual(g.map((x) => [x.kind, x.count]), [['agent', 1], ['active_scan', 3], ['passive', 2]])
  assert.deepEqual(g[1].names, ['LAB-WIN11', 'agent-test-ubuntu', 'jo agent'])
  assert.equal(g[2].lastSeen, '2026-12-02T04:00:00Z')                      // the newest of the group
})

test('each connected tool and spreadsheet stays its own entry, after the sensors', () => {
  const g = groupSeenBy([
    { kind: 'spreadsheet', ref: 's1', name: 'Asset list' },
    { kind: 'integration', ref: 'i1', name: 'Snipe-IT' },
    { kind: 'integration', ref: 'i2', name: 'Azure' },
    { kind: 'integration', ref: 'i1b', name: 'Snipe-IT' },
    { kind: 'network_agent', ref: 'n', name: 'gns3-netagent' },
  ])
  assert.deepEqual(g.map((x) => x.key), ['network_agent', 'integration|Azure', 'integration|Snipe-IT', 'spreadsheet|Asset list'])
  assert.equal(groupSeenBy(null).length, 0)
})
