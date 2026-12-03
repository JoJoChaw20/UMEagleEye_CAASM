import { test } from 'node:test'
import assert from 'node:assert/strict'
import { cloudMacs, machineIdentifiers } from './machineIdentity'
import type { InventoryPayload } from './endpointInventory'

const inv = (interfaces: { mac: string; physical: boolean }[]) =>
  ({ identity: {}, network: { interfaces }, software: [] }) as unknown as InventoryPayload

test('physical local MACs become cloud_mac, global ones stay mac', () => {
  const i = inv([
    { mac: '0a:1b:2c:3d:4e:5f', physical: true },
    { mac: '00:0d:3a:12:34:56', physical: true },
  ])
  assert.deepEqual(cloudMacs(i), ['0a:1b:2c:3d:4e:5f'])
  const ids = machineIdentifiers(i)
  assert.deepEqual(ids.filter(x => x.kind === 'mac'), [{ kind: 'mac', value: '00:0d:3a:12:34:56' }])
  assert.deepEqual(ids.filter(x => x.kind === 'cloud_mac'), [{ kind: 'cloud_mac', value: '0a:1b:2c:3d:4e:5f' }])
})

test('a virtual NIC with a local MAC gives no cloud_mac', () => {
  const i = inv([{ mac: '0a:1b:2c:3d:4e:5f', physical: false }])
  assert.deepEqual(cloudMacs(i), [])
  assert.equal(machineIdentifiers(i).some(x => x.kind === 'cloud_mac'), false)
})
