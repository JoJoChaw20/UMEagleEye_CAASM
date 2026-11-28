import { test } from 'node:test'
import assert from 'node:assert/strict'
import { azureSettingsError, parseNics, parseVms, powerStatus, toRecords } from './azure'

const VM_ID = '/subscriptions/1111-sub/resourceGroups/umeagleeye-test/providers/Microsoft.Compute/virtualMachines/test-web-01'

// Shapes as Resource Graph returns them (resultFormat objectArray)
const vmRows = [{
  id: VM_ID, name: 'test-web-01', location: 'eastasia', resourceGroup: 'umeagleeye-test', subscriptionId: '1111-sub',
  vmId: '6f1d2c3b-aaaa-bbbb-cccc-0123456789ab', size: 'Standard_B2ats_v2', osType: 'Linux',
  offer: 'ubuntu-24_04-lts', sku: 'server', osName: '', osVersion: '', computerName: 'test-web-01',
  power: 'PowerState/deallocated', timeCreated: '2026-11-28T09:00:00Z',
}, { name: 'no id, skipped' }]
const nicRows = [
  { vm: VM_ID.toUpperCase(), mac: '00-0D-3A-80-11-22', ips: [{ properties: { privateIPAddress: '172.16.0.4' } }] },
  { vm: '', mac: '00-0D-3A-99-99-99', ips: [] },                       // a NIC on no VM
]

test('settings must be three GUIDs', () => {
  const g = '1aa55c9d-3a73-4768-9222-163ccbd24970'
  assert.equal(azureSettingsError({ directory_id: g, client_id: g, subscription_id: g }), null)
  assert.match(azureSettingsError({ directory_id: 'x', client_id: g, subscription_id: g })!, /Directory/)
  assert.match(azureSettingsError({ directory_id: g, client_id: g })!, /Subscription/)
})

test('power state: running is active; stopped and deallocated are still listed, inactive', () => {
  assert.equal(powerStatus('PowerState/running'), 'active')
  assert.equal(powerStatus('PowerState/deallocated'), 'inactive')
  assert.equal(powerStatus('PowerState/stopped'), 'inactive')
  assert.equal(powerStatus(''), null)
})

test('a VM and its network interface become one record', () => {
  const vms = parseVms(vmRows)
  assert.equal(vms.length, 1)
  const [r] = toRecords(vms, parseNics(nicRows), 'dir-1')
  assert.equal(r!.external_id, VM_ID.toLowerCase())
  assert.equal(r!.name, 'test-web-01')
  assert.equal(r!.hardware_uuid, '6f1d2c3b-aaaa-bbbb-cccc-0123456789ab')
  assert.deepEqual(r!.macs, ['00:0d:3a:80:11:22'])
  assert.deepEqual(r!.ips, ['172.16.0.4'])
  assert.equal(r!.os, 'Linux (ubuntu-24_04-lts server)')
  assert.equal(r!.device_type, 'server')
  assert.equal(r!.status, 'inactive')
  assert.equal(r!.status_label, 'PowerState/deallocated')
  assert.deepEqual(r!.cloud, { provider: 'azure', subscription: '1111-sub', resource_group: 'umeagleeye-test', region: 'eastasia', size: 'Standard_B2ats_v2' })
  assert.equal(r!.url, `https://portal.azure.com/#@dir-1/resource${VM_ID}`)
})

test('the guest OS name from the VM agent wins over the image name when Azure has it', () => {
  const [r] = toRecords(parseVms([{ ...vmRows[0], osName: 'ubuntu', osVersion: '24.04' }]), [], 'd')
  assert.equal(r!.os, 'ubuntu')
  assert.equal(r!.os_version, '24.04')
  assert.deepEqual(r!.macs, [])
})
