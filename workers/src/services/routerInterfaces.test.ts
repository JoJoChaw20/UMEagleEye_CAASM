import { test } from 'node:test'
import assert from 'node:assert/strict'
import { routerInterfaceIps, withoutRouterInterfaces } from './routerInterfaces'

// the GNS3 lab: R1 read at 10.99.0.1, SW1 (a layer-3 switch) at 10.10.99.2 with a gateway on each VLAN
const R1 = { ipAddress: '10.99.0.1', networkDevice: { addresses: [{ ip: '10.99.0.1', if_index: 1 }, { ip: '10.10.99.1', if_index: 2 }] } }
const SW1 = { ipAddress: '10.10.99.2', networkDevice: { addresses: [{ ip: '10.10.99.2' }, { ip: '10.10.1.1' }, { ip: '10.10.10.1' }, { ip: '10.10.20.1' }] } }

test("a polled device's other interface addresses are its own, not new devices", () => {
  assert.deepEqual([...routerInterfaceIps([R1, SW1, { ipAddress: '10.0.0.9', networkDevice: null }])].sort(),
    ['10.10.1.1', '10.10.10.1', '10.10.20.1', '10.10.99.1'])
})

test('a scan through the router keeps the PCs and leaves out the gateways', async () => {
  const db = { select: () => ({ from: () => ({ where: async () => [R1, SW1] }) }) }
  const hosts = [{ ip: '10.10.1.1' }, { ip: '10.10.1.41' }, { ip: '10.99.0.1' }]
  const out = await withoutRouterInterfaces(db as never, 't1', hosts)
  assert.deepEqual(out, { hosts: [{ ip: '10.10.1.41' }, { ip: '10.99.0.1' }], skipped: 1 })
})
