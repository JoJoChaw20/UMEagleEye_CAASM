import { test } from 'node:test'
import assert from 'node:assert/strict'
import { identify } from './identification'

const JETDIRECT = 'HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012,CIDATE 07/11/2024'
const IOS = 'Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)'

test('a printer a scan found: SNMP fingerprint and the printer rule agree, so the type is high', () => {
  const id = identify({ mac: '3c:52:82:11:22:33', macVendor: 'HP Inc.', osInfo: { snmp_sysdescr: JETDIRECT } })
  assert.deepEqual([id.type?.value, id.type?.confidence], ['iot', 'high'])
  assert.ok(id.type!.sources.includes('Recog: SNMP description'))
  // the MAC manufacturer and the SNMP fingerprint name the same maker
  assert.deepEqual([id.vendor?.value, id.vendor?.confidence], ['HP', 'high'])
  assert.equal(id.confidence, 'high')
  assert.deepEqual(id.open, ['model'])
  assert.ok(id.evidence.some((e) => e.field === 'type' && /Print Server/.test(e.detail)))
})

test('a TV that answered the UPnP search names its maker and model itself', () => {
  const id = identify({ osInfo: { ssdp_types: ['device:MediaRenderer:1'],
    upnp: { device_type: 'urn:schemas-upnp-org:device:MediaRenderer:1', manufacturer: 'Samsung Electronics', model_name: 'UA55NU7400' } } })
  assert.deepEqual([id.vendor?.value, id.vendor?.confidence], ['Samsung Electronics', 'high'])
  assert.deepEqual([id.model_name?.value, id.model_name?.confidence], ['UA55NU7400', 'high'])
  assert.deepEqual([id.type?.value, id.type?.confidence], ['iot', 'medium'])
  assert.deepEqual(id.open, ['os'])
})

test('a switch heard over CDP, with its SNMP description: type agreed, Cisco named twice', () => {
  const id = identify({ osInfo: { snmp_sysdescr: IOS,
    lldp: { protocol: 'cdp', system_name: 'LAB-SW1', capabilities: ['bridge'], manufacturer: 'Cisco', model: 'cisco WS-C2960-24TT-L' } } })
  assert.deepEqual([id.type?.value, id.type?.confidence], ['network', 'high'])
  assert.deepEqual([id.vendor?.value, id.vendor?.confidence], ['Cisco', 'high'])
  assert.equal(id.model_name?.value, 'cisco WS-C2960-24TT-L')
  assert.deepEqual([id.os?.value, id.os?.confidence], ['Cisco IOS 15.0(2)SE11', 'medium'])
  assert.deepEqual(id.open, [])
})

test("a computer with its own agent: everything from the agent, high", () => {
  const id = identify({ deviceType: 'workstation', deviceTypeSource: 'agent', macVendor: 'Dell Inc.', mac: 'd4:81:d7:00:00:01',
    inventory: { hardware: { manufacturer: 'Dell Inc.', model: 'OptiPlex 7090', form_factor: 'desktop' },
      os: { name: 'Windows 11 Pro', version: '23H2' } } })
  assert.deepEqual(id.type, { value: 'workstation', confidence: 'high', sources: ['its own agent'] })
  assert.deepEqual([id.vendor?.value, id.vendor?.confidence], ['Dell Inc.', 'high'])
  assert.deepEqual([id.model_name?.value, id.os?.value], ['OptiPlex 7090', 'Windows 11 Pro 23H2'])
  assert.deepEqual(id.open, [])
})

test('a type set by hand is high and wins over a weaker rule', () => {
  const id = identify({ deviceType: 'server', deviceTypeSource: 'manual', osInfo: { ssdp_types: ['device:MediaRenderer:1'] } })
  assert.deepEqual([id.type?.value, id.type?.confidence], ['server', 'high'])
})

test('two sources that disagree at the same level lower the confidence', () => {
  // a media renderer (the UPnP rule) that also answers SNMP as Cisco IOS (a router): neither is sure
  const id = identify({ osInfo: { ssdp_types: ['device:MediaRenderer:1'], snmp_sysdescr: IOS } })
  assert.equal(id.type?.confidence, 'low')
  assert.equal(id.evidence.filter((e) => e.field === 'type').length, 2)
})

test('a phone with a private MAC and nothing else: nothing is known, all is open for the AI step', () => {
  const id = identify({ mac: '6e:dc:c8:20:6c:e8', macVendor: 'Apple, Inc.', osInfo: {} })
  assert.equal(id.confidence, null)
  assert.equal(id.vendor, null)                         // a private MAC's manufacturer is not the device's
  assert.deepEqual(id.open, ['type', 'vendor', 'model', 'os'])
})

test('the scan classifier alone is a low guess; a camera named by ONVIF has its model', () => {
  assert.deepEqual(identify({ deviceType: 'server', deviceTypeSource: 'auto' }).type, { value: 'server', confidence: 'low', sources: ['its open ports and OS'] })
  const cam = identify({ osInfo: { wsd_types: ['NetworkVideoTransmitter'], onvif_hardware: 'DS-2CD2143G0-I' } })
  assert.deepEqual([cam.type?.value, cam.model_name?.value, cam.model_name?.confidence], ['iot', 'DS-2CD2143G0-I', 'high'])
})

test('Recog reads web page titles, TLS certificates and DHCP vendor classes', () => {
  const hue = identify({ osInfo: { services: [{ port: 80, protocol: 'tcp', facts: { http: { status: 200, title: 'hue personal wireless lighting' } } }] } })
  assert.deepEqual([hue.type?.value, hue.vendor?.value, hue.model_name?.value], ['iot', 'Philips', 'Hue'])
  assert.ok(hue.evidence.every((e) => e.source === 'Recog: web page title' && /port 80 title/.test(e.detail)))
  const iis = identify({ osInfo: { services: [{ port: 443, protocol: 'tcp', facts: { http: { server: 'Microsoft-IIS/10.0' } } }] } })
  assert.deepEqual([iis.os?.value, iis.vendor], ['Windows', null])     // the OS, but not the hardware's maker
})
