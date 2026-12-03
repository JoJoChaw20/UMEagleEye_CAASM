import { test } from 'node:test'
import assert from 'node:assert/strict'
import { AI_SYSTEM_PROMPT, aiOsFields, parseAiAnswers, payloadFromAsset, storedEvidenceKey } from './aiIdentify'

test('one evidence key for an upload and the button: unchanged by the AI\'s answers, seen-at times or the gateway flag', () => {
  const device = { ip: '192.168.0.141', mac: 'b8:c9:b5:bf:81:f9', hostname: 'OPPO-A31', vendor: 'GUANGDONG OPPO', deviceType: 'mobile', owner: null }
  const facts = { dhcp_device_hint: 'Android', services: [] as unknown[] }
  const before = storedEvidenceKey(payloadFromAsset({ ...device, osInfo: { ...facts, ports_by_ip: { '192.168.0.141': { ports: [], seen_at: '2026-12-02T10:00:00Z' } } } }))
  const after = storedEvidenceKey(payloadFromAsset({ ...device, isGateway: true, osInfo: { ...facts,
    ports_by_ip: { '192.168.0.141': { ports: [], seen_at: '2026-12-03T10:00:00Z' } }, ai_evidence: before, ai_identification: { type: 'mobile' } } }))
  assert.equal(after, before)
  // new evidence: asked again
  assert.notEqual(storedEvidenceKey(payloadFromAsset({ ...device, osInfo: { ...facts, mdns_name: 'OPPO-A31' } })), before)
})

test('a stored device is asked about from its facts, without the AI\'s own earlier answers', () => {
  const p = payloadFromAsset({ ip: '10.0.0.5', mac: '3c:52:82:11:22:33', hostname: 'NPI3B2C5D', vendor: 'HP Inc.', deviceType: 'unknown', owner: null,
    osInfo: { snmp_sysdescr: 'HP ETHERNET', ai_description: 'old guess', ai_identification: { type: 'server' }, ports: ['9100/tcp'],
      services: [{ port: 9100, protocol: 'tcp', service: 'jetdirect' }] } })
  assert.deepEqual(p.os, { snmp_sysdescr: 'HP ETHERNET' })
  assert.deepEqual(p.ports, [{ port: 9100, protocol: 'tcp', service: 'jetdirect' }])
  assert.equal(p.existing_device_type, null)
})
import { identify } from './identification'

test('the reply is checked: known types and suggestions only, hosts that were asked, lengths capped', () => {
  const reply = 'Here you go:\n```json\n' + JSON.stringify({ hosts: [
    { ip: '10.0.0.5', description: 'HP LaserJet printer', suggestion: 'Accept - Corporate Device', type: 'IoT',
      vendor: 'HP', model: 'LaserJet MFP M428fdw', os: null, reason: 'SNMP names a JetDirect print server' },
    { ip: '10.0.0.6', description: 'Mystery box', suggestion: 'Trust me', type: 'mainframe', vendor: 'unknown', model: 'N/A' },
    { ip: '10.0.0.99', description: 'not asked about', type: 'server' },
    { ip: '10.0.0.7', description: '', type: 'server' },                        // no description: dropped
    { ip: '10.0.0.5', description: 'a second answer for the same host', type: 'server' },
  ] }) + '\n```'
  const out = parseAiAnswers(reply, ['10.0.0.5', '10.0.0.6', '10.0.0.7'])
  assert.deepEqual(out, [
    { ip: '10.0.0.5', description: 'HP LaserJet printer', suggestion: 'Accept - Corporate Device', type: 'iot',
      vendor: 'HP', model: 'LaserJet MFP M428fdw', os: null, reason: 'SNMP names a JetDirect print server' },
    { ip: '10.0.0.6', description: 'Mystery box', suggestion: null, type: null, vendor: null, model: null, os: null, reason: null },
  ])
  assert.deepEqual(parseAiAnswers('the model refused', ['10.0.0.5']), [])
  const long = parseAiAnswers(JSON.stringify({ hosts: [{ ip: '10.0.0.5', description: 'x'.repeat(500), vendor: 'y\u0000'.repeat(200) }] }), ['10.0.0.5'])
  assert.equal(long[0]!.description.length, 200)
  assert.ok(long[0]!.vendor!.length <= 80 && !long[0]!.vendor!.includes('\u0000'))
})

test('the prompt asks for the fields and treats device text as untrusted', () => {
  for (const key of ['"type"', '"vendor"', '"model"', '"os"', '"reason"', 'UNTRUSTED', 'A wrong value is worse than none']) {
    assert.ok(AI_SYSTEM_PROMPT.includes(key), key)
  }
})

test('stored on the device with the evidence key, then used by the Identification card only where the rules say nothing', () => {
  const at = new Date('2026-12-02T10:00:00Z')
  const fields = aiOsFields({ ip: '10.0.0.5', description: 'HP LaserJet printer', suggestion: 'Accept - Corporate Device', type: 'iot',
    vendor: 'HP', model: 'LaserJet MFP M428fdw', os: 'HP FutureSmart', reason: 'SNMP names a JetDirect print server' }, 'k1', 'deepseek/deepseek-chat', at)
  assert.equal(fields['ai_evidence'], 'k1')
  assert.deepEqual((fields['ai_identification'] as Record<string, unknown>)['by'], 'deepseek/deepseek-chat')
  // the SNMP fingerprint gives the type and maker; the AI fills only the model and the OS, at Low, marked
  const id = identify({ osInfo: { snmp_sysdescr: 'HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012', ...fields } })
  assert.equal(id.type?.value, 'iot')
  assert.notEqual(id.type?.confidence, 'low')
  assert.equal(id.type?.ai, undefined)
  assert.deepEqual([id.model_name?.value, id.model_name?.confidence, id.model_name?.ai], ['LaserJet MFP M428fdw', 'low', true])
  assert.deepEqual(id.model_name?.sources, ['AI suggestion (deepseek/deepseek-chat)'])
  assert.ok(id.evidence.some((e) => e.source.startsWith('AI suggestion') && e.detail === 'SNMP names a JetDirect print server'))
  // with nothing from the rules, the AI's type is the answer, at Low
  const bare = identify({ osInfo: { ai_identification: { type: 'mobile', vendor: null, reason: 'private MAC, no ports', by: 'm' } } })
  assert.deepEqual([bare.type?.value, bare.type?.confidence, bare.confidence], ['mobile', 'low', 'low'])
  assert.deepEqual(bare.open, ['vendor', 'model', 'os'])
  // "Private" (the IEEE name of a randomised MAC block) is not a maker, whoever says it
  const priv = identify({ osInfo: { ai_identification: { type: 'workstation', vendor: 'Private', model: 'Private (randomized)', by: 'm' } } })
  assert.deepEqual([priv.type?.value, priv.vendor, priv.model_name], ['workstation', null, null])
})
