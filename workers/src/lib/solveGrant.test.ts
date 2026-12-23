import { test } from 'node:test'
import assert from 'node:assert/strict'
import { canonicalJson, signGrant, verifyGrant, type Grant } from './solveGrant'

const pem = (label: string, buf: ArrayBuffer) =>
  `-----BEGIN ${label}-----\n${Buffer.from(buf).toString('base64').match(/.{1,64}/g)!.join('\n')}\n-----END ${label}-----\n`
async function keys() {
  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as CryptoKeyPair
  return {
    priv: pem('PRIVATE KEY', await crypto.subtle.exportKey('pkcs8', kp.privateKey)),
    pub: pem('PUBLIC KEY', await crypto.subtle.exportKey('spki', kp.publicKey)),
  }
}
const grant = (over: Partial<Grant> = {}): Grant => ({
  run_id: 'r1', step_id: 's1', action_key: 'check.port', params: { port: 8080 },
  target: { hostname: 'box', agent_id: 'a1' }, catalog_version: 1,
  issued_at: '2026-12-23T10:00:00.000Z', expires_at: '2026-12-23T10:05:00.000Z', nonce: 'n1', ...over,
})
const now = new Date('2026-12-23T10:01:00.000Z')
const flip = (s: string, i: number) => s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1)

test('a signed grant verifies', async () => {
  const k = await keys()
  const r = await verifyGrant(await signGrant(grant(), k.priv), k.pub, now)
  assert.deepEqual(r, { ok: true, grant: grant() })
})
test('flipping a payload or signature byte gives bad_signature', async () => {
  const k = await keys()
  const [p, s] = (await signGrant(grant(), k.priv)).split('.')
  assert.deepEqual(await verifyGrant(`${flip(p!, 10)}.${s}`, k.pub, now), { ok: false, reason: 'bad_signature' })
  assert.deepEqual(await verifyGrant(`${p}.${flip(s!, 10)}`, k.pub, now), { ok: false, reason: 'bad_signature' })
})
test('another key gives bad_signature', async () => {
  const a = await keys(); const b = await keys()
  assert.deepEqual(await verifyGrant(await signGrant(grant(), a.priv), b.pub, now), { ok: false, reason: 'bad_signature' })
})
test('after expires_at gives expired', async () => {
  const k = await keys()
  const r = await verifyGrant(await signGrant(grant(), k.priv), k.pub, new Date('2026-12-23T10:05:01.000Z'))
  assert.deepEqual(r, { ok: false, reason: 'expired' })
})
test('catalog_version 2 gives catalog_version', async () => {
  const k = await keys()
  const t = await signGrant({ ...grant(), catalog_version: 2 } as unknown as Grant, k.priv)
  assert.deepEqual(await verifyGrant(t, k.pub, now), { ok: false, reason: 'catalog_version' })
})
test('garbage gives malformed', async () => {
  const k = await keys()
  for (const t of ['', 'abc', 'a.b.c', '!!.!!']) assert.deepEqual(await verifyGrant(t, k.pub, now), { ok: false, reason: 'malformed' })
})
test('canonical JSON is key-order independent', () => {
  assert.equal(canonicalJson({ b: 1, a: { d: 1, c: [{ z: 1, y: 2 }] } }), canonicalJson({ a: { c: [{ y: 2, z: 1 }], d: 1 }, b: 1 }))
})
