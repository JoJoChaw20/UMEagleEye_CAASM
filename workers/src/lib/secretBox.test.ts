import { test } from 'node:test'
import assert from 'node:assert/strict'
import { openSecret, sealSecret, secretHint } from './secretBox'

const key = btoa(String.fromCharCode(...new Uint8Array(32).map((_, i) => i * 7)))
const otherKey = btoa(String.fromCharCode(...new Uint8Array(32).fill(9)))

test('a sealed token opens with the same key, and is different each time', async () => {
  const a = await sealSecret('snipe-token-abcd1234', key)
  const b = await sealSecret('snipe-token-abcd1234', key)
  assert.match(a, /^v1\.[\w-]+\.[\w-]+$/)
  assert.notEqual(a, b)                                   // a fresh IV per seal
  assert.equal(await openSecret(a, key), 'snipe-token-abcd1234')
  assert.ok(!a.includes('snipe-token'))
})

test('a wrong key, a changed value or a missing key is refused', async () => {
  const sealed = await sealSecret('secret-value', key)
  await assert.rejects(openSecret(sealed, otherKey))
  const [v, iv, ct] = sealed.split('.')
  const swap = ct!.at(-2) === 'A' ? 'B' : 'A'                      // always a different character
  const flipped = `${v}.${iv}.${ct!.slice(0, -2)}${swap}${ct!.slice(-1)}`
  await assert.rejects(openSecret(flipped, key))
  await assert.rejects(sealSecret('x', undefined), /INTEGRATION_KEY is not set/)
  await assert.rejects(sealSecret('x', btoa('short')), /32 bytes/)
  await assert.rejects(openSecret('v2.a.b', key), /Unknown secret format/)
})

test('the hint is the last 4 characters only', () => {
  assert.equal(secretHint('  abcdefgh1234 '), '1234')
})
