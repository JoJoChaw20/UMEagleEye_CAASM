import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ASSERTION_SECONDS, AZURE_AUDIENCE, discoveryDocument, publicJwks, signAssertion, tenantSubject } from './oidcIssuer'

const ISSUER = 'https://api.example.test/oidc'

async function newKey(): Promise<string> {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify'])
  const jwk = await crypto.subtle.exportKey('jwk', (pair as CryptoKeyPair).privateKey)
  return JSON.stringify({ ...jwk, kid: 'test-key-1' })
}

const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (ch) => ch.charCodeAt(0))
const part = (jwt: string, i: number) => JSON.parse(new TextDecoder().decode(unb64u(jwt.split('.')[i]!)))

test('discovery names the issuer and the key set under it', () => {
  const d = discoveryDocument(ISSUER)
  assert.equal(d.issuer, ISSUER)
  assert.equal(d.jwks_uri, `${ISSUER}/jwks`)
  assert.deepEqual(d.id_token_signing_alg_values_supported, ['RS256'])
})

test('the published key set carries only the public half', async () => {
  const keyJson = await newKey()
  const { keys } = publicJwks(keyJson)
  assert.equal(keys.length, 1)
  assert.deepEqual(Object.keys(keys[0]!).sort(), ['alg', 'e', 'kid', 'kty', 'n', 'use'])
  assert.equal(keys[0]!.kid, 'test-key-1')
  assert.throws(() => publicJwks(undefined), /not set/)
  assert.throws(() => publicJwks(JSON.stringify({ kty: 'RSA', n: 'x', e: 'AQAB' })), /private RSA JWK with a kid/)
})

test('an assertion has the claims Azure checks and verifies with the published key', async () => {
  const keyJson = await newKey()
  const now = Date.UTC(2026, 10, 28, 12, 0, 0)
  const subject = tenantSubject('1aa55c9d-3a73-4768-9222-163ccbd24970')
  assert.equal(subject, 'umeagleeye:tenant:1aa55c9d-3a73-4768-9222-163ccbd24970')
  const jwt = await signAssertion({ keyJson, issuer: ISSUER, subject, audience: AZURE_AUDIENCE, now })
  const header = part(jwt, 0), payload = part(jwt, 1)
  assert.deepEqual(header, { alg: 'RS256', typ: 'JWT', kid: 'test-key-1' })
  assert.equal(payload.iss, ISSUER)
  assert.equal(payload.sub, subject)
  assert.equal(payload.aud, 'api://AzureADTokenExchange')
  assert.equal(payload.exp - payload.iat, ASSERTION_SECONDS)
  assert.ok(payload.nbf <= payload.iat && typeof payload.jti === 'string')

  const pub = await crypto.subtle.importKey('jwk', publicJwks(keyJson).keys[0]!, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'])
  const [h, p, s] = jwt.split('.')
  assert.ok(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', pub, unb64u(s!), new TextEncoder().encode(`${h}.${p}`)))
})
