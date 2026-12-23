import { test } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadPublicKeyPem } from './keys'

const dir = mkdtempSync(join(tmpdir(), 'eagleeye-keys-'))
const file = (name: string, text: string) => { const p = join(dir, name); writeFileSync(p, text); return p }

test('valid Ed25519 SPKI PEM loads', () => {
  const pem = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }) as string
  assert.equal(loadPublicKeyPem(file('ok.pem', pem)), pem)
})
test('non-PEM, RSA and missing files are rejected with a clear message', () => {
  assert.throws(() => loadPublicKeyPem(file('bad.pem', 'hello')), /not a valid Ed25519 public key/)
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }) as string
  assert.throws(() => loadPublicKeyPem(file('rsa.pem', rsa)), /not a valid Ed25519 public key/)
  assert.throws(() => loadPublicKeyPem(join(dir, 'missing.pem')), /Cannot read/)
})
