import { readFileSync } from 'node:fs'
import { createPublicKey } from 'node:crypto'

/** Reads the grant public key once at start-up and checks it is an Ed25519 SPKI PEM. Throws a clear message otherwise. */
export function loadPublicKeyPem(file: string): string {
  let pem: string
  try { pem = readFileSync(file, 'utf8') } catch { throw new Error(`Cannot read the public key file: ${file}`) }
  try {
    const key = createPublicKey({ key: pem, format: 'pem' })
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('wrong type')
  } catch {
    throw new Error(`${file} is not a valid Ed25519 public key (SPKI PEM).`)
  }
  return pem
}
