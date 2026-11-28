// AES-256-GCM for the few secrets an integration needs (a Snipe-IT API token). The key is the Worker
// secret INTEGRATION_KEY: 32 random bytes, base64. Stored as "v1.<iv>.<ciphertext>" (base64url), a new
// 12-byte IV each time; the tag GCM appends is part of the ciphertext. Decrypting with a wrong key or
// a changed value throws. Tested in secretBox.test.ts.

const b64u = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const unb64u = (s: string): Uint8Array =>
  Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (ch) => ch.charCodeAt(0))

async function importKey(keyB64: string | undefined): Promise<CryptoKey> {
  if (!keyB64) throw new Error('INTEGRATION_KEY is not set')
  const raw = Uint8Array.from(atob(keyB64.trim()), (ch) => ch.charCodeAt(0))
  if (raw.length !== 32) throw new Error('INTEGRATION_KEY must be 32 bytes (base64)')
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

export async function sealSecret(plain: string, keyB64: string | undefined): Promise<string> {
  const key = await importKey(keyB64)
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plain)))
  return `v1.${b64u(iv)}.${b64u(ct)}`
}

export async function openSecret(sealed: string, keyB64: string | undefined): Promise<string> {
  const [v, iv, ct] = sealed.split('.')
  if (v !== 'v1' || !iv || !ct) throw new Error('Unknown secret format')
  const key = await importKey(keyB64)
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(iv) }, key, unb64u(ct))
  return new TextDecoder().decode(plain)
}

/** The last 4 characters, shown so a person can tell which token is stored. */
export const secretHint = (plain: string): string => plain.trim().slice(-4)
