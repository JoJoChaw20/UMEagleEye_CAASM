/**
 * solveGrant.ts - PURE. Signed, short-lived "grants" for the advisory Solve feature.
 * The Worker signs one grant per fix step; the local server verifies it and runs only what it says.
 * WebCrypto only (Ed25519, PKCS8 private PEM, SPKI public PEM) so it runs unchanged in Workers and Node 22.
 * No node: imports, no Worker bindings.
 */
export interface Grant {
  run_id: string
  step_id: string
  action_key: string
  params: Record<string, string | number>
  target: { hostname: string; agent_id: string }
  catalog_version: 1
  issued_at: string
  expires_at: string
  nonce: string
}

export type VerifyResult =
  | { ok: true; grant: Grant }
  | { ok: false; reason: 'bad_signature' | 'expired' | 'catalog_version' | 'malformed' }

const subtle = (): SubtleCrypto => crypto.subtle

/** JSON with object keys sorted recursively, so the signed bytes do not depend on key order. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`
}

function toB64Url(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
function fromB64Url(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('bad base64url')
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/')
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4))
  return Uint8Array.from(bin, (c) => c.charCodeAt(0))
}
function pemBytes(pem: string): Uint8Array {
  const body = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')
  const bin = atob(body)
  return Uint8Array.from(bin, (c) => c.charCodeAt(0))
}

const importPrivate = (pem: string) => subtle().importKey('pkcs8', pemBytes(pem), 'Ed25519', false, ['sign'])
const importPublic = (pem: string) => subtle().importKey('spki', pemBytes(pem), 'Ed25519', false, ['verify'])

export async function signGrant(grant: Grant, privateKeyPem: string): Promise<string> {
  const payload = new TextEncoder().encode(canonicalJson(grant))
  const sig = new Uint8Array(await subtle().sign('Ed25519', await importPrivate(privateKeyPem), payload))
  return `${toB64Url(payload)}.${toB64Url(sig)}`
}

const isParams = (v: unknown): v is Record<string, string | number> =>
  !!v && typeof v === 'object' && !Array.isArray(v) &&
  Object.values(v as object).every((x) => typeof x === 'string' || typeof x === 'number')

function asGrant(v: unknown): Grant | null {
  if (!v || typeof v !== 'object') return null
  const g = v as Record<string, unknown>
  const t = g.target as Record<string, unknown> | undefined
  const strings = ['run_id', 'step_id', 'action_key', 'issued_at', 'expires_at', 'nonce']
  if (!strings.every((k) => typeof g[k] === 'string')) return null
  if (!t || typeof t.hostname !== 'string' || typeof t.agent_id !== 'string') return null
  if (!isParams(g.params) || typeof g.catalog_version !== 'number') return null
  return g as unknown as Grant
}

export async function verifyGrant(token: string, publicKeyPem: string, now: Date): Promise<VerifyResult> {
  try {
    const parts = String(token).split('.')
    if (parts.length !== 2 || !parts[0] || !parts[1]) return { ok: false, reason: 'malformed' }
    const payload = fromB64Url(parts[0])
    const sig = fromB64Url(parts[1])
    const valid = await subtle().verify('Ed25519', await importPublic(publicKeyPem), sig, payload)
    if (!valid) return { ok: false, reason: 'bad_signature' }
    const grant = asGrant(JSON.parse(new TextDecoder().decode(payload)))
    if (!grant) return { ok: false, reason: 'malformed' }
    if (grant.catalog_version !== 1) return { ok: false, reason: 'catalog_version' }
    const exp = Date.parse(grant.expires_at)
    if (!Number.isFinite(exp)) return { ok: false, reason: 'malformed' }
    if (now.getTime() >= exp) return { ok: false, reason: 'expired' }
    return { ok: true, grant }
  } catch {
    return { ok: false, reason: 'malformed' }
  }
}
