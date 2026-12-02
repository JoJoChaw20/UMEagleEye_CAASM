// UMEagleEye as a small OpenID Connect token issuer, so a customer's cloud can trust it without a
// stored secret (workload identity federation). Azure: the customer's user-assigned managed identity
// gets a federated credential with our issuer URL and the tenant's subject; the connector signs a
// 5-minute assertion and swaps it at Microsoft's token endpoint (lib/integrations/azure.ts).
//
//   issuer    OIDC_ISSUER var, e.g. https://umeagleeye-api.<account>.workers.dev/oidc
//   key       OIDC_SIGNING_KEY secret: a private RSA JWK (RS256) with a "kid"
//   subject   umeagleeye:tenant:<tenant id>; the Worker only ever signs a tenant's own subject, so
//             one tenant can never use an identity another tenant's cloud trusts.
//
// Served at <issuer>/.well-known/openid-configuration and <issuer>/jwks (src/index.ts).
// Tested in oidcIssuer.test.ts.

export const AZURE_AUDIENCE = 'api://AzureADTokenExchange'
export const AWS_AUDIENCE = 'sts.amazonaws.com'
export const ASSERTION_SECONDS = 300

export const tenantSubject = (tenantId: string): string => `umeagleeye:tenant:${tenantId}`

interface PrivateJwk extends JsonWebKey { kid?: string }

function parseKey(json: string | undefined): PrivateJwk {
  if (!json) throw new Error('OIDC_SIGNING_KEY is not set')
  const jwk = JSON.parse(json) as PrivateJwk
  if (jwk.kty !== 'RSA' || !jwk.d || !jwk.kid) throw new Error('OIDC_SIGNING_KEY must be a private RSA JWK with a kid')
  return jwk
}

export function discoveryDocument(issuer: string) {
  return {
    issuer,
    jwks_uri: `${issuer}/jwks`,
    response_types_supported: ['id_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    claims_supported: ['sub', 'aud', 'exp', 'iat', 'iss', 'jti', 'nbf'],
  }
}

/** The public half only: never the private exponent or primes. */
export function publicJwks(keyJson: string | undefined) {
  const { kty, n, e, kid } = parseKey(keyJson)
  return { keys: [{ kty, n, e, kid, alg: 'RS256', use: 'sig' }] }
}

const b64u = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const b64uJson = (v: unknown) => b64u(new TextEncoder().encode(JSON.stringify(v)))

export async function signAssertion(opts: {
  keyJson: string | undefined; issuer: string; subject: string; audience: string; now?: number
}): Promise<string> {
  const jwk = parseKey(opts.keyJson)
  const key = await crypto.subtle.importKey('jwk', { ...jwk, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'])
  const iat = Math.floor((opts.now ?? Date.now()) / 1000)
  const header = { alg: 'RS256', typ: 'JWT', kid: jwk.kid }
  const payload = {
    iss: opts.issuer, sub: opts.subject, aud: opts.audience,
    iat, nbf: iat - 30, exp: iat + ASSERTION_SECONDS, jti: crypto.randomUUID(),
  }
  const input = `${b64uJson(header)}.${b64uJson(payload)}`
  const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(input)))
  return `${input}.${b64u(sig)}`
}
