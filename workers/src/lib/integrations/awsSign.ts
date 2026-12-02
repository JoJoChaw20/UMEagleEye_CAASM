// AWS Signature Version 4 request signing, hand-rolled on WebCrypto.
// Used to sign EC2 Query API calls with temporary STS credentials. One consumer,
// so no aws4fetch dependency; the AWS SigV4 test suite pins the output (see awsSign.test.ts).
//
// Pure apart from crypto.subtle: pass `now` for deterministic output.

export interface AwsCredentials { accessKeyId: string; secretAccessKey: string; sessionToken?: string }

const enc = new TextEncoder()

const hex = (buf: ArrayBuffer): string =>
  [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('')

async function sha256Hex(data: string): Promise<string> {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(data)))
}

async function hmac(key: ArrayBuffer | string, data: string): Promise<ArrayBuffer> {
  const raw = typeof key === 'string' ? enc.encode(key) : key
  const k = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return crypto.subtle.sign('HMAC', k, enc.encode(data))
}

// RFC 3986: encodeURIComponent leaves !'()* unescaped, SigV4 requires them escaped.
const rfc3986 = (s: string): string =>
  encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase())

/** Builds the query string to put in the URL: sorted, keys and values RFC 3986-encoded, exactly as the signer canonicalises it. */
export function awsQuery(params: Record<string, string>): string {
  return Object.entries(params)
    .map(([k, v]) => [rfc3986(k), rfc3986(v)] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join('&')
}

function canonicalQuery(url: URL): string {
  const pairs: [string, string][] = []
  // Parse the raw query ourselves: URLSearchParams would turn a literal '+' into a space, but here
  // '+' is a plain character and must sign as %2B.
  for (const part of url.search.slice(1).split('&')) {
    if (!part) continue
    const i = part.indexOf('=')
    const k = i < 0 ? part : part.slice(0, i)
    const v = i < 0 ? '' : part.slice(i + 1)
    try {
      pairs.push([rfc3986(decodeURIComponent(k)), rfc3986(decodeURIComponent(v))])
    } catch {
      throw new Error(`awsSign: malformed query string (bad percent-encoding in '${part}')`)
    }
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
  return pairs.map(([k, v]) => `${k}=${v}`).join('&')
}

/** Canonical request string. `headers` are the headers to sign (any case); names are lowercased and sorted. */
export async function canonicalRequest(
  method: string, url: URL, headers: Record<string, string>, body: string,
): Promise<string> {
  const norm = Object.entries(headers)
    .map(([k, v]) => [k.toLowerCase(), v.trim().replace(/\s+/g, ' ')] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
  return [
    method,
    url.pathname || '/',
    canonicalQuery(url),
    norm.map(([k, v]) => `${k}:${v}\n`).join(''),
    norm.map(([k]) => k).join(';'),
    await sha256Hex(body),
  ].join('\n')
}

/**
 * Contract: the query in req.url must be percent-encoded (build it with awsQuery). AWS reads a literal '+' in
 * the sent URL as a space, while this signer signs it as %2B, so an unencoded '+' would fail verification.
 * Returns the headers to send: input headers (lowercased) + host, x-amz-date, x-amz-security-token, authorization. */
export async function signRequest(
  req: { method: 'GET' | 'POST'; url: string; headers?: Record<string, string>; body?: string },
  creds: AwsCredentials, region: string, service: string, now: Date = new Date(),
): Promise<Record<string, string>> {
  const url = new URL(req.url)
  const body = req.body ?? ''
  const amzDate = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '')   // 20150830T123600Z
  const date = amzDate.slice(0, 8)

  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(req.headers ?? {})) headers[k.toLowerCase()] = v
  headers['host'] = url.host
  headers['x-amz-date'] = amzDate
  if (creds.sessionToken) headers['x-amz-security-token'] = creds.sessionToken

  const canonical = await canonicalRequest(req.method, url, headers, body)
  const scope = `${date}/${region}/${service}/aws4_request`
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, await sha256Hex(canonical)].join('\n')

  const kDate = await hmac('AWS4' + creds.secretAccessKey, date)
  const kRegion = await hmac(kDate, region)
  const kService = await hmac(kRegion, service)
  const kSigning = await hmac(kService, 'aws4_request')
  const signature = hex(await hmac(kSigning, toSign))

  const signedHeaders = Object.keys(headers).sort().join(';')
  headers['authorization'] = `AWS4-HMAC-SHA256 Credential=${creds.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`
  return headers
}
