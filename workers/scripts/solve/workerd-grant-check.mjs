// Checks that Solve grants sign and verify inside workerd (the Workers runtime), not only in Node.
// Local only: Miniflare runs the bundled lib/solveGrant.ts in workerd with a throwaway key pair made here.
// No remote bindings, no wrangler, no deploy. Never prints a key.
//   node scripts/solve/workerd-grant-check.mjs
import { build } from 'esbuild'
import { Miniflare } from 'miniflare'
import { readFileSync } from 'node:fs'

const root = new URL('../../', import.meta.url)
const toml = readFileSync(new URL('wrangler.toml', root), 'utf8')
const compatibilityDate = /^compatibility_date\s*=\s*"([^"]+)"/m.exec(toml)?.[1] ?? '2024-10-01'

const pem = (label, buf) =>
  `-----BEGIN ${label}-----\n${Buffer.from(buf).toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`
const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
const PRIV = pem('PRIVATE KEY', await crypto.subtle.exportKey('pkcs8', kp.privateKey))
const PUB = pem('PUBLIC KEY', await crypto.subtle.exportKey('spki', kp.publicKey))

// The same module the Worker ships, bundled for workerd, plus a tiny fetch handler.
const lib = new URL('src/lib/solveGrant.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const entry = `
import { signGrant, verifyGrant } from ${JSON.stringify(lib)}
export default {
  async fetch(req, env) {
    const now = Date.now()
    const grant = { run_id: 'r1', step_id: 's1', action_key: 'check.port', params: { port: 8080 },
      target: { hostname: 'host-1', agent_id: 'a1' }, catalog_version: 1, issued_at: new Date(now).toISOString(),
      expires_at: new Date(now + 300000).toISOString(), nonce: 'n1' }
    const token = await signGrant(grant, env.PRIV)
    const own = await verifyGrant(token, env.PUB, new Date(now))
    const tampered = await verifyGrant(token.slice(0, -2) + (token.endsWith('A') ? 'BB' : 'AA'), env.PUB, new Date(now))
    const fromNode = await verifyGrant(await req.text(), env.PUB, new Date(now))
    return Response.json({ token, own: own.ok, tampered: tampered.ok ? 'accepted' : tampered.reason, fromNode: fromNode.ok })
  },
}`
const out = await build({ stdin: { contents: entry, resolveDir: process.cwd(), loader: 'js' }, bundle: true, format: 'esm', write: false, platform: 'neutral', logLevel: 'error' })

// The same module for Node, to check grants cross between the two runtimes.
const forNode = await build({ entryPoints: [lib], bundle: true, format: 'esm', write: false, platform: 'node', logLevel: 'error' })
const { signGrant, verifyGrant } = await import(`data:text/javascript;base64,${Buffer.from(forNode.outputFiles[0].text).toString('base64')}`)
const now = Date.now()
const nodeToken = await signGrant({ run_id: 'r2', step_id: 's2', action_key: 'check.service', params: { service: 'x' },
  target: { hostname: 'h', agent_id: 'a' }, catalog_version: 1, issued_at: new Date(now).toISOString(),
  expires_at: new Date(now + 300000).toISOString(), nonce: 'n2' }, PRIV)

const mf = new Miniflare({ modules: true, script: out.outputFiles[0].text, compatibilityDate, bindings: { PRIV, PUB } })
try {
  const res = await mf.dispatchFetch('http://localhost/', { method: 'POST', body: nodeToken })
  const r = await res.json()
  const checks = {
    'workerd signs and verifies its own grant': r.own === true,
    'workerd refuses a tampered grant': r.tampered === 'bad_signature' || r.tampered === 'malformed',
    'workerd verifies a grant signed in Node': r.fromNode === true,
    'Node verifies a grant signed in workerd': (await verifyGrant(r.token, PUB, new Date())).ok === true,
  }
  for (const [k, v] of Object.entries(checks)) console.log(`${v ? 'PASS' : 'FAIL'}  ${k}`)
  process.exitCode = Object.values(checks).every(Boolean) ? 0 : 1
} finally {
  await mf.dispose()
}
