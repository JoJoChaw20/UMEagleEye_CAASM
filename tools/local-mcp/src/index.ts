/**
 * index.ts - CLI. node eagleeye-local-mcp.mjs --public-key grant-public.pem [--origin URL]... [--port 47831]
 * Binds 127.0.0.1 only. Prints the address and a one-time token; the engineer pastes the token into the dashboard.
 */
import { readFileSync } from 'node:fs'
import { hostname as osHostname } from 'node:os'
import { parseArgs } from 'node:util'
import { createLocalServer, realRun } from './server'
import type { Os } from '../../../workers/src/lib/remediationCommands'

const DEFAULT_ORIGINS = [
  'https://umeagleeye.csnet.my',
  'https://umeagleeye.pages.dev',
  'https://staging.umeagleeye.pages.dev',
]

function fail(msg: string): never {
  console.error(msg)
  process.exit(1)
}

async function detectElevated(os: Os): Promise<boolean> {
  if (os === 'linux') return process.getuid?.() === 0
  const root = process.env.SystemRoot || process.env.SYSTEMROOT || 'C:\\Windows'
  try { return (await realRun(`${root}\\System32\\net.exe`, ['session'])).code === 0 } catch { return false }
}

async function main() {
  const { values } = parseArgs({
    options: {
      'public-key': { type: 'string' },
      origin: { type: 'string', multiple: true },
      port: { type: 'string', default: '47831' },
    },
  })
  const os: Os | null = process.platform === 'win32' ? 'windows' : process.platform === 'linux' ? 'linux' : null
  if (!os) fail('This tool supports Windows and Linux only.')
  const keyFile = values['public-key']
  if (!keyFile) fail('Missing --public-key <file>: the grant public key (PEM) from your EagleEye admin.')
  let publicKeyPem: string
  try { publicKeyPem = readFileSync(keyFile, 'utf8') } catch { fail(`Cannot read the public key file: ${keyFile}`) }
  const port = Number(values.port)
  if (!Number.isInteger(port) || port < 0 || port > 65535) fail('--port must be a number from 0 to 65535.')
  const allowedOrigins = values.origin?.length ? [...DEFAULT_ORIGINS, ...values.origin] : DEFAULT_ORIGINS

  const isElevated = await detectElevated(os)
  const server = createLocalServer({ port, publicKeyPem, allowedOrigins, hostname: osHostname(), os, isElevated })
  const listening = await server.listen().catch((e: NodeJS.ErrnoException) => fail(`Cannot start on port ${port}: ${e.code ?? e.message}`))
  console.log(`EagleEye local tool listening on http://127.0.0.1:${listening.port}`)
  console.log(`Token (paste into the dashboard): ${listening.token}`)
  console.log(`Running as ${isElevated ? 'Administrator/root' : 'a normal user'}${isElevated ? '' : ' (steps that need admin rights will be refused)'}.`)
  console.log('The token expires after 30 idle minutes. Press Ctrl+C to stop.')
  const stop = () => { void server.close().then(() => process.exit(0)) }
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)
}

void main()
