/**
 * server.ts - the local server the dashboard calls on 127.0.0.1. One tool: run_catalog_action({ grant }).
 * Checks per request, in order: Host, Origin, token, idle expiry, then JSON-RPC. Nothing here accepts a command.
 */
import http from 'node:http'
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { execFile } from 'node:child_process'
import type { AddressInfo } from 'node:net'
import { verifyGrant } from '../../../workers/src/lib/solveGrant'
import type { Os } from '../../../workers/src/lib/remediationCommands'
import { executeGrant, type ExecCtx, type ExecResult } from './executor'

export interface LocalServerOpts {
  port: number
  publicKeyPem: string
  allowedOrigins: string[]
  hostname: string
  os: Os
  now?: () => Date
  /** Defaults to false. The CLI detects it at startup. */
  isElevated?: boolean
  /** Defaults to a real execFile (no shell). Tests inject a fake. */
  run?: ExecCtx['run']
}

export const IDLE_MS = 30 * 60 * 1000
export const MAX_BODY = 64 * 1024
const TOOL_NAME = 'run_catalog_action'

export function realRun(file: string, args: string[]): Promise<{ code: number; text: string }> {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 120_000, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      const text = `${stdout ?? ''}${stderr ?? ''}`
      if (!err) return resolve({ code: 0, text })
      const e = err as NodeJS.ErrnoException & { killed?: boolean; code?: number | string }
      if (e.killed) return resolve({ code: 124, text: `${text}\ntimed out` })
      resolve({ code: typeof e.code === 'number' ? e.code : 1, text: text || String(e.code ?? 'error') })
    })
  })
}

function sameToken(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b)
  return x.length === y.length && timingSafeEqual(x, y)
}

export function createLocalServer(opts: LocalServerOpts): { listen(): Promise<{ port: number; token: string }>; close(): Promise<void> } {
  const now = opts.now ?? (() => new Date())
  const origins = new Set(opts.allowedOrigins.map((o) => o.replace(/\/+$/, '')))
  const token = randomBytes(24).toString('hex')
  const usedNonces = new Map<string, number>() // nonce -> expires_at ms
  let lastAccepted = now().getTime()
  let boundPort = opts.port

  const ctx: ExecCtx = {
    hostname: opts.hostname, os: opts.os, isElevated: opts.isElevated ?? false, run: opts.run ?? realRun,
  }

  const cors = (origin: string): Record<string, string> => ({
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
    'Access-Control-Allow-Headers': 'content-type, x-eagleeye-token, mcp-session-id, mcp-protocol-version',
    'Access-Control-Allow-Private-Network': 'true',
    Vary: 'Origin',
  })

  function send(res: http.ServerResponse, status: number, body: unknown, origin?: string) {
    const headers: Record<string, string> = { 'content-type': 'application/json', 'cache-control': 'no-store' }
    if (origin) Object.assign(headers, cors(origin))
    res.writeHead(status, headers)
    res.end(body === undefined ? '' : JSON.stringify(body))
  }

  async function runTool(raw: unknown): Promise<ExecResult> {
    const gt = typeof raw === 'string' ? raw : ''
    const at = now() // one clock read for verify and prune: a later read must not prune the nonce of a grant just verified
    const v = await verifyGrant(gt, opts.publicKeyPem, at)
    if (!v.ok) return { status: 'refused', detail: `grant ${v.reason}` }
    const t = at.getTime()
    for (const [n, exp] of usedNonces) if (exp <= t) usedNonces.delete(n)
    if (usedNonces.has(v.grant.nonce)) return { status: 'refused', detail: 'already ran' }
    usedNonces.set(v.grant.nonce, Date.parse(v.grant.expires_at))
    return executeGrant(v.grant, ctx)
  }

  async function rpc(msg: any): Promise<{ status: number; body?: unknown }> {
    const id = msg?.id
    const err = (code: number, message: string) => ({ status: 200, body: { jsonrpc: '2.0', id: id ?? null, error: { code, message } } })
    if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return err(-32600, 'Invalid Request')
    switch (msg.method) {
      case 'initialize':
        return { status: 200, body: { jsonrpc: '2.0', id, result: {
          protocolVersion: msg.params?.protocolVersion ?? '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: 'eagleeye-local-mcp', version: '0.1.0' },
        } } }
      case 'notifications/initialized':
        return { status: 202 }
      case 'tools/list':
        return { status: 200, body: { jsonrpc: '2.0', id, result: { tools: [{
          name: TOOL_NAME,
          description: 'Run one signed catalog fix step on this machine. Takes the signed grant only.',
          inputSchema: { type: 'object', properties: { grant: { type: 'string' } }, required: ['grant'], additionalProperties: false },
        }] } } }
      case 'tools/call': {
        if (msg.params?.name !== TOOL_NAME) return err(-32602, 'Unknown tool')
        const r = await runTool(msg.params?.arguments?.grant)
        return { status: 200, body: { jsonrpc: '2.0', id, result: {
          content: [{ type: 'text', text: JSON.stringify({ status: r.status, detail: r.detail }) }],
          isError: r.status !== 'done',
        } } }
      }
      default:
        return err(-32601, 'Method not found')
    }
  }

  async function handle(req: http.IncomingMessage, res: http.ServerResponse) {
    const host = String(req.headers.host ?? '').toLowerCase()
    if (host !== `127.0.0.1:${boundPort}` && host !== `localhost:${boundPort}`) return send(res, 403, { error: 'bad host' })
    const origin = req.headers.origin
    if (typeof origin !== 'string' || !origins.has(origin)) return send(res, 403, { error: 'origin not allowed' })
    if (req.method === 'OPTIONS') {
      res.writeHead(204, cors(origin))
      return res.end()
    }
    const given = req.headers['x-eagleeye-token']
    if (typeof given !== 'string' || !sameToken(given, token)) return send(res, 401, { error: 'bad token' }, origin)
    const t = now().getTime()
    if (t - lastAccepted > IDLE_MS) return send(res, 401, { error: 'token expired: restart the local tool' }, origin)
    lastAccepted = t

    const path = (req.url ?? '').split('?')[0]
    if (req.method === 'GET' && path === '/health') {
      return send(res, 200, { ok: true, hostname: opts.hostname, elevated: ctx.isElevated }, origin)
    }
    if (req.method === 'POST' && path === '/mcp') {
      const chunks: Buffer[] = []
      let size = 0
      for await (const c of req) {
        size += (c as Buffer).length
        if (size > MAX_BODY) return send(res, 413, { error: 'body too large' }, origin)
        chunks.push(c as Buffer)
      }
      let msg: unknown
      try { msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch {
        return send(res, 200, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, origin)
      }
      const out = await rpc(msg)
      return send(res, out.status, out.body, origin)
    }
    return send(res, 404, { error: 'not found' }, origin)
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch(() => { if (!res.headersSent) send(res, 500, { error: 'internal error' }); else res.end() })
  })

  return {
    listen: () => new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(opts.port, '127.0.0.1', () => {
        boundPort = (server.address() as AddressInfo).port
        lastAccepted = now().getTime()
        resolve({ port: boundPort, token })
      })
    }),
    close: () => new Promise((resolve) => { server.close(() => resolve()); server.closeAllConnections?.() }),
  }
}
