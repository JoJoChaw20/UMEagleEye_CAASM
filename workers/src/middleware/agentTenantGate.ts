// Agents of a suspended organisation (services/tenantStatus.ts) are refused on every agent route, in one place
// before the routes. An agent is known by its X-Agent-ID header (the computer agent sends it on every request) or
// by the agent routes' path /agents/<id>/heartbeat|inventory|package (the phone agent sends no header), with its
// key as the Bearer token. Only a right key is refused here, with 403: the agent shows "rejected" and keeps
// trying, so it comes back by itself when the organisation is reactivated. A wrong key, an unknown agent, or no
// agent at all goes on to the route, which answers as before.
//
// The two check-ins the AgentHub answers from memory (the heartbeat and the sightings event list, docs/plans/
// 2026-11-23-quiet-database.md) are left to their routes, which refuse on their database path: suspending is a
// platform superadmin's change, which clears the whole hub (middleware/auth.ts invalidateAgentHub all), so the
// next check-in takes that path, and a refusal is never remembered. Asking here would cost every heartbeat a read.
import { createMiddleware } from 'hono/factory'
import { eq } from 'drizzle-orm'
import type { Env } from '../types'
import { getDb } from '../db/client'
import { agents, tenants } from '../db/schema.d1'
import { sha256Hex, timingSafeEqualStr } from '../lib/mfa'
import { TENANT_SUSPENDED } from '../services/tenantStatus'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const AGENT_PATH = /^\/api\/v1\/agents\/([0-9a-f-]{36})\/(?:heartbeat|inventory|package)$/i
const QUIET = /^\/api\/v1\/(?:agents\/[0-9a-f-]{36}\/heartbeat|sightings\/indicators)$/i

/** The agent a request speaks for, if it says it is one. */
export function agentIdOf(path: string, header: string | undefined): string | null {
  const id = header ?? AGENT_PATH.exec(path)?.[1] ?? null
  return id && UUID.test(id) ? id : null
}

export const agentTenantGate = createMiddleware<{ Bindings: Env }>(async (c, next) => {
  const auth = c.req.header('Authorization')
  const id = QUIET.test(c.req.path) ? null : agentIdOf(c.req.path, c.req.header('X-Agent-ID'))
  if (id && auth?.startsWith('Bearer ')) {
    const [row] = await getDb(c.env).select({ keyHash: agents.apiKeyHash, active: tenants.isActive })
      .from(agents).innerJoin(tenants, eq(tenants.tenantId, agents.tenantId))
      .where(eq(agents.agentId, id)).limit(1)
    if (row && row.active === false && timingSafeEqualStr(await sha256Hex(auth.slice(7)), row.keyHash)) {
      return c.json({ detail: TENANT_SUSPENDED }, 403)
    }
  }
  await next()
})
