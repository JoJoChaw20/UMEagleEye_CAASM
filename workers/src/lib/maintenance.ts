import type { MiddlewareHandler } from 'hono'
import type { Env } from '../types'

/** PURE. The write pause is on only for the literal "1" (wrangler var or secret MAINTENANCE_READONLY). */
export const isPaused = (env: { MAINTENANCE_READONLY?: string }): boolean => env.MAINTENANCE_READONLY === '1'

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * While paused, every write is refused with 503 before auth and before any handler, so the D1 switch copy
 * stays consistent. Reads and CORS preflights pass. Off: a no-op.
 */
export const maintenanceMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  if (isPaused(c.env) && !READ_METHODS.has(c.req.method)) {
    return c.json({ error: 'maintenance', message: 'try again in a minute' }, 503, { 'Retry-After': '30' })
  }
  return next()
}
