import type { MiddlewareHandler } from 'hono'
import type { Env } from '../types'

/** PURE. The write pause is on only for the literal "1" (wrangler var or secret MAINTENANCE_READONLY). */
export const isPaused = (env: { MAINTENANCE_READONLY?: string }): boolean => env.MAINTENANCE_READONLY === '1'

/**
 * A paused queue batch is held with retryAll({ delaySeconds }). The queues have max_retries = 2 (3 deliveries)
 * and no dead-letter queue, so a message is dropped after the third. 600 s spreads the 3 deliveries over about
 * 20 minutes, so a pause up to that long loses nothing (60 s would drop messages after about 3 minutes).
 */
export const PAUSED_QUEUE_DELAY_SECONDS = 600

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * While paused, every write is refused with 503 before auth and before any handler, so the D1 switch copy
 * stays consistent. Reads and CORS preflights pass. Off: a no-op.
 */
export const maintenanceMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  if (isPaused(c.env) && !READ_METHODS.has(c.req.method)) {
    return c.json({ error: 'maintenance', message: 'try again in a minute', detail: 'try again in a minute' }, 503, { 'Retry-After': '30' })
  }
  return next()
}
