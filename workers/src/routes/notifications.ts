import { Hono } from 'hono'
import { eq, and, isNull } from 'drizzle-orm'
import { sql } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { NOW_ISO, descPg, inJson, isoShift } from '../db/d1Sql'
import { advisories, agents, assets, events } from '../db/schema.d1'
import { ackStatusExpr, dueAtExpr } from '../lib/priority'
import { advisoryScope } from '../lib/advisoryScope'
import { agentLiveness, livenessMinutes } from '../lib/agentLiveness'

const app = new Hono<{ Bindings: Env }>()

type Severity = 'info' | 'warning' | 'critical'
type NotifType = 'advisory_generated' | 'advisory_resolved' | 'sla_breach' | 'agent_offline' | 'agent_degraded'

interface Notification {
  id: string
  type: NotifType
  title: string
  message: string
  timestamp: string
  severity: Severity
  metadata: Record<string, unknown>
}

const agentStatus = (lastHeartbeat: Date | null, kind: string | null) => agentLiveness(lastHeartbeat, kind)

/** Open alerts past their fix-time target, in the user's tenant (the platform superadmin: all). */
function overdueAlerts(db: ReturnType<typeof getDb>, user: { role: string; tenantId?: string | null }) {
  return db.select({
      // the resolution SLA: past the time to fix
      count: sql<number>`count(*) filter (where ${NOW_ISO} > ${dueAtExpr})`,
      // the response SLA: nobody has acted on it and its response target has passed
      noResponse: sql<number>`count(*) filter (where ${ackStatusExpr} = 'overdue')`,
    })
    .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(
      inJson(events.status, ['open', 'in_progress']),
      user.role === 'superadmin' ? undefined : eq(assets.tenantId, user.tenantId ?? '00000000-0000-0000-0000-000000000000'),
    ))
}

// ── GET / — aggregated notification feed ─────────────────────────
app.get('/', authMiddleware, requireAction('dashboard.view'), async (c) => {
  const user = c.get('user')
  const db = getDb(c.env)
  const items: Notification[] = []

  try {
    // 1. Recent advisories (last 20)
    const recentAdvisories = await db
      .select({
        advisoryId: advisories.advisoryId,
        summary: advisories.summary,
        status: advisories.status,
        createdAt: advisories.createdAt,
        resolvedAt: advisories.resolvedAt,
      })
      .from(advisories)
      .where(advisoryScope(db, user))
      .orderBy(descPg(advisories.createdAt))
      .limit(20)

    for (const a of recentAdvisories) {
      const summary = (a.summary ?? '').slice(0, 120) + ((a.summary?.length ?? 0) > 120 ? '...' : '')
      if (a.status === 'resolved' && a.resolvedAt) {
        items.push({
          id: `advisory-resolved-${a.advisoryId}`,
          type: 'advisory_resolved',
          title: '✅ Advisory Resolved',
          message: summary,
          timestamp: a.resolvedAt.toISOString(),
          severity: 'info',
          metadata: { advisory_id: a.advisoryId, status: a.status },
        })
      } else {
        items.push({
          id: `advisory-${a.advisoryId}`,
          type: 'advisory_generated',
          title: '🤖 AI Advisory Generated',
          message: summary,
          timestamp: a.createdAt!.toISOString(),
          severity: a.status === 'open' ? 'warning' : 'info',
          metadata: { advisory_id: a.advisoryId, status: a.status },
        })
      }
    }

    // 2. SLA breaches: open alerts past their resolution target, and those nobody has responded to in time
    //    (lib/alertRank.ts, the same rules as the Alerts page, SLA performance and the report)
    const [breachRow] = await overdueAlerts(db, user)

    const noResponse = breachRow?.noResponse ?? 0
    if (noResponse > 0) {
      items.push({
        id: 'sla-response-breach-current',
        type: 'sla_breach',
        title: '⚠️ Alerts with no response in time',
        message: `${noResponse} ${noResponse === 1 ? 'alert has' : 'alerts have'} had no response within the response SLA. Open Alerts › SLA performance to see them.`,
        timestamp: new Date().toISOString(),
        severity: 'critical',
        metadata: { breach_count: noResponse, sla: 'response' },
      })
    }
    const breachCount = breachRow?.count ?? 0
    if (breachCount > 0) {
      items.push({
        id: 'sla-breach-current',
        type: 'sla_breach',
        title: '⚠️ Alerts past their resolution SLA',
        message: `${breachCount} ${breachCount === 1 ? 'alert is' : 'alerts are'} past the resolution SLA. Filter Alerts by "SLA breached" to see them.`,
        timestamp: new Date().toISOString(),
        severity: 'critical',
        metadata: { breach_count: breachCount, sla: 'resolution' },
      })
    }

    // 3. Agent status alerts (tenant-scoped). Retired agents can never connect again,
    //    so they never raise an offline alert.
    const agentRows = user.role === 'superadmin'
      ? await db.select().from(agents).where(isNull(agents.retiredAt))
      : user.tenantId
        ? await db.select().from(agents).where(and(eq(agents.tenantId, user.tenantId), isNull(agents.retiredAt)))
        : []

    for (const a of agentRows) {
      const status = agentStatus(a.lastHeartbeat, a.kind)
      if (status === 'offline') {
        items.push({
          id: `agent-offline-${a.agentId}`,
          type: 'agent_offline',
          title: '📡 Agent Offline',
          message: `Agent "${a.name}" is offline.${a.lastHeartbeat ? ` Last seen: ${new Date(a.lastHeartbeat).toLocaleString()}` : ' Never connected.'}`,
          timestamp: a.lastHeartbeat?.toISOString() ?? a.createdAt!.toISOString(),
          severity: 'warning',
          metadata: { agent_id: a.agentId, agent_name: a.name },
        })
      } else if (status === 'degraded') {
        items.push({
          id: `agent-degraded-${a.agentId}`,
          type: 'agent_degraded',
          title: '⚡ Agent Degraded',
          message: `Agent "${a.name}" has not sent a heartbeat in the last ${livenessMinutes(a.kind).online} minutes.`,
          timestamp: a.lastHeartbeat?.toISOString() ?? a.createdAt!.toISOString(),
          severity: 'warning',
          metadata: { agent_id: a.agentId, agent_name: a.name },
        })
      }
    }

    items.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())

    return c.json({ items: items.slice(0, 50) })
  } catch (err) {
    console.error('notifications GET error:', err)
    return c.json({ detail: 'Failed to fetch notifications' }, 500)
  }
})

// ── GET /count — lightweight unread count for header polling ──────
app.get('/count', authMiddleware, requireAction('dashboard.view'), async (c) => {
  const db = getDb(c.env)
  const scope = advisoryScope(db, c.get('user'))
  try {
    const [recent, breach] = await Promise.all([
      db.select({ count: sql<number>`count(*)` })
        .from(advisories)
        .where(and(sql`${advisories.createdAt} > ${isoShift('-7 days')}`, scope)),
      overdueAlerts(db, c.get('user')),
    ])
    return c.json({
      recent_advisories: recent[0]?.count ?? 0,
      sla_breaches: breach[0]?.count ?? 0,
      sla_response_breaches: breach[0]?.noResponse ?? 0,
    })
  } catch (err) {
    console.error('notifications GET /count error:', err)
    return c.json({ detail: 'Failed to fetch count' }, 500)
  }
})

export default app
