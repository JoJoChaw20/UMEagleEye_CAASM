// The AgentHub Durable Object: answers routine agent check-ins without the database and writes their
// last-seen times in one batch (lib/agentHub.ts HubState; docs/plans/2026-11-23-quiet-database.md).
// One instance for the platform (services/agentHub.ts hubOf). State is in memory only: after a restart
// every agent's next check-in simply takes the slow path.
import { DurableObject } from 'cloudflare:workers'
import { sql } from 'drizzle-orm'
import type { Env } from '../types'
import { getDb } from '../db/client'
import { jsonChunks, jx, rawStatement } from '../db/d1Sql'
import { FLUSH_MS, HubState, type HubCheck, type HubRemember, type HubSelector } from '../lib/agentHub'

export class AgentHub extends DurableObject<Env> {
  private hub = new HubState()
  private alarmAt: number | null = null

  async check(agentId: string, keyHash: string, report: string, publicIp: string | null): Promise<HubCheck> {
    const res = this.hub.check(agentId, keyHash, report, publicIp, Date.now())
    if (res.hit) await this.armAlarm()
    return res
  }

  async remember(agentId: string, r: HubRemember): Promise<void> {
    this.hub.remember(agentId, r, Date.now())
  }

  async invalidate(sel: HubSelector): Promise<number> {
    return this.hub.invalidate(sel)
  }

  /** The tenant's threat-sightings event list for this agent, or null (routes/sightings.ts). */
  async eventsFor(agentId: string, keyHash: string): Promise<unknown> {
    return this.hub.eventsFor(agentId, keyHash, Date.now())
  }

  async rememberEvents(tenantId: string, body: unknown): Promise<void> {
    this.hub.rememberEvents(tenantId, body, Date.now())
  }

  /** Writes the unsaved last-seen times to the database; returns how many. On failure they stay unsaved. */
  async flush(): Promise<number> {
    const rows = this.hub.takeDirty()
    if (!rows.length) return 0
    try {
      const db = getDb(this.env)
      // One UPDATE ... FROM per 500 agents, each chunk of rows one JSON parameter; all chunks in one batch (D1 counts every
      // statement of a batch toward its 1000 queries, so 500 rows a statement, not a few per statement). Times are ISO text.
      const chunks = jsonChunks(rows.map((r) => ({ id: r.agentId, seen: new Date(r.lastSeen).toISOString() })))
      await db.batch(chunks.map((chunk) => rawStatement(db, sql`
        WITH v AS MATERIALIZED (SELECT ${jx('id')} AS id, ${jx('seen')} AS seen FROM json_each(${chunk}) j)
        UPDATE agents SET last_heartbeat = v.seen, status = 'online'
        FROM v
        WHERE agents.agent_id = v.id AND (agents.last_heartbeat IS NULL OR agents.last_heartbeat < v.seen)`)) as unknown as Parameters<typeof db.batch>[0])
    } catch (err) {
      this.hub.restore(rows)
      throw err
    }
    return rows.length
  }

  async alarm(): Promise<void> {
    this.alarmAt = null
    try {
      await this.flush()
    } catch (err) {
      console.error('agent hub: writing last-seen times failed (kept for the next try):', err)
    }
    if (this.hub.hasDirty()) await this.armAlarm()
  }

  private async armAlarm(): Promise<void> {
    if (this.alarmAt !== null) return
    const existing = await this.ctx.storage.getAlarm()
    if (existing !== null) {
      this.alarmAt = existing
      return
    }
    const at = Date.now() + FLUSH_MS
    await this.ctx.storage.setAlarm(at)
    this.alarmAt = at
  }
}
