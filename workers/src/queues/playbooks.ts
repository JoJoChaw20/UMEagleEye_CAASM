/**
 * queues/playbooks.ts — the consumer of the playbook queue (playbook-queue-staging): one step of
 * one run per message, each in its own invocation (max_batch_size = 1), so a step never shares the
 * Free plan's subrequest budget with advisory, report or drift jobs.
 *
 * A malformed message is dropped (acked) instead of retried. A step that throws is retried by the
 * queue; runStep gives the step back first and fails it on the third delivery.
 */
import { eq } from 'drizzle-orm'
import { z } from 'zod'
import type { Env } from '../types'
import { getDb } from '../db/client'
import { playbookRunsD1 } from '../db/schema.d1'
import { signalKgSyncSafe } from '../kg/sync'
import { runStep } from '../playbooks/engine'
import type { PlaybookStepMessage } from '../playbooks/types'

export function isPlaybookQueue(name: string): boolean {
  return /^playbook-queue(-staging)?$/.test(name)
}

const stepMessage = z.object({
  type: z.literal('playbook_step'),
  runId: z.string().uuid(),
  stepIndex: z.number().int().min(0).max(20),
}).strict()

export function parseStepMessage(body: unknown): PlaybookStepMessage | null {
  const r = stepMessage.safeParse(body)
  return r.success ? r.data : null
}

export async function handlePlaybookBatch(batch: MessageBatch<unknown>, env: Env): Promise<void> {
  const db = getDb(env)
  for (const m of batch.messages) {
    const msg = parseStepMessage(m.body)
    if (!msg) { console.warn('[playbook] dropped malformed message'); m.ack(); continue }
    if (!env.PLAYBOOK_QUEUE) { console.warn('[playbook] no PLAYBOOK_QUEUE binding; message dropped'); m.ack(); continue }
    try {
      const ran = await runStep(db, env.PLAYBOOK_QUEUE, msg, { deliveryAttempt: m.attempts })
      if (ran === 'ran') {
        // A run that closed advisories changed what the knowledge graph shows.
        const [r] = await db.select({ outcome: playbookRunsD1.outcome }).from(playbookRunsD1).where(eq(playbookRunsD1.run_id, msg.runId))
        if (r?.outcome === 'closed') await signalKgSyncSafe(env)
      }
      m.ack()
    } catch (err) {
      console.error('[playbook] step failed, will retry:', err instanceof Error ? err.message : String(err))
      m.retry()
    }
  }
}
