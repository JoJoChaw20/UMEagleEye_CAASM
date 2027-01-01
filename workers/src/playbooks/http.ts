/**
 * playbooks/http.ts — request schemas and the run view the playbook routes (routes/playbooks.ts)
 * send to the browser. Pure, so it is unit-tested without the app.
 */
import { z } from 'zod'
import { runLabel } from './logic'

export const approveBodySchema = z.object({
  note: z.string().trim().max(500).optional(),
  password: z.string().max(256).optional(),
  code: z.string().max(64).optional(),
})

export const stepIndexParam = z.string().regex(/^\d{1,2}$/).transform(Number).pipe(z.number().int().min(0).max(20))

export const runsQuerySchema = z.object({
  advisory_id: z.string().uuid().optional(),
  limit: z.coerce.number().int().min(1).max(50).default(10),
})

interface StepIn {
  step_index: number; kind: string; name: string; status: string; output: unknown
  approval_by_name: string | null; approval_at: string | null; approval_note: string | null
  started_at: string | null; finished_at: string | null
  [k: string]: unknown
}

export interface RunIn {
  run_id: string; playbook_id: string; playbook_name: string; target_id: string
  status: string; outcome: string | null; error: string | null; current_step: number
  started_by_name: string | null; started_at: string; completed_at: string | null
  steps: StepIn[] | null
  [k: string]: unknown
}

/** What the timeline shows: no tenant id, no free-text context, no step snapshot, no job ids. */
export function toRunView(r: RunIn) {
  return {
    run_id: r.run_id,
    label: runLabel(r.run_id),
    playbook_id: r.playbook_id,
    playbook_name: r.playbook_name,
    advisory_id: r.target_id,
    status: r.status,
    outcome: r.outcome,
    error: r.error,
    current_step: r.current_step,
    steps_total: typeof r.steps_total === 'number' ? r.steps_total : null,
    started_by_name: r.started_by_name,
    // Plan A (playbooks/learn.ts): started by the learning sweep; when a problem it closed was found again
    auto_started: Number(r.auto_started ?? 0) === 1,
    resurfaced_at: typeof r.resurfaced_at === 'string' ? r.resurfaced_at : null,
    started_at: r.started_at,
    completed_at: r.completed_at,
    steps: (r.steps ?? []).map(s => ({
      index: s.step_index, kind: s.kind, name: s.name, status: s.status, output: s.output,
      approval_by_name: s.approval_by_name, approval_at: s.approval_at, approval_note: s.approval_note,
      started_at: s.started_at, finished_at: s.finished_at,
    })),
  }
}

export type RunView = ReturnType<typeof toRunView>
