/**
 * playbooks/types.ts — the shapes shared by the playbook definitions, the run engine and the API.
 *
 * A playbook is a fixed, ordered list of steps run against one target (an alert, or an advisory
 * resolved to its alert). Each step runs from one queue message; its handler returns a
 * StepOutcome and transition() (logic.ts) turns that into the next state of the run.
 */

export type TargetType = 'alert' | 'advisory'

export type StepKind = 'recheck' | 'wait_for_scan' | 'check_still_detected' | 'approval' | 'close_advisory'

export interface StepDef {
  kind: StepKind
  name: string
  purpose: string
}

export interface PlaybookDef {
  id: string
  name: string
  description: string
  targetTypes: TargetType[]
  whenToRun: string[]
  steps: StepDef[]
}

export type RunStatus = 'running' | 'waiting_approval' | 'completed' | 'failed' | 'rejected' | 'cancelled'
export type RunOutcome = 'closed' | 'still_detected' | 'nothing_to_close'
export type StepStatus =
  | 'pending' | 'running' | 'waiting' | 'awaiting_approval'
  | 'done' | 'failed' | 'approved' | 'rejected' | 'skipped'

export type Output = Record<string, unknown>

export type StepOutcome =
  | { kind: 'done'; output: Output }
  | { kind: 'wait'; delaySeconds: number; output: Output }
  | { kind: 'gate'; output: Output }
  | { kind: 'end'; outcome: RunOutcome; output: Output }
  | { kind: 'fail'; reason: string; output: Output }

export interface Transition {
  step: { status: StepStatus; finished: boolean }
  run: { status: RunStatus; currentStep: number; outcome: RunOutcome | null; error: string | null; finished: boolean }
  enqueue: { stepIndex: number; delaySeconds: number } | null
}

export interface PlaybookStepMessage {
  type: 'playbook_step'
  runId: string
  stepIndex: number
}
