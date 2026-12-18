/**
 * fixPlan.ts - PURE. Turns stored advisory content into a fix plan for an MCP client: each catalog
 * step gets its fixed command for the device OS, or becomes an external step with the reason.
 * No step the model wrote is ever turned into a command.
 */
import type { AdvisoryContent } from './advisoryContent'
import { REMEDIATION_ACTIONS } from './remediationCatalog'
import { commandForAction, type Os } from './remediationCommands'

export interface FixPlanStep {
  id: string; text: string; kind: 'auto' | 'manual' | 'external'; risk: 'low' | 'medium' | 'high'; needs_reboot: boolean
  action_key: string | null; params: Record<string, string | number> | null; command: string[] | null; rollback: string | null; reason: string | null
}
export interface FixPlan { advisory_summary: string; steps: FixPlanStep[]; verify: string | null; catalog_version: 1 }

export function buildFixPlan(content: AdvisoryContent, os: Os): FixPlan {
  const list = Array.isArray(content.steps) ? content.steps : []
  const steps = list.map((s): FixPlanStep => {
    const def = s.action && Object.hasOwn(REMEDIATION_ACTIONS, s.action.key) ? REMEDIATION_ACTIONS[s.action.key] : null
    const base: FixPlanStep = {
      id: s.id, text: s.text, kind: s.kind, risk: s.risk, needs_reboot: !!(s.needs_reboot || def?.needsReboot),
      action_key: s.action?.key ?? null, params: s.action?.params ?? null, command: null, rollback: null, reason: s.reason ?? null,
    }
    // only a step the mapper marked auto may carry a command; manual and external steps never do
    if (s.kind !== 'auto' || !s.action) return base
    const r = commandForAction(s.action.key, s.action.params, os)
    if ('refused' in r) return { ...base, kind: 'external', reason: r.refused }
    return { ...base, command: r.run, rollback: r.rollback }
  })
  return { advisory_summary: content.summary, steps, verify: content.verify ?? null, catalog_version: 1 }
}
