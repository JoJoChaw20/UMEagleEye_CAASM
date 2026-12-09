/**
 * kg/breachAccess.ts — the PDPA breach register in the graph. Breach nodes are for users who hold
 * breach.view (the rule of routes/breaches.ts); accessSql hides them from everyone else, and a count
 * of them is refused rather than answered with 0.
 */
import type { Access } from './access'

export const BREACH_TYPE = 'breach'

/** The refusal for a count of breach nodes by a user without breach.view; null otherwise. */
export function breachCountRefusal(type: string, access: Access): string | null {
  if (type === BREACH_TYPE && !access.breach) return 'This user\'s role cannot see the breach register, so breaches cannot be counted.'
  return null
}
