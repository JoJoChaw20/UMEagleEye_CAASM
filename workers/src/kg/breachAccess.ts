/**
 * kg/breachAccess.ts — the PDPA breach register in the graph. Breach nodes are for users who have analyst
 * access and hold breach.view (stricter than routes/breaches.ts, which needs breach.view only); accessSql
 * hides them from everyone else, and a count of them is refused rather than answered with 0.
 */
import type { Access } from './access'

export const BREACH_TYPE = 'breach'

/** "Breach", " BREACH " and "breaches" all name the breach type: trimmed, lowercased, a plural "s"/"es" dropped. */
function isBreachType(type: string): boolean {
  return type.trim().toLowerCase().replace(/e?s$/, '') === BREACH_TYPE
}

/**
 * `breach` for any spelling of the breach type, so an authorised count of "Breaches" counts the breach nodes
 * rather than a type no node has (a wrong 0). Every other type is returned as given.
 */
export function countTypeOf(type: string): string {
  return isBreachType(type) ? BREACH_TYPE : type
}

/**
 * The refusal for a count of breach nodes by a user without breach access (analyst access and breach.view);
 * null otherwise. It says nothing about whether any breaches exist.
 */
export function breachCountRefusal(type: string, access: Access): string | null {
  if (isBreachType(type) && !access.breach) {
    return 'This user cannot see the breach register here: breach records need analyst access and breach.view. Breaches cannot be counted.'
  }
  return null
}
