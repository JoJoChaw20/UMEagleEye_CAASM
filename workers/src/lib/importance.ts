// Importance: the on-screen name of criticality (plan Part 4.2). The 1-10 score stays in every formula,
// the API and the reports' wording "criticality"; people see a level. ONE set of bands, the ones the
// alert, advisory and RMiT rules already use ("critical asset" = 8 or more). The frontend has the same
// table (frontend/src/utils/importance.js). Tested in criticalityV3.test.ts.

export const IMPORTANCE_LEVELS = ['low', 'medium', 'high', 'critical'] as const
export type ImportanceLevel = typeof IMPORTANCE_LEVELS[number]

/** Critical 8-10, High 6-7, Medium 4-5, Low 1-3. */
export function importanceLevel(score: number | null | undefined): ImportanceLevel {
  const s = Number(score ?? 0)
  return s >= 8 ? 'critical' : s >= 6 ? 'high' : s >= 4 ? 'medium' : 'low'
}

/** The score a level set by hand stands for (the middle of its band, Critical a firm 9). */
export const LEVEL_SCORE: Record<ImportanceLevel, number> = { low: 2, medium: 5, high: 7, critical: 9 }

export const LEVEL_LABEL: Record<ImportanceLevel, string> = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' }
export const isImportanceLevel = (v: unknown): v is ImportanceLevel => typeof v === 'string' && (IMPORTANCE_LEVELS as readonly string[]).includes(v)
