// Importance: the on-screen name of criticality (backend workers/src/lib/importance.ts, the same bands).
// People see a level; the 1-10 score stays in the API and every formula. Critical 8-10, High 6-7,
// Medium 4-5, Low 1-3 (the "critical asset" of the alert, advisory and RMiT rules is 8 or more).
export const IMPORTANCE = {
  critical: { label: 'Critical', ms: 'Kritikal', cls: 'bg-red-500/20 text-red-400 border-red-500/30' },
  high:     { label: 'High',     ms: 'Tinggi',   cls: 'bg-orange-500/20 text-orange-400 border-orange-500/30' },
  medium:   { label: 'Medium',   ms: 'Sederhana', cls: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30' },
  low:      { label: 'Low',      ms: 'Rendah',   cls: 'bg-green-500/20 text-green-400 border-green-500/30' },
}

export function importanceLevel(score) {
  const s = Number(score ?? 0)
  return s >= 8 ? 'critical' : s >= 6 ? 'high' : s >= 4 ? 'medium' : 'low'
}

/** "Critical", "High"… for a score */
export const importanceLabel = (score) => IMPORTANCE[importanceLevel(score)].label

/** In a sentence: "of critical importance", "of high importance" */
export const importancePhrase = (score) => `of ${importanceLabel(score).toLowerCase()} importance`
