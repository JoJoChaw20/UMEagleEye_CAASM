/**
 * services/postureAt.ts: the v2 posture score on past days (services/postureScore.ts postureHistory), and the score at
 * a period boundary, for the reports (services/reportData.ts, services/reportPortfolio.ts).
 */
import type { DB } from '../db/client'
import { postureHistory } from './postureScore'

const DAY = 86_400_000
const MYT_OFFSET_MS = 8 * 3_600_000

/** Daily v2 scores from `from` to now, oldest first. A day is the runtime's (UTC) day; a period boundary at 00:00 Malaysia
 *  time (16:00 UTC) takes the UTC day it falls in, so "the score at" an instant is the last day ending before it + 8 hours. */
export async function dailyScores(db: DB, tenantId: string | undefined, from: string, now: Date) {
  const days = Math.max(1, Math.ceil((now.getTime() - Date.parse(from)) / DAY) + 1)
  return (await postureHistory(db, tenantId, days, now)).map((h) => ({ at: h.at.toISOString(), score: h.parts.score }))
}

export function scoreAt(scores: Array<{ at: string; score: number }>, at: string): number | null {
  const limit = Date.parse(at) + MYT_OFFSET_MS
  const before = scores.filter((s) => Date.parse(s.at) < limit)
  return before.length ? before[before.length - 1]!.score : null
}
