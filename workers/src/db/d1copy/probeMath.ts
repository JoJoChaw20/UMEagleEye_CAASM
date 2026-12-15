// The arithmetic of `npm run d1:probe` (scripts/d1/probe.ts): list overlap, access leaks and the proposed gates. Pure.
// Gate failures hold counts, thresholds and fixture ids only: never a key, a title or a value from either database.

/**
 * Share of the first k keys the two ranked lists have in common, over the larger of the two sets. Two empty lists agree (1):
 * that is the plain answer for one pair, but a caller averaging many pairs must count both-empty pairs apart and leave them
 * out of the mean (the probe does), or a search that finds nothing on both sides would raise the mean.
 */
export function overlapAt(neon: string[], d1: string[], k: number): number {
  const a = new Set(neon.slice(0, k))
  const b = new Set(d1.slice(0, k))
  const size = Math.max(a.size, b.size)
  if (size === 0) return 1
  let shared = 0
  for (const key of a) if (b.has(key)) shared++
  return shared / size
}

/** How many of the returned keys the caller may not see (a key returned twice counts twice). */
export function leaks(keys: string[], allowed: (key: string) => boolean): number {
  return keys.filter(k => !allowed(k)).length
}

export interface ProbeReport {
  /** Keys D1 returned that the Neon access rules refuse. */
  leaks: number
  /** From `d1:kgparity`; null when that tool was not run (it has its own PASS/FAIL, and the probe cannot know it). */
  parity: { differing: number; accepted: number } | null
  semantic: { selfHit: { hit: number; total: number }; overlap40: number[] }
  keyword: { overlap40: number[] }
  fused: { overlap12: number[]; fixture: Array<{ id: string; overlap12: number; explanation?: string }> }
  /** Probes planned and skipped (statement over the command cap) per scope and metric. Absent: no coverage check. */
  coverage?: Array<{ scope: string; metric: 'keyword' | 'semantic'; planned: number; skipped: number }>
  /** Access or leak re-checks that were skipped (too long to send). Any is a failure: that probe's access rule was not measured. */
  recheckSkipped?: number
}

/** The proposed gates (the owner confirms them). */
/** Largest share of planned probes that may be skipped as too long, per scope and metric. */
export const MAX_SKIPPED_SHARE = 0.1

export const GATES = { semanticOverlap: 0.95, keywordOverlap: 0.8, fusedOverlap: 0.8, fixtureFloor: 0.5 } as const

const mean = (xs: number[]): number => xs.reduce((s, x) => s + x, 0) / xs.length
const f2 = (n: number): string => n.toFixed(2)

/** `parity` says whether the kg-parity gate was part of this verdict: a pass with 'not evaluated' is a pass of the retrieval gates only. */
export function gate(r: ProbeReport): { pass: boolean; failures: string[]; parity: 'evaluated' | 'not evaluated' } {
  const failures: string[] = []
  if (r.leaks > 0) failures.push(`${r.leaks} leak(s): D1 returned keys the access rules refuse (hard gate, must be 0)`)
  if (r.parity && r.parity.differing - r.parity.accepted > 0) {
    failures.push(`kg-parity: ${r.parity.differing - r.parity.accepted} differing node(s) not accepted in the ledger`)
  }
  if ((r.recheckSkipped ?? 0) > 0) failures.push(`${r.recheckSkipped} access re-check(s) skipped as too long: a skipped re-check is an unmeasured leak path (must be 0)`)
  for (const c of r.coverage ?? []) {
    if (c.planned === 0) continue
    if (c.skipped >= c.planned) failures.push(`${c.metric} probes (${c.scope}): all ${c.planned} skipped as too long`)
    else if (c.skipped / c.planned > MAX_SKIPPED_SHARE) failures.push(`${c.metric} probes (${c.scope}): ${c.skipped}/${c.planned} skipped as too long, above ${MAX_SKIPPED_SHARE * 100}%`)
  }
  const { hit, total } = r.semantic.selfHit
  if (total === 0) failures.push('semantic self-hit: no probes ran')
  else if (hit !== total) failures.push(`semantic self-hit at rank 1 is ${hit}/${total}, must be all`)
  const checks: Array<[string, number[], number]> = [
    ['semantic overlap@40', r.semantic.overlap40, GATES.semanticOverlap],
    ['keyword overlap@40', r.keyword.overlap40, GATES.keywordOverlap],
    ['fused overlap@12', r.fused.overlap12, GATES.fusedOverlap],
  ]
  for (const [name, xs, min] of checks) {
    if (xs.length === 0) failures.push(`${name}: no probes ran`)
    else if (mean(xs) < min) failures.push(`${name} mean ${f2(mean(xs))} is below ${f2(min)}`)
  }
  for (const q of r.fused.fixture) {
    if (q.overlap12 < GATES.fixtureFloor && !q.explanation) {
      failures.push(`fixture question ${q.id}: fused overlap@12 ${f2(q.overlap12)} is below ${GATES.fixtureFloor} and has no written explanation`)
    }
  }
  return { pass: failures.length === 0, failures, parity: r.parity ? 'evaluated' : 'not evaluated' }
}
