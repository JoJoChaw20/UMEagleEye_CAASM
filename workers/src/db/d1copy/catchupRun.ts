// Round orchestration for the Neon -> D1 catch-up copy: plan every table from one Neon snapshot and the
// D1 read-back, render only the differing blocks, apply upserts (parents first) then deletes (children
// first), and repeat until a round changes few rows. Pure: Neon, D1 and wrangler arrive through `deps`.
// Output is table names, counts, block numbers and PASS/FAIL. Never a row, a key, or wrangler output.
import { loadOrder, type Catalog, type CatalogTable } from './catalog'
import { BLOCK_ROWS, planTable, sortRows, type KeyedRow, type TablePlan } from './catchupBlocks'
import { deleteFile, overLimit, replaceFile, upsertFile, type NeonRow } from './catchupSql'
import { failureClass } from './catchupSafe'
import { pkLiteral, rowHash, rowLiteral } from './rows'

/** Tables the app writes while the copy runs; their changes are counted apart and never block convergence. */
export const VOLATILE_TABLES: string[] = ['agents', 'kg_outbox']
export const DEFAULT_THRESHOLD = 100
export const DEFAULT_MAX_ROUNDS = 8
const SAME_BLOCK_ROUNDS = 3

type Row = Record<string, string | null>

export interface Snapshot {
  scan(t: CatalogTable, onRow: (row: Row) => void): Promise<void>
  close(): Promise<void>
}

export interface CatchupDeps {
  snapshot(): Promise<Snapshot>
  readD1(t: CatalogTable): Promise<KeyedRow[]>
  applyFile(name: string, sql: string): { ok: boolean; out: string }
  log(line: string): void
  /** Copy mode: called just before a round writes to D1; throws to abort the round with nothing written. */
  guard?(): void
  /** Check mode: the D1 trigger count. */
  triggers?(): number
}

export interface CatchupOptions { mode: 'copy' | 'check'; threshold: number; maxRounds: number; allowVolatile: boolean; expectTriggers?: number }

export interface RoundResult {
  plans: TablePlan[]
  leftOut: Record<string, number>
  upserted: number
  deleted: number
  volatile: number
  /** block 0 is the table's delete file */
  failed: { table: string; block: number; reason?: string }[]
}

interface Op { name: string; table: string; block: number; sql: string }

export async function runRound(catalog: Catalog, deps: CatchupDeps, opts: CatchupOptions): Promise<RoundResult> {
  for (const t of catalog.tables) {
    if (t.foreignKeys.some((f) => f.refTable === t.name)) throw new Error(`REFUSED: ${t.name} has a self-referencing foreign key`)
  }
  const byName = new Map(catalog.tables.map((t) => [t.name, t]))
  const order = loadOrder(catalog)
  const copy = opts.mode === 'copy'
  const plans: TablePlan[] = []
  const leftOut: Record<string, number> = {}
  const failed: { table: string; block: number; reason?: string }[] = []
  const upserts: Op[] = []
  const deletes: Op[] = []

  const snap = await deps.snapshot()
  let open = true
  try {
    for (const [i, name] of order.entries()) {
      const t = byName.get(name)!
      const hasPk = t.primaryKey.length > 0
      const neon: KeyedRow[] = []
      let skipped = 0
      // Over-2MB rows are left out of BOTH sides: an older smaller D1 twin must not look like a delete
      // (it would cascade to children Neon still has). A no-pk table's twin is replaced with the table
      // (production has none).
      const bigPks = new Set<string>()
      await snap.scan(t, (row) => {
        if (overLimit(t, row)) { skipped++; if (hasPk) bigPks.add(pkLiteral(t, row)); return }
        neon.push({ pk: pkLiteral(t, row), hash: rowHash(rowLiteral(t, row)) })
      })
      if (skipped) leftOut[name] = skipped
      const d1 = bigPks.size ? (await deps.readD1(t)).filter((r) => !bigPks.has(r.pk)) : await deps.readD1(t)
      // A table without a pk is one block, so equal duplicate rows can never straddle a block edge.
      const size = hasPk ? BLOCK_ROWS : Math.max(neon.length, 1)
      const plan = planTable(name, neon, d1, size)
      plans.push(plan)
      if (!copy || !plan.differing.length) continue

      const ord = String(i + 1).padStart(3, '0')
      if (!hasPk) {
        const rows: NeonRow[] = []
        await snap.scan(t, (row) => { if (!overLimit(t, row)) rows.push({ row, lit: rowLiteral(t, row), pk: pkLiteral(t, row) }) })
        render(upserts, failed, { name: `up-${ord}-${name}-b1.sql`, table: name, block: 1 }, () => replaceFile(t, rows))
        continue
      }
      if (plan.upserts) {
        const blockOf = new Map<string, number>()
        sortRows(neon).forEach((r, k) => blockOf.set(r.pk, Math.floor(k / size) + 1))
        const perBlock = new Map<number, NeonRow[]>()
        await snap.scan(t, (row) => {
          if (overLimit(t, row)) return
          const pk = pkLiteral(t, row)
          if (!plan.upsertPks.has(pk)) return
          const b = blockOf.get(pk)!
          const list = perBlock.get(b) ?? perBlock.set(b, []).get(b)!
          list.push({ row, lit: rowLiteral(t, row), pk })
        })
        for (const b of [...perBlock.keys()].sort((x, y) => x - y)) {
          render(upserts, failed, { name: `up-${ord}-${name}-b${b}.sql`, table: name, block: b }, () => upsertFile(t, perBlock.get(b)!))
        }
      }
      if (plan.deleteCount) {
        render(deletes, failed, { name: `del-${ord}-${name}.sql`, table: name, block: 0 }, () => deleteFile(t, plan.deletes))
      }
    }
    open = false
    await snap.close()
  } finally {
    if (open) await snap.close().catch(() => {})
  }

  if (copy && (upserts.length || deletes.length)) deps.guard?.()
  // Phase 1: upserts, parents first. Phase 2: deletes, children first. A failed file never stops the rest.
  for (const op of [...upserts, ...deletes.reverse()]) {
    if (op.sql === '') continue
    let ok = false
    let reason: string | undefined
    try {
      const r = deps.applyFile(op.name, op.sql)
      ok = r.ok
      if (!ok) reason = failureClass(r.out)
    } catch { ok = false }
    if (!ok) {
      failed.push({ table: op.table, block: op.block, ...(reason ? { reason } : {}) })
      deps.log(`failed block ${op.block} of ${op.table}${reason ? `: ${reason}` : ''}`)
    }
  }

  const sum = (f: (p: TablePlan) => number, only?: (p: TablePlan) => boolean) =>
    plans.filter(only ?? (() => true)).reduce((n, p) => n + f(p), 0)
  return {
    plans, leftOut,
    upserted: sum((p) => p.upserts),
    deleted: sum((p) => p.deleteCount),
    volatile: sum((p) => p.upserts + p.deleteCount, (p) => VOLATILE_TABLES.includes(p.table)),
    failed,
  }
}

/** Renders one file into `into`; a render error (oversize row, bad key) fails that block, with no text kept. */
function render(
  into: Op[], failed: { table: string; block: number; reason?: string }[],
  meta: { name: string; table: string; block: number }, make: () => string,
): void {
  try {
    const sql = make()
    if (sql !== '') into.push({ ...meta, sql })
  } catch {
    failed.push({ table: meta.table, block: meta.block })
  }
}

export function checkReport(
  plans: TablePlan[], opts: CatchupOptions, log: (line: string) => void, leftOut: Record<string, number> = {},
): boolean {
  let failing = 0
  for (const p of plans) {
    if (!p.differing.length) {
      log(`${p.table} ${p.neonRows} PASS`)
    } else {
      const volatile = opts.allowVolatile && VOLATILE_TABLES.includes(p.table)
      if (!volatile) failing++
      log(`${p.table} ${p.neonRows}(neon) ${p.d1Rows}(d1) ${volatile ? 'VOLATILE' : 'FAIL'} blocks [${p.differing.join(',')}]`)
    }
    if (leftOut[p.table]) log(`${p.table} left out: ${leftOut[p.table]} rows over 2 MB`)
  }
  log(failing ? `${failing} OF ${plans.length} TABLES FAIL` : `ALL ${plans.length} TABLES PASS`)
  return failing === 0
}

export async function runCatchup(catalog: Catalog, deps: CatchupDeps, opts: CatchupOptions): Promise<number> {
  if (opts.mode === 'check') {
    const r = await runRound(catalog, deps, opts)
    const ok = checkReport(r.plans, opts, deps.log, r.leftOut)
    if (!deps.triggers) return ok ? 0 : 1
    const n = deps.triggers()
    deps.log(`triggers: ${n}`)
    if (opts.expectTriggers !== undefined && opts.expectTriggers !== n) {
      deps.log(`FAIL: expected ${opts.expectTriggers} triggers, found ${n}`)
      return 1
    }
    return ok ? 0 : 1
  }
  const streak = new Map<string, number>()
  for (let n = 1; n <= opts.maxRounds; n++) {
    const r = await runRound(catalog, deps, opts)
    deps.log(`round ${n}: ${r.upserted} upserted, ${r.deleted} deleted, ${r.volatile} volatile, ${r.failed.length} failed blocks`)
    for (const t of Object.keys(r.leftOut)) deps.log(`${t} left out: ${r.leftOut[t]} rows over 2 MB`)
    // Block numbers are positions in Neon's sorted rows and can shift between rounds; fine for the stop rule.
    const now = new Set(r.failed.map((f) => `${f.table}\t${f.block}`))
    for (const k of [...streak.keys()]) if (!now.has(k)) streak.delete(k)
    for (const k of now) streak.set(k, (streak.get(k) ?? 0) + 1)
    const stuck = [...streak].find(([, c]) => c >= SAME_BLOCK_ROUNDS)
    if (stuck) {
      const [table, block] = stuck[0].split('\t')
      deps.log(`stopped: ${table} block ${block} failed in ${SAME_BLOCK_ROUNDS} rounds in a row`)
      deps.log('hint: a block that fails every round may reference a row over 2 MB that is left out; see the left out lines')
      return 1
    }
    // A failed block in a volatile table still blocks convergence and counts toward the three-in-a-row stop.
    if (r.upserted + r.deleted - r.volatile < opts.threshold && !r.failed.length) {
      deps.log(`converged after ${n} rounds. Next: npm run d1:postload -- <target>, then d1:vectorize --sync and --verify.`)
      return 0
    }
  }
  deps.log(`stopped: not converged after ${opts.maxRounds} rounds`)
  return 1
}

function intFlag(arg: string, name: string, lo: number, hi: number): number {
  const v = arg.slice(name.length + 3)
  if (!/^\d+$/.test(v) || Number(v) < lo || Number(v) > hi) throw new Error(`--${name} must be an integer from ${lo} to ${hi}`)
  return Number(v)
}

export function parseCatchupArgs(argv: string[]): { rest: string[]; opts: CatchupOptions } {
  const opts: CatchupOptions = { mode: 'copy', threshold: DEFAULT_THRESHOLD, maxRounds: DEFAULT_MAX_ROUNDS, allowVolatile: false }
  const rest: string[] = []
  for (const a of argv) {
    if (a === '--check') opts.mode = 'check'
    else if (a === '--allow-volatile') opts.allowVolatile = true
    else if (a.startsWith('--expect-triggers=')) opts.expectTriggers = intFlag(a, 'expect-triggers', 0, 1000)
    else if (a.startsWith('--threshold=')) opts.threshold = intFlag(a, 'threshold', 1, 1000)
    else if (a.startsWith('--max-rounds=')) opts.maxRounds = intFlag(a, 'max-rounds', 1, 50)
    else rest.push(a)
  }
  return { rest, opts }
}
