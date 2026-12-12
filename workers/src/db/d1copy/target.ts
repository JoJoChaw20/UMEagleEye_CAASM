// Which Neon database a copy tool may read. Pure, so the refusals are unit-tested; scripts/d1/common.ts
// feeds it the env file's values before any connection is made.

export type CopyTarget = 'staging' | 'production'

export const STAGING_HOST = 'ep-red-flower-apslpk3f'
export const PRODUCTION_HOST = 'ep-orange-tree-apsuadoy'

export interface TargetCheck {
  target: CopyTarget
  /** Host from the target's env file. */
  host: string
  /** Host from .env.production, or null when that file is absent. */
  prodHost: string | null
  /** DB_TARGET from the target's env file. */
  dbTarget: string | undefined
  confirmProduction: boolean
}

/** Throws `REFUSED: ...` unless the env file really points at the asked-for database. */
export function checkTarget(c: TargetCheck): void {
  const refuse = (why: string): never => { throw new Error(`REFUSED: ${why}`) }
  if (c.dbTarget !== c.target) refuse(`the env file has DB_TARGET="${c.dbTarget ?? ''}", not "${c.target}".`)
  if (c.target === 'staging') {
    if (!c.prodHost) refuse('.env.production not found, so the staging host cannot be checked against production.')
    if (c.host === c.prodHost || c.host.includes(PRODUCTION_HOST)) refuse('.env.staging points at the PRODUCTION database host.')
    if (!c.host.includes(STAGING_HOST)) refuse(`.env.staging is not the staging branch (${STAGING_HOST}).`)
    return
  }
  if (!c.confirmProduction) refuse('a production run needs --confirm-production and the owner\'s OK.')
  if (!c.host.includes(PRODUCTION_HOST)) refuse(`.env.production is not the production database (${PRODUCTION_HOST}).`)
}

/** A load must run with no triggers on the target, or the copied rows would fire them (kg_outbox, overrides). */
export function assertNoTriggers(n: number, db: string): void {
  if (n > 0) throw new Error(`REFUSED: ${db} has ${n} triggers; run predrop.sql first (a load must not fire them)`)
}
