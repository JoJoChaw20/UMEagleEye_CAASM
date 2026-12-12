// Shared helpers for the Neon -> D1 copy tools (scripts/d1/*.ts). Run from workers/ via npm scripts.
//
// Target guard: the staging tools read the database only from workers/.env.staging, refuse unless
// DB_TARGET=staging and the host is the staging branch (never production's), and check the
// staging_marker table inside the read-only snapshot. Every Neon session is READ ONLY.
import pg from 'pg'
import { existsSync } from 'node:fs'
import path from 'node:path'
import { loadEnvFile, productionHost } from '../db/lib.mjs'

export const STAGING_HOST = 'ep-red-flower-apslpk3f'
export const PRODUCTION_HOST = 'ep-orange-tree-apsuadoy'

export const WORKERS = process.cwd()
if (!existsSync(path.join(WORKERS, 'wrangler.toml'))) {
  console.error('Run the d1 tools from workers/ (npm run d1:...).')
  process.exit(2)
}
export const D1_DIR = path.join(WORKERS, 'scripts', 'd1')
export const CATALOG_FILE = path.join(D1_DIR, 'catalog.staging.json')

export function refuse(msg: string): never {
  console.error(`\nREFUSED: ${msg}`)
  process.exit(2)
}

/** The staging database URL, after every target check that can run before connecting. */
export function stagingDatabaseUrl(): string {
  // A developer shell may carry DATABASE_URL (the root .env is production); it is never used.
  delete process.env.DATABASE_URL
  delete process.env.DB_TARGET
  const vars = loadEnvFile('staging') as Record<string, string>
  const host = new URL(vars.DATABASE_URL!).hostname
  const prod = productionHost()
  if (!prod) refuse('.env.production not found, so the staging host cannot be checked against production.')
  if (host === prod || host.includes(PRODUCTION_HOST)) refuse('workers/.env.staging points at the PRODUCTION database host.')
  if (!host.includes(STAGING_HOST)) refuse(`workers/.env.staging host is not the staging branch (${STAGING_HOST}).`)
  return vars.DATABASE_URL!
}

/** Opens a REPEATABLE READ, READ ONLY transaction. TLS certificates are verified. */
export async function openSnapshot(databaseUrl: string): Promise<pg.Client> {
  const u = new URL(databaseUrl)
  u.searchParams.delete('sslmode')
  u.searchParams.delete('channel_binding')
  const client = new pg.Client({ connectionString: u.toString(), ssl: { rejectUnauthorized: true } })
  await client.connect()
  await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY')
  return client
}

/** The staging branch carries a marker table; checked inside the snapshot. */
export async function assertStagingMarker(client: pg.Client): Promise<void> {
  const { rows: [reg] } = await client.query(`select to_regclass('public.staging_marker') as marker`)
  if (!reg?.marker) refuse('no staging_marker table on this database.')
  const { rows: [m] } = await client.query(`select value from public.staging_marker limit 1`)
  if (m?.value !== 'staging') refuse('staging_marker does not hold "staging".')
}
