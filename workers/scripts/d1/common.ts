// Shared helpers for the Neon -> D1 copy tools (scripts/d1/*.ts). Run from workers/ via npm scripts.
//
// Target guard: a tool reads the database only from workers/.env.<target>, and checkTarget refuses
// unless that file's DB_TARGET and host are the asked-for database (staging never production's host;
// production only with --confirm-production). Staging is also checked by its staging_marker table
// inside the snapshot. Every Neon session is REPEATABLE READ, READ ONLY.
import pg from 'pg'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { redactSql } from '../../src/db/d1copy/redact'
import { checkTarget, type CopyTarget } from '../../src/db/d1copy/target'
import { runWranglerWith, type SpawnLike } from '../../src/db/d1copy/runner'
import { parseD1Json } from '../../src/db/d1copy/wrangler'
import { isSwitched, switchedTableQuery } from '../../src/db/d1copy/catchupSafe'
import { loadEnvFile, productionHost } from '../db/lib.mjs'

export const WORKERS = process.cwd()
if (!existsSync(path.join(WORKERS, 'wrangler.toml'))) {
  console.error('Run the d1 tools from workers/ (npm run d1:...).')
  process.exit(2)
}
export const D1_DIR = path.join(WORKERS, 'scripts', 'd1')
/** The staging catalog: the D1 schema is generated from it, for both D1 databases. */
export const CATALOG_FILE = path.join(D1_DIR, 'catalog.staging.json')
export const catalogFile = (target: CopyTarget) => path.join(D1_DIR, `catalog.${target}.json`)
export const D1_CONFIG = path.join(D1_DIR, 'wrangler.d1.toml')

export const D1_NAMES = { staging: 'umeagleeye-staging', production: 'umeagleeye-prod' } as const

export function refuse(msg: string): never {
  console.error(`\n${msg.startsWith('REFUSED') ? msg : `REFUSED: ${msg}`}`)
  process.exit(2)
}

/**
 * Parses `<staging|production> [--confirm-production]` and runs every target check that can run
 * before connecting. Any other argument is refused, so nothing can re-point a tool.
 */
export function resolveTarget(argv: string[]): { target: CopyTarget; databaseUrl: string; d1Name: (typeof D1_NAMES)[CopyTarget] } {
  const [target, ...rest] = argv
  if (target !== 'staging' && target !== 'production') refuse('first argument must be staging or production.')
  const confirmProduction = rest.includes('--confirm-production')
  const unknown = rest.filter((a) => a !== '--confirm-production')
  if (unknown.length) refuse(`unknown argument ${unknown[0]}.`)
  // A developer shell may carry DATABASE_URL (the root .env is production); it is never used.
  delete process.env.DATABASE_URL
  delete process.env.DB_TARGET
  const vars = loadEnvFile(target) as Record<string, string>
  try {
    checkTarget({ target, host: new URL(vars.DATABASE_URL!).hostname, prodHost: productionHost(), dbTarget: vars.DB_TARGET, confirmProduction })
  } catch (e) {
    refuse((e as Error).message)
  }
  return { target, databaseUrl: vars.DATABASE_URL!, d1Name: D1_NAMES[target] }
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

// ── export folders (private temp, never in the repo) ──────────────

const exportPrefix = (target: CopyTarget) => `umeagleeye-d1-${target}-`

export function stamp(d = new Date()): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}${p(d.getHours())}${p(d.getMinutes())}`
}

/** A new, empty folder under the OS temp directory: umeagleeye-d1-<target>-<yyyymmddhhmm>-<random>. */
export function newExportDir(target: CopyTarget): string {
  return mkdtempSync(path.join(os.tmpdir(), `${exportPrefix(target)}${stamp()}-`))
}

/** The newest export folder of the target that has a manifest. */
export function latestExportDir(target: CopyTarget): string {
  const dirs = readdirSync(os.tmpdir())
    .filter((n) => n.startsWith(exportPrefix(target)) && existsSync(path.join(os.tmpdir(), n, 'manifest.json')))
    .sort()
  if (!dirs.length) refuse(`no ${target} export found under ${os.tmpdir()}. Run npm run d1:export -- ${target} first.`)
  return path.join(os.tmpdir(), dirs[dirs.length - 1]!)
}

export interface ManifestTable {
  name: string
  rows: number
  /** Rows over one statement's size, carried as INSERT + UPDATE pieces. */
  splitRows: number
  digest: string
  buckets: string[]
  files: string[]
}

export interface Manifest {
  target: string
  snapshotAt: string
  catalogTables: number
  tables: ManifestTable[]
  /** File names already applied to D1, in order. */
  loaded: string[]
  /** Set by verify.ts when every table passed. */
  verified?: boolean
}

export function readManifest(dir: string): Manifest {
  return JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8')) as Manifest
}

export function writeManifest(dir: string, m: Manifest): void {
  writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(m, null, 1) + '\n')
}

// ── wrangler ──────────────────────────────────────────────────────

/**
 * Runs `wrangler <args> --config scripts/d1/wrangler.d1.toml` without a shell and without wrangler's
 * own log files (they would hold --json row data). `out` is stdout and
 * stderr after redactSql; `raw` is the unredacted stdout, for parsing --json results only — it is
 * never printed or written anywhere.
 */
export function runWrangler(args: string[]): { ok: boolean; out: string; raw: string } {
  return runWranglerWith(spawnSync as unknown as SpawnLike, WORKERS, D1_CONFIG, args)
}

/** The error lines of redacted wrangler output, short enough to print. */
export function errorLines(out: string): string {
  const lines = out.split(/\r?\n/).filter((l) => /error|fail|✘/i.test(l)).slice(0, 10)
  return (lines.length ? lines : out.split(/\r?\n/).filter(Boolean).slice(-5)).map((l) => l.slice(0, 300)).join('\n')
}

/** Runs one read-only query on the remote D1 and returns its rows, or null on any failure. */
export function queryD1(d1Name: string, sql: string): Record<string, unknown>[] | null {
  const r = runWrangler(['d1', 'execute', d1Name, '--remote', '--json', '--command', sql])
  return r.ok ? parseD1Json(r.raw) : null
}

export function triggerCount(d1Name: string): number {
  const r = runWrangler(['d1', 'execute', d1Name, '--remote', '--json', '--command',
    `SELECT count(*) AS n FROM sqlite_schema WHERE type = 'trigger'`])
  const rows = r.ok ? parseD1Json(r.raw) : null
  if (!rows?.length) refuse(`trigger count query failed on ${d1Name}:\n${errorLines(r.out)}`)
  return Number(rows[0]!.n)
}

/** Refuses a D1 marked switched by the runbook's d1_switch_done table (or one that cannot be asked). */
export function assertNotSwitched(d1Name: string): void {
  if (isSwitched(queryD1(d1Name, switchedTableQuery))) {
    refuse('this D1 is marked switched (table d1_switch_done exists): a catch-up would delete live data. Refusing.')
  }
}
