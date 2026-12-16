// Creates the triggers and the FTS5 keyword index on a loaded and verified D1 copy (post-load SQL),
// or drops them before a load. The SQL files are generated from the target's catalog and committed:
//   scripts/d1/postload.sql, predrop.sql                         staging (catalog.staging.json)
//   scripts/d1/postload.production.sql, predrop.production.sql   production (catalog.production.json)
//   npm run d1:postload -- --write-sql                           regenerate the four files (no DB access)
//   npm run d1:postload -- staging [--drop]                      apply postload (or predrop) to remote D1
//   npm run d1:postload -- production --confirm-production [--drop]
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import type { Catalog } from '../../src/db/d1copy/catalog'
import { postloadSql, postloadTriggerNames, preloadDropSql } from '../../src/db/d1copy/postload'
import { parseD1Json } from '../../src/db/d1copy/wrangler'
import { D1_DIR, catalogFile, assertNotSwitched, errorLines, refuse, resolveTarget, runWrangler } from './common'

type Target = 'staging' | 'production'
const suffix = (t: Target) => (t === 'staging' ? '' : `.${t}`)
const postloadFile = (t: Target) => path.join(D1_DIR, `postload${suffix(t)}.sql`)
const predropFile = (t: Target) => path.join(D1_DIR, `predrop${suffix(t)}.sql`)
const readCatalog = (t: Target) => JSON.parse(readFileSync(catalogFile(t), 'utf8')) as Catalog

function count(d1Name: string, sql: string): number {
  const r = runWrangler(['d1', 'execute', d1Name, '--remote', '--json', '--command', sql])
  const rows = r.ok ? parseD1Json(r.raw) : null
  if (!rows?.length) refuse(`query failed on ${d1Name}:\n${errorLines(r.out)}`)
  return Number(rows[0]!.n)
}

function main() {
  const args = process.argv.slice(2)
  if (args.includes('--write-sql')) {
    for (const t of ['staging', 'production'] as const) {
      const c = readCatalog(t)
      writeFileSync(postloadFile(t), postloadSql(c))
      writeFileSync(predropFile(t), preloadDropSql(c))
      console.log(`${t}: ${postloadTriggerNames(c).length} triggers -> ${path.basename(postloadFile(t))}, ${path.basename(predropFile(t))}`)
    }
    return
  }
  const drop = args.includes('--drop')
  const { target, d1Name } = resolveTarget(args.filter((a) => a !== '--drop'))
  if (drop) assertNotSwitched(d1Name)
  const c = readCatalog(target)
  const file = drop ? predropFile(target) : postloadFile(target)
  const expected = drop ? preloadDropSql(c) : postloadSql(c)
  if (readFileSync(file, 'utf8').replace(/\r\n/g, '\n') !== expected) refuse(`${path.basename(file)} is stale; run npm run d1:postload -- --write-sql`)

  const r = runWrangler(['d1', 'execute', d1Name, '--remote', '--file', file, '--yes'])
  if (!r.ok) refuse(`${path.basename(file)} failed on ${d1Name}:\n${errorLines(r.out)}`)

  const triggers = count(d1Name, `SELECT count(*) AS n FROM sqlite_schema WHERE type = 'trigger'`)
  const want = drop ? 0 : postloadTriggerNames(c).length
  if (triggers !== want) refuse(`${d1Name} has ${triggers} triggers, expected ${want}`)
  if (drop) { console.log(`${d1Name}: triggers dropped (0 left)`); return }

  const check = runWrangler(['d1', 'execute', d1Name, '--remote', '--command',
    `INSERT INTO kg_nodes_fts(kg_nodes_fts) VALUES ('integrity-check')`])
  if (!check.ok) refuse(`kg_nodes_fts integrity-check failed on ${d1Name}:\n${errorLines(check.out)}`)
  const nodes = count(d1Name, 'SELECT count(*) AS n FROM kg_nodes')
  console.log(`${d1Name}: ${triggers} triggers, kg_nodes_fts integrity OK over ${nodes} kg_nodes`)
}

main()
