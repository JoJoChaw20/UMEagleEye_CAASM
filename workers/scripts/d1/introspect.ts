// Reads the structure (never the rows) of a Neon database into scripts/d1/catalog.<target>.json.
//   npm run d1:introspect                    staging catalog (one READ ONLY transaction)
//   npm run d1:introspect -- production --confirm-production   production catalog, read-only
//   npm run d1:introspect -- --write-schema  catalog.staging.json + schema.ts names -> src/db/schema.d1.ts (no DB access)
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import type { Catalog } from '../../src/db/d1copy/catalog'
import { generateSchema } from '../../src/db/d1copy/schemaGen'
import { schemaNames } from '../../src/db/d1copy/schemaNames'
import * as appSchema from '../../src/db/schema'
import { CATALOG_FILE, WORKERS, assertStagingMarker, catalogFile, openSnapshot, resolveTarget } from './common'
import { readCatalog } from './pgCatalog'

async function main() {
  if (process.argv.includes('--write-schema')) {
    const catalog = JSON.parse(readFileSync(CATALOG_FILE, 'utf8')) as Catalog
    const out = path.join(WORKERS, 'src', 'db', 'schema.d1.ts')
    writeFileSync(out, generateSchema(catalog, schemaNames(appSchema as Record<string, unknown>)))
    console.log(`schema: ${catalog.tables.length} tables -> ${path.relative(WORKERS, out)}`)
    return
  }
  const args = process.argv.slice(2)
  const { target, databaseUrl } = resolveTarget(args.length ? args : ['staging'])
  const client = await openSnapshot(databaseUrl)
  try {
    if (target === 'staging') await assertStagingMarker(client)
    const catalog = await readCatalog(client)
    await client.query('COMMIT')
    writeFileSync(catalogFile(target), JSON.stringify(catalog, null, 2) + '\n')
    const fks = catalog.tables.reduce((n, t) => n + t.foreignKeys.length, 0)
    const ixs = catalog.tables.flatMap((t) => t.indexes)
    console.log(`catalog: ${catalog.tables.length} tables, ${fks} foreign keys, ${ixs.length} indexes (${ixs.filter((i) => !i.supported).length} skipped)`)
  } finally {
    await client.end()
  }
}

main().catch((e) => { console.error(`ERROR: ${e instanceof Error ? e.message : String(e)}`); process.exit(1) })
