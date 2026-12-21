// Read-only probe of the Frameworks page's figures (services/frameworkMeasures.ts, lib/frameworks/*) against a
// database, with independent counts to compare a few of them with:
//   npx esbuild scripts/frameworks-probe.ts --bundle --platform=node --format=esm --outfile=<tmp>/probe.mjs
//   node <tmp>/probe.mjs <staging|production> [tenant name] [out.pdf]      (run from workers/, reads .env.<target>)
// KV is not reachable from here, so the sources line and the last Monthly report read as empty.
// Prints the rows and the counts; with out.pdf, also renders that tenant's Monthly report to a local file.
// Writes nothing to the database.
import { readFileSync, writeFileSync } from 'node:fs'
import { sql } from 'drizzle-orm'
import { getDb } from '../src/db/client'
import { buildReportData } from '../src/services/reportData'
import { buildPdf } from '../../frontend/src/utils/reportPdf.js'
import { evaluateFramework } from '../src/lib/frameworks/measures'
import { RMIT_ORG } from '../src/lib/frameworks/rmitOrg'
import { PDPA } from '../src/lib/frameworks/pdpa'
import { ISO27001 } from '../src/lib/frameworks/iso27001'
import { frameworkMeasures } from '../src/services/frameworkMeasures'

const [target, name = 'lab network', pdfOut, pdfLang = 'en'] = process.argv.slice(2)
const file = readFileSync(`.env.${target}`, 'utf8')
const vars = Object.fromEntries(file.split(/\r?\n/).filter((l) => /^[A-Z_]+=/.test(l))
  .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).replace(/^["']|["']$/g, '')]))
if (vars.DB_TARGET !== target) throw new Error(`.env.${target} is not ${target}`)
const db = getDb(vars.DATABASE_URL)

const tenant = (await db.execute(sql`SELECT tenant_id, name FROM tenants WHERE lower(name) = lower(${name}) LIMIT 1`)).rows[0] as { tenant_id: string; name: string } | undefined
if (!tenant) throw new Error(`no tenant named ${name}`)
const t = tenant.tenant_id

const m = await frameworkMeasures(null, db, t)
console.log('measures', JSON.stringify(m, null, 1))
for (const f of [RMIT_ORG, PDPA, ISO27001]) {
  const r = evaluateFramework(f, m, new Date())
  console.log(`== ${f.title} counts`, JSON.stringify(r.counts), r.coverage ? `coverage ${JSON.stringify(r.coverage)}` : '')
  for (const row of r.rows) console.log(`${row.status.padEnd(9)} ${row.id.padEnd(25)} ${row.figure}${row.detail ? `  [${row.detail}]` : ''}`)
}

// Independent counts (the Inventory gap filters, written out again here)
const one = async (q: ReturnType<typeof sql>) => Number(((await db.execute(q)).rows[0] as { n: number }).n)
console.log('check: no_agent gap', await one(sql`SELECT count(*)::int n FROM assets WHERE tenant_id = ${t}::uuid AND device_type IN ('server','workstation') AND endpoint_inventory IS NULL`))
console.log('check: importance automatic in My Assets', await one(sql`SELECT count(*)::int n FROM assets WHERE tenant_id = ${t}::uuid AND in_my_assets AND criticality_override IS NULL AND lifecycle NOT IN ('retired','lost','disposed')`))
console.log('check: owner gap in My Assets', await one(sql`SELECT count(*)::int n FROM assets WHERE tenant_id = ${t}::uuid AND in_my_assets AND NULLIF(btrim(owner), '') IS NULL`))
console.log('check: open new-device alerts', await one(sql`SELECT count(*)::int n FROM events e JOIN assets a USING (asset_id) WHERE a.tenant_id = ${t}::uuid AND e.event_type = 'new_device' AND e.status IN ('open','in_progress')`))
console.log('check: open sightings', await one(sql`SELECT count(*)::int n FROM events e JOIN assets a USING (asset_id) WHERE a.tenant_id = ${t}::uuid AND e.event_type = 'cti_match' AND e.details->>'match_kind' = 'sighting' AND e.status IN ('open','in_progress')`))
console.log('check: open tier-1 (compromise) alerts', await one(sql`SELECT count(*)::int n FROM events e JOIN assets a USING (asset_id) WHERE a.tenant_id = ${t}::uuid AND e.status IN ('open','in_progress') AND e.event_type = 'cti_match' AND e.severity IN ('high','critical') AND COALESCE(e.details->>'match_kind','') <> 'watchlist'`))
console.log('check: full scans in 90 days', JSON.stringify((await db.execute(sql`SELECT subnet, max(completed_at) last FROM scan_results WHERE tenant_id = ${t}::uuid AND scan_type = 'active' AND status = 'completed' AND started_at > now() - interval '90 days' GROUP BY subnet`)).rows))

if (pdfOut) {
  const lang = pdfLang === 'ms' ? 'ms' : 'en'
  const data = await buildReportData(db, t, 'monthly', null, lang)
  writeFileSync(pdfOut, Buffer.from(buildPdf(data, 'monthly', lang).output('arraybuffer')))
  console.log(`Monthly report written to ${pdfOut}`)
}
