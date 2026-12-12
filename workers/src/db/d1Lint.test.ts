// Keeps Postgres-only SQL out of the D1 build. Every non-test file under src/ is scanned except
// src/db/** (the dialect helpers and schemas) and the graph core owned by sub-plan 2c. A file not yet
// ported is listed in PENDING; porting a file means fixing it AND removing it from PENDING (the second
// test fails if a PENDING file is already clean). A line ending in `// d1-lint-ok: <reason>` is exempt.
// The template passed to kgQuery(...) is not scanned: kgQuery stays on Neon until sub-plan 2c.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'

const SRC = path.join(process.cwd(), 'src')

// kg/perf.ts: its SQL is Analytics Engine's, not D1's.
// The graph core and the graph chatbot run on kgQuery/ctx.query (Neon); sub-plan 2c ports them.
const KG_2C = ['kg/sync.ts', 'kg/store.ts', 'kg/retrieve.ts', 'kg/extract.ts',
  'kg/access.ts', 'kg/agent.ts', 'kg/confirm.ts', 'kg/detection.ts', 'kg/problems.ts']
const EXCLUDED = new Set([...KG_2C, 'kg/perf.ts'])

const PATTERNS: RegExp[] = [
  /::[a-z_]+/i,
  /\bilike\b/i,
  /(?<![\w.])now\(\)/,
  /\binterval\s+'/i,
  /\bdate_trunc\b/,
  /\barray_agg\b/,
  /\b(jsonb_\w+|to_jsonb|json_agg|json_build_\w+|row_to_json)\s*\(/,
  /\bLATERAL\b/,
  /DISTINCT ON/,
  /FOR UPDATE|\.for\('update'\)/,
  /\bgenerate_series\b/,
  /\bto_char\(/,
  /extract\s*\(\s*epoch/i,
  /\b(greatest|least)\(/i,
  /@>|<@/,
  /\bANY\s*\(/,
  /gen_random_uuid/,
  /\.execute\(/,
  /from '(\.\.\/)*(\.\/)?(db\/)?schema'/,
  /\b(inArray|notInArray|like|asc|desc)\s*\(/,
  /\bLIKE\b/,
  /\bdatetime\(|CURRENT_TIMESTAMP/,
  /percentile_|\bmode\(\)/,
  / ~\*? '/,
  /\bUSING\b/,
  /AS\s*\(\s*(INSERT|UPDATE|DELETE)\b/,
  /\bINSERT OR REPLACE\b|\bREPLACE INTO\b/,
]

const KG_QUERY_CALL = /\bkgQuery\s*(<[^>]*>)?\(\s*$/

/** Removes // and block comments (newlines kept, so line numbers hold) and the template given to kgQuery(). */
export function strip(src: string): string {
  let out = ''
  let i = 0
  while (i < src.length) {
    const c = src[i]!
    const n = src[i + 1]
    if (c === '/' && n === '/') {
      while (i < src.length && src[i] !== '\n') i++
    } else if (c === '/' && n === '*') {
      const end = src.indexOf('*/', i + 2)
      const stop = end < 0 ? src.length : end + 2
      out += src.slice(i, stop).replace(/[^\n]/g, '')
      i = stop
    } else if (c === '\'' || c === '"') {
      let j = i + 1
      while (j < src.length && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1
      out += src.slice(i, j + 1)
      i = j + 1
    } else if (c === '`') {
      let j = i + 1
      while (j < src.length && src[j] !== '`') j += src[j] === '\\' ? 2 : 1
      const body = src.slice(i, j + 1)
      out += KG_QUERY_CALL.test(out) ? body.replace(/[^\n]/g, '') : body
      i = j + 1
    } else {
      out += c
      i++
    }
  }
  return out
}

export function findings(src: string): string[] {
  const original = src.split('\n')
  const lines = strip(src).split('\n')
  const out: string[] = []
  lines.forEach((line, i) => {
    if (/\/\/\s*d1-lint-ok:\s*\S/.test(original[i] ?? '')) return
    for (const p of PATTERNS) if (p.test(line)) out.push(`${i + 1}: ${p} ${line.trim().slice(0, 80)}`)
  })
  // Statements that span lines.
  const whole = strip(src)
  const cte = /AS\s*\(\s*(INSERT|UPDATE|DELETE)\b/
  const m = cte.exec(whole)
  if (m && !out.some((f) => f.includes(String(cte)))) {
    const line = whole.slice(0, m.index).split('\n').length
    if (!/\/\/\s*d1-lint-ok:\s*\S/.test(original[line - 1] ?? '')) out.push(`${line}: ${cte}`)
  }
  return out
}

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name)
    return e.isDirectory() ? walk(full) : [full]
  })
}

const SCOPE = walk(SRC)
  .map((f) => path.relative(SRC, f).replace(/\\/g, '/'))
  .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts') && !f.startsWith('db/') && !EXCLUDED.has(f))
  .sort()

// Files still on Postgres SQL, to be ported by the area tasks of sub-plan 2b (each removes its files).
const PENDING: string[] = [
  'durable/agentHub.ts',
  'kg/advisoryContext.ts',
  'kg/integrationList.ts',
  'kg/integrationLookup.ts',
  'kg/overview.ts',
  'kg/sections.ts',
  'lib/advisoryScope.ts',
  'lib/alertSignals.ts',
  'lib/assetLifecycle.ts',
  'lib/concerns.ts',
  'lib/eventStatus.ts',
  'lib/identity.ts',
  'lib/networkScope.ts',
  'lib/ownership.ts',
  'lib/priority.ts',
  'lib/rescore.ts',
  'mcp/intel.ts',
  'mcp/tools.ts',
  'routes/advisories.ts',
  'routes/agents.ts',
  'routes/assets.ts',
  'routes/auth.ts',
  'routes/breaches.ts',
  'routes/cti.ts',
  'routes/dashboard.ts',
  'routes/enrolment.ts',
  'routes/events.ts',
  'routes/integrations.ts',
  'routes/network.ts',
  'routes/notices.ts',
  'routes/notifications.ts',
  'routes/ownership.ts',
  'routes/posture.ts',
  'routes/relationships.ts',
  'routes/reports.ts',
  'routes/sbom.ts',
  'routes/scans.ts',
  'routes/sightings.ts',
  'routes/spreadsheets.ts',
  'routes/tiEvents.ts',
  'services/advisory.ts',
  'services/agentPolicy.ts',
  'services/agentRouting.ts',
  'services/aiIdentify.ts',
  'services/alertHygiene.ts',
  'services/assetArchive.ts',
  'services/assetSources.ts',
  'services/autoInvestigate.ts',
  'services/awsRegions.ts',
  'services/breakGlass.ts',
  'services/coverageFindings.ts',
  'services/cti.ts',
  'services/deactivation.ts',
  'services/discoverySensor.ts',
  'services/drift.ts',
  'services/epss.ts',
  'services/exposure.ts',
  'services/fixTime.ts',
  'services/frameworkMeasures.ts',
  'services/integrationSync.ts',
  'services/iocMatch.ts',
  'services/linuxUpdates.ts',
  'services/maliciousPackages.ts',
  'services/mergeJournal.ts',
  'services/mfaStepUp.ts',
  'services/mycert.ts',
  'services/networkMap.ts',
  'services/ownerInvite.ts',
  'services/ownership.ts',
  'services/packageAlerts.ts',
  'services/pendingJobs.ts',
  'services/posture.ts',
  'services/publicAddresses.ts',
  'services/reportData.ts',
  'services/reportStory.ts',
  'services/retention.ts',
  'services/securityBaseline.ts',
  'services/serviceCves.ts',
  'services/sourceChecks.ts',
  'services/threatIntel.ts',
  'services/weekly.ts',
  'services/windowsPatch.ts',
]

test('no file outside PENDING uses Postgres-only SQL', () => {
  const bad = SCOPE.filter((f) => !PENDING.includes(f))
    .map((f) => ({ f, found: findings(readFileSync(path.join(SRC, f), 'utf8')) }))
    .filter((x) => x.found.length)
  assert.deepEqual(bad.map((x) => `${x.f}\n  ${x.found.join('\n  ')}`), [])
})

test('every PENDING file still has at least one finding', () => {
  const clean = PENDING.filter((f) => !SCOPE.includes(f) || findings(readFileSync(path.join(SRC, f), 'utf8')).length === 0)
  assert.deepEqual(clean, [])
})
