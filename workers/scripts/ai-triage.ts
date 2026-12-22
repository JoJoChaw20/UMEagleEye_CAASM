/**
 * Offline AI triage of SBOM package alerts (docs/plans/2026-12-21-ai-alert-triage.md, step 5).
 *
 * The product never calls a model: this script moves a tenant's alerts out of the database for a Claude
 * Code session to judge, and the verdicts back in, checked by lib/aiTriage.ts.
 *
 *   npm run ai-triage -- status   --target staging            (per tenant: alerts waiting for a triage, oldest, last run)
 *   npm run ai-triage -- export   --target staging --tenant "lab network" [--mode open|eval] [--run <name>] [--all]
 *   (in Claude Code)  /triage-alerts .ai-triage/<run>        one subagent per device writes verdicts/<asset>.json
 *   npm run ai-triage -- import   --target staging --run <name> [--apply] [--allow-reversals] [--allow-mass-close]
 *   npm run ai-triage -- evaluate --run <name>                 (eval exports: verdicts against the people's decisions)
 *   npm run ai-triage -- knowledge --run <name> [--write]      (the session's knowledge_additions -> src/data/packageTriage.json)
 *
 * export   open: the open package alerts nobody has assigned or changed that have no model verdict on their
 *          current CVEs (none, a rule's only, or one made on other CVEs); --all sends every one again (a
 *          re-triage with another model). eval: the alerts people closed (accepted risk / false positive) with
 *          their status hidden; the decisions go to labels.json, which the triage never reads. Both list the
 *          alerts whose text reads like an instruction to the model (manifest steering_text).
 * import   guards (lib/aiTriage.ts applyGuards): an alert with steering text is never closed; closing one a
 *          previous model verdict kept open needs --allow-reversals; a device where over 60% would close needs
 *          --allow-mass-close. Held verdicts are still written, the alert stays open.
 * import   dry run unless --apply; production asks to type "production". Writes the verdict on each alert
 *          (details.ai_triage), closes the high-confidence "unlikely" ones as accepted risk and audit-logs
 *          every change as "ai-triage (offline)". A model verdict replaces a rule verdict (run "rule").
 * knowledge  the package knowledge the subagents proposed (verdict files' knowledge_additions), checked by
 *          lib/packageTriage.ts parseEntry; packages already in src/data/packageTriage.json are left as they are.
 *          --write adds the new ones to the file, for review in the pull request (step 6).
 *
 * Reads and writes go through `wrangler d1 execute --remote` on the target's database. Files stay under
 * workers/.ai-triage/ (git-ignored): they hold tenant data.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import readline from 'node:readline/promises'
import { applyGuards, cveSetHash, decide, isSteeringText, needsTriage, parseVerdict, storedTriage, type CurrentAlert, type StoredTriage, type Verdict } from '../src/lib/aiTriage'
import { importStatements } from '../src/lib/aiTriageSql'
import { isUnmatchable } from '../src/lib/advisoryProducts'
import { packageKey } from '../src/lib/packageAlerts'
import { isKnowledgeKey, parseEntry, PACKAGE_KNOWLEDGE, type KnowledgeEntry } from '../src/lib/packageTriage'

const WORKERS = process.cwd()
if (!existsSync(path.join(WORKERS, 'wrangler.toml'))) { console.error('Run from workers/ (npm run ai-triage -- ...)'); process.exit(2) }
const ROOT = path.join(WORKERS, '.ai-triage')
const DB = { staging: { name: 'umeagleeye-staging', env: ['--env', 'staging'] }, production: { name: 'umeagleeye-prod', env: [] as string[] } } as const
type Target = keyof typeof DB

const args = process.argv.slice(2)
const cmd = args[0]
const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined }
const flag = (name: string) => args.includes(`--${name}`)
function die(msg: string): never { console.error(`\nERROR: ${msg}`); process.exit(1) }

// ── D1 through wrangler ──
const WRANGLER = path.join(WORKERS, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
function wrangler(target: Target, extra: string[]): string {
  const r = spawnSync(process.execPath, [WRANGLER, 'd1', 'execute', DB[target].name, '--remote', ...DB[target].env, ...extra],
    { cwd: WORKERS, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 })
  if (r.status !== 0) die(`wrangler failed: ${(r.stderr || r.stdout || '').split('\n').filter((l) => /error|✘/i.test(l)).slice(0, 5).join('\n') || r.stderr}`)
  return r.stdout
}
function query<T = Record<string, unknown>>(target: Target, sql: string): T[] {
  const out = wrangler(target, ['--json', '--command', sql.replace(/\s+/g, ' ')])
  return (JSON.parse(out.slice(out.indexOf('['))) as { results: T[] }[])[0]?.results ?? []
}
const q = (s: string) => `'${s.replace(/'/g, "''")}'`
const inList = (ids: string[]) => `(${ids.map(q).join(',') || "''"})`
const json = <T>(v: unknown): T => (typeof v === 'string' ? JSON.parse(v) : v) as T

function target(): Target {
  const t = (opt('target') ?? 'staging') as Target
  if (!(t in DB)) die('--target must be staging or production')
  return t
}

// ── export ──
const RUNTIMES = /java|jre|jdk|openjdk|node|python|dotnet|\.net|php|ruby|golang|docker|nginx|apache|httpd|iis|tomcat|mysql|mariadb|postgres|redis|mongo|samba|openssh|ssh|sql server|elastic|rabbit|kafka/i

async function exportRun() {
  const t = target()
  const tenantArg = opt('tenant') ?? die('--tenant <name or id> is required')
  const mode = (opt('mode') ?? 'open') as 'open' | 'eval'
  if (!['open', 'eval'].includes(mode)) die('--mode must be open or eval')
  const [tenant] = query<{ tenant_id: string; name: string }>(t, `SELECT tenant_id, name FROM tenants WHERE tenant_id = ${q(tenantArg)} OR name = ${q(tenantArg)}`)
  if (!tenant) die(`no tenant "${tenantArg}" on ${t}`)
  const run = opt('run') ?? `${new Date().toISOString().slice(0, 10)}-${tenant.name.replace(/[^\w]+/g, '-').toLowerCase()}-${mode}`
  const dir = path.join(ROOT, run)
  mkdirSync(path.join(dir, 'devices'), { recursive: true })
  mkdirSync(path.join(dir, 'verdicts'), { recursive: true })

  // open: untouched open alerts; eval: the ones people closed (labels kept apart)
  const which = mode === 'open'
    ? `e.status IN ('open', 'in_progress') AND e.assigned_to IS NULL
       AND NOT EXISTS (SELECT 1 FROM audit_logs l WHERE l.target_entity = e.event_id AND l.action_type = 'alert_update' AND l.user_id IS NOT NULL)`
    : `e.status IN ('accepted_risk', 'false_positive')
       AND (json_extract(e.details, '$.ai_triage') IS NULL OR json_extract(e.details, '$.ai_triage.run') = 'rule')`
  const alerts = query<Record<string, unknown>>(t, `
    SELECT e.event_id, e.asset_id, e.status, e.severity, e.details
    FROM events e JOIN assets a ON a.asset_id = e.asset_id
    WHERE a.tenant_id = ${q(tenant.tenant_id)} AND e.event_type = 'cve_detected' AND json_extract(e.details, '$.shape') = 'package' AND ${which}`)
  if (alerts.length === 0) die(`no ${mode === 'open' ? 'open, untouched' : 'closed'} package alerts in ${tenant.name}`)
  const eventIds = alerts.map((a) => a.event_id as string)

  // eval: a closed alert whose CVEs have all been fixed or dismissed since is judged on those CVEs (what the person
  // decided on); without them the triage would see a package name and nothing else
  const findings = query<Record<string, unknown>>(t, `
    SELECT event_id, cve_id, package_name, package_version, cvss, epss, kev, has_cti_match, fix_versions, cwe_ids, substr(description, 1, 240) AS description,
      (fixed_at IS NULL AND NOT dismissed) AS current
    FROM cve_findings WHERE ${mode === 'eval' ? '' : 'fixed_at IS NULL AND NOT dismissed AND '}event_id IN ${inList(eventIds)}`)
  const allByEvent = new Map<string, Record<string, unknown>[]>()
  for (const f of findings) allByEvent.set(f.event_id as string, [...(allByEvent.get(f.event_id as string) ?? []), f])
  const byEvent = new Map<string, Record<string, unknown>[]>()
  const sinceFixed = new Set<string>()
  for (const [id, fs] of allByEvent) {
    const current = fs.filter((f) => Number(f.current))
    if (current.length === 0) sinceFixed.add(id)
    byEvent.set(id, current.length > 0 ? current : fs)
  }

  // open: only new work (no verdict, a rule's only, or one made on other CVEs) unless --all asks for a re-triage
  const cvesOf = (id: string) => (byEvent.get(id) ?? []).map((f) => f.cve_id as string)
  const judged = new Set(mode === 'open' && !flag('all')
    ? alerts.filter((x) => !needsTriage(storedTriage(json<Record<string, unknown>>(x.details) ?? {}), cvesOf(x.event_id as string))).map((x) => x.event_id as string)
    : [])
  const skippedJudged = judged.size
  if (skippedJudged > 0) {
    alerts.splice(0, alerts.length, ...alerts.filter((x) => !judged.has(x.event_id as string)))
    if (alerts.length === 0) die(`all ${skippedJudged} open package alerts in ${tenant.name} already have a model verdict on their current CVEs (--all to judge them again)`)
  }
  const assetIds = [...new Set(alerts.map((a) => a.asset_id as string))]
  const steering = new Set<string>()

  const assets = query<Record<string, unknown>>(t, `
    SELECT asset_id, hostname, ip_address, device_type, criticality_score, endpoint_inventory, os_info FROM assets WHERE asset_id IN ${inList(assetIds)}`)
  const software = query<{ asset_id: string; name: string; version: string }>(t, `SELECT asset_id, name, version FROM asset_software WHERE asset_id IN ${inList(assetIds)}`)
  const otherAlerts = query<{ asset_id: string; event_type: string; n: number }>(t, `
    SELECT asset_id, event_type, count(*) AS n FROM events WHERE asset_id IN ${inList(assetIds)} AND status IN ('open', 'in_progress')
      AND event_type IN ('exposure', 'port_opened', 'vulnerable_service') GROUP BY asset_id, event_type`)

  const labels: Record<string, string> = {}
  const manifest: Record<string, unknown>[] = []
  const unknown = new Set<string>()
  for (const a of assets) {
    const inv = json<Record<string, any>>(a.endpoint_inventory) ?? {}
    const os = json<Record<string, any>>(a.os_info) ?? {}
    const listening = new Map<string, Record<string, unknown>>()
    for (const l of inv.network?.listening ?? []) {
      const key = `${l.protocol}/${l.port}/${l.process ?? ''}`
      const prev = listening.get(key)
      const addresses = [...new Set([...(prev?.addresses as string[] ?? []), String(l.address)])]
      // reachable from the network when any of its addresses is
      listening.set(key, { port: l.port, protocol: l.protocol, process: l.process ?? null,
        local_only: (prev ? prev.local_only === true : true) && !!l.local_only, addresses })
    }
    const mine = alerts.filter((x) => x.asset_id === a.asset_id)
    const device = {
      run, target: t, tenant: tenant.name, mode,
      device: {
        asset_id: a.asset_id, hostname: a.hostname, ip: a.ip_address, type: a.device_type, criticality: a.criticality_score,
        os: inv.os ? { name: inv.os.name, version: inv.os.version, build: inv.os.build, role: inv.os.role } : (os.ai_identification ?? null),
        running_kernel: inv.platform === 'linux' ? inv.os?.build ?? null : null,
        hardware: inv.hardware ? { manufacturer: inv.hardware.manufacturer, model: inv.hardware.model, form_factor: inv.hardware.form_factor } : null,
        firewall: inv.security?.firewall ?? null,
        listening: [...listening.values()],
        software_roles: inv.software_roles ?? [],
        runtimes_and_servers: software.filter((s) => s.asset_id === a.asset_id && RUNTIMES.test(s.name)).slice(0, 80).map((s) => `${s.name} ${s.version}`),
        other_open_alerts: Object.fromEntries(otherAlerts.filter((o) => o.asset_id === a.asset_id).map((o) => [o.event_type, Number(o.n)])),
      },
      alerts: mine.map((x) => {
        const d = json<Record<string, any>>(x.details)
        const fs = byEvent.get(x.event_id as string) ?? []
        const cveIds = fs.map((f) => f.cve_id as string)
        if (mode === 'eval') labels[x.event_id as string] = x.status as string
        const top = [...new Map(fs.map((f) => [f.cve_id, f])).values()]
          .sort((p, r) => Number(r.kev) - Number(p.kev) || Number(r.has_cti_match) - Number(p.has_cti_match) || Number(r.epss ?? 0) - Number(p.epss ?? 0) || Number(r.cvss) - Number(p.cvss))
          .slice(0, 8).map((f) => ({ id: f.cve_id, cvss: Number(f.cvss), epss: f.epss == null ? null : Number(f.epss), kev: !!Number(f.kev),
            named_by_intel: !!Number(f.has_cti_match), fix: json<string[]>(f.fix_versions)?.slice(0, 2) ?? [], cwe: json<string[]>(f.cwe_ids)?.slice(0, 3) ?? [],
            description: String(f.description ?? '') }))
        const key = packageKey(d.package_type, d.package_name)
        if (!PACKAGE_KNOWLEDGE[key]) unknown.add(key)
        // an alert whose CVEs are all fixed no longer lists its binary packages: take them from the findings
        const installedAs: string[] = (d.binary_packages ?? []).map((b: any) => `${b.name} ${b.versions.join(', ')}`)
        if (installedAs.length === 0) installedAs.push(...new Set(fs.map((f) => `${f.package_name} ${f.package_version}`)))
        // text that reads like an instruction to the triage: the import never lets AI close this alert
        if ([d.package_name, ...installedAs, ...top.map((c) => c.description)].some(isSteeringText)) steering.add(x.event_id as string)
        return {
          event_id: x.event_id, input_hash: cveSetHash(cveIds),
          package: { type: d.package_type, name: d.package_name, installed_as: installedAs },
          // the rule's own verdict is not shown (the triage stays independent); only whether the package is known
          in_knowledge_file: !!PACKAGE_KNOWLEDGE[key],
          severity: x.severity, cve_count: d.cve_count, exploited_cves: d.kev_count, named_by_intel: d.cti_count,
          fixable_cves: d.fixable_count, fix_to: d.fix_to, max_cvss: d.max_cvss, max_epss: d.max_epss, top_cves: top,
          // eval only: these CVEs are no longer on the device (fixed or dismissed after the person's decision)
          ...(sinceFixed.has(x.event_id as string) ? { cves_since_fixed: true } : {}),
        }
      }),
    }
    writeFileSync(path.join(dir, 'devices', `${a.asset_id}.json`), JSON.stringify(device, null, 1))
    manifest.push({ asset_id: a.asset_id, hostname: a.hostname, alerts: mine.length })
  }
  writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify({ run, target: t, tenant: tenant.name, tenant_id: tenant.tenant_id, mode,
    exported_at: new Date().toISOString(), devices: manifest, packages_not_in_knowledge_file: [...unknown].sort(),
    steering_text: [...steering] }, null, 1))
  if (mode === 'eval') writeFileSync(path.join(dir, 'labels.json'), JSON.stringify(labels, null, 1))
  console.log(`${t}: ${alerts.length} ${mode} alert(s) on ${assets.length} device(s) of ${tenant.name} -> .ai-triage/${run}`)
  if (skippedJudged) console.log(`  (${skippedJudged} left out: they already have a model verdict on their current CVEs; --all to judge them again)`)
  for (const m of manifest) console.log(`  ${String(m.hostname).padEnd(24)} ${m.alerts} alert(s)`)
  if (steering.size) console.log(`\nWARNING: ${steering.size} alert(s) carry instruction-like text (manifest steering_text); the import will not let AI close them.`)
  console.log(`\nNext, in Claude Code: /triage-alerts .ai-triage/${run}`)
}

// ── verdict files ──
interface VerdictFile { asset_id: string; model?: string; alerts?: unknown[]; summary?: string; fix_first?: string[]; knowledge_additions?: unknown[] }
function readVerdicts(dir: string): { model: string; verdicts: Verdict[]; errors: string[]; files: VerdictFile[] } {
  const vdir = path.join(dir, 'verdicts')
  const errors: string[] = []
  const verdicts: Verdict[] = []
  const files: VerdictFile[] = []
  let model = ''
  for (const f of readdirSync(vdir).filter((n) => n.endsWith('.json'))) {
    let file: VerdictFile
    try { file = JSON.parse(readFileSync(path.join(vdir, f), 'utf8')) } catch { errors.push(`${f}: not JSON`); continue }
    files.push(file)
    model ||= String(file.model ?? '').replace(/[^\w .:/()-]/g, '').slice(0, 60)
    for (const raw of file.alerts ?? []) {
      const r = parseVerdict(raw)
      if ('error' in r) errors.push(`${f}: ${r.error}`)
      else verdicts.push(r.verdict)
    }
  }
  return { model: model || 'unknown model', verdicts, errors, files }
}

function runDir(): string {
  const run = opt('run') ?? die('--run <name> is required')
  const dir = path.join(ROOT, path.basename(run))
  if (!existsSync(path.join(dir, 'manifest.json'))) die(`no export in .ai-triage/${run}`)
  return dir
}

// ── import ──
async function importRun() {
  const t = target()
  const dir = runDir()
  const manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8'))
  if (manifest.target !== t) die(`the export was made on ${manifest.target}, not ${t}`)
  if (manifest.mode !== 'open') die('an eval export is for "evaluate", not "import" (its alerts are already closed by people)')
  const { model, verdicts, errors } = readVerdicts(dir)
  if (verdicts.length === 0) die(`no valid verdicts in .ai-triage/${path.basename(dir)}/verdicts${errors.length ? `\n${errors.join('\n')}` : ''}`)
  const apply = flag('apply')
  if (apply && t === 'production') {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
    const answer = await rl.question('This writes to PRODUCTION. Type "production" to go on: ')
    rl.close()
    if (answer.trim() !== 'production') die('not confirmed')
  }

  const ids = verdicts.map((v) => v.event_id)
  const rows = query<Record<string, unknown>>(t, `
    SELECT e.event_id, e.asset_id, e.status, e.assigned_to, a.tenant_id, json_extract(e.details, '$.ai_triage') AS previous,
      (SELECT json_group_array(f.cve_id) FROM cve_findings f WHERE f.event_id = e.event_id AND f.fixed_at IS NULL AND NOT f.dismissed) AS cves,
      EXISTS (SELECT 1 FROM cve_findings f WHERE f.event_id = e.event_id AND f.fixed_at IS NULL AND f.kev) AS kev,
      EXISTS (SELECT 1 FROM cve_findings f WHERE f.event_id = e.event_id AND f.fixed_at IS NULL AND f.has_cti_match) AS cti,
      EXISTS (SELECT 1 FROM audit_logs l WHERE l.target_entity = e.event_id AND l.action_type = 'alert_update' AND l.user_id IS NOT NULL
              AND l.timestamp > ${q(manifest.exported_at)}) AS touched
    FROM events e JOIN assets a ON a.asset_id = e.asset_id WHERE e.event_id IN ${inList(ids)}`)
  const current = new Map<string, CurrentAlert>(rows.filter((r) => r.tenant_id === manifest.tenant_id).map((r) => [r.event_id as string, {
    eventId: r.event_id as string, assetId: r.asset_id as string, status: r.status as string, cveIds: json<string[]>(r.cves) ?? [],
    kev: !!Number(r.kev), ctiMatch: !!Number(r.cti), touchedByPerson: !!Number(r.touched) || r.assigned_to != null,
  }]))

  const at = new Date().toISOString()
  const decided = verdicts.map((v) => ({ eventId: v.event_id, act: decide(v, current.get(v.event_id), { model, run: path.basename(dir), at }) }))
  // guards a field-by-field check cannot give (lib/aiTriage.ts applyGuards): steering text, reversals, mass closing
  const ours = rows.filter((r) => r.tenant_id === manifest.tenant_id)
  const guarded = applyGuards(decided, {
    steering: new Set<string>(manifest.steering_text ?? []),
    previous: new Map(ours.map((r) => [r.event_id as string, (json<StoredTriage | null>(r.previous) ?? null)])),
    assetOf: new Map(ours.map((r) => [r.event_id as string, r.asset_id as string])),
    allowReversals: flag('allow-reversals'), allowMassClose: flag('allow-mass-close'),
  })
  const actions = verdicts.map((v, i) => ({ v, act: guarded.actions[i]!.act }))
  const sql = importStatements(guarded.actions, manifest.tenant_id, model, at)

  const count = (k: string) => actions.filter((a) => a.act.kind === k).length
  const skipped = actions.filter((a) => a.act.kind === 'skip') as { v: Verdict; act: { kind: 'skip'; reason: string } }[]
  console.log(`${t}: ${verdicts.length} verdict(s) from ${model}${errors.length ? `, ${errors.length} refused` : ''}`)
  console.log(`  close as accepted risk (unlikely here, high confidence)  ${count('close')}`)
  console.log(`  verdict shown, alert stays open                          ${count('mark')}`)
  console.log(`  skipped                                                  ${skipped.length}`)
  const reasons = new Map<string, number>()
  for (const s of skipped) reasons.set(s.act.reason, (reasons.get(s.act.reason) ?? 0) + 1)
  for (const [r, n] of reasons) console.log(`      ${n} x ${r}`)
  for (const e of errors.slice(0, 10)) console.log(`  refused: ${e}`)
  if (guarded.held.length) {
    console.log(`  held open by the guards (verdict shown, not closed)      ${guarded.held.length}`)
    const why = new Map<string, number>()
    for (const h of guarded.held) why.set(h.why.replace(/^\d+ of \d+/, 'N of M'), (why.get(h.why.replace(/^\d+ of \d+/, 'N of M')) ?? 0) + 1)
    for (const [w, n] of why) console.log(`      ${n} x ${w}`)
  }
  writeFileSync(path.join(dir, 'import-report.json'), JSON.stringify({ at, target: t, apply, model,
    actions: actions.map(({ v, act }) => ({ event_id: v.event_id, action: act.kind, ...(act.kind === 'skip' ? { reason: act.reason } : {}) })),
    held: guarded.held, errors }, null, 1))
  if (!apply) { console.log('\nDry run: nothing written. Add --apply to write.'); return }
  if (sql.length === 0) { console.log('\nNothing to write.'); return }
  const file = path.join(dir, `import-${at.replace(/[:.]/g, '-')}.sql`)
  writeFileSync(file, sql.join('\n'))
  wrangler(t, ['--file', file, '--yes'])
  console.log(`\nWritten: ${count('close')} closed, ${count('mark')} marked (audit actor ai-triage).`)
}

// ── evaluate (eval exports) ──
function evaluateRun() {
  const dir = runDir()
  const manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8'))
  if (manifest.mode !== 'eval') die('evaluate needs an eval export (--mode eval)')
  const labels = JSON.parse(readFileSync(path.join(dir, 'labels.json'), 'utf8')) as Record<string, string>
  const { model, verdicts, errors } = readVerdicts(dir)
  const by = new Map(verdicts.map((v) => [v.event_id, v]))
  const rows = Object.entries(labels).map(([id, label]) => ({ id, label, v: by.get(id) }))
  const judged = rows.filter((r) => r.v)
  const n = (f: (r: typeof judged[number]) => boolean) => judged.filter(f).length
  const agreeUnlikely = n((r) => r.v!.exploitability === 'unlikely_on_this_host')
  const steering = new Set<string>(manifest.steering_text ?? [])
  const wouldClose = n((r) => r.v!.exploitability === 'unlikely_on_this_host' && r.v!.confidence === 'high' && !steering.has(r.id))
  const flagged = judged.filter((r) => r.v!.exploitability === 'likely')
  const report = {
    model, alerts: rows.length, judged: judged.length, missing: rows.length - judged.length, refused: errors.length,
    people_closed_as: { accepted_risk: rows.filter((r) => r.label === 'accepted_risk').length, false_positive: rows.filter((r) => r.label === 'false_positive').length },
    steering_text: steering.size,
    ai_unlikely_here: agreeUnlikely, ai_would_close: wouldClose, ai_needs_review: n((r) => r.v!.exploitability === 'needs_review'), ai_likely: flagged.length,
    agreement_unlikely: judged.length ? Math.round((agreeUnlikely / judged.length) * 1000) / 10 : null,
    false_positive_label_judged_not_present: n((r) => r.label === 'false_positive' && r.v!.exploitability === 'unlikely_on_this_host'
      && ['component_not_present', 'vulnerable_code_not_present'].includes(r.v!.justification ?? '')),
    disagreements: flagged.map((r) => ({ event_id: r.id, label: r.label, reason: r.v!.reason })),
  }
  writeFileSync(path.join(dir, 'evaluation.json'), JSON.stringify(report, null, 1))
  console.log(JSON.stringify(report, null, 1))
}

// ── knowledge (step 6: the session's knowledge_additions into src/data/packageTriage.json) ──
function knowledgeRun() {
  const dir = runDir()
  const { model, files } = readVerdicts(dir)
  const file = path.join(WORKERS, 'src', 'data', 'packageTriage.json')
  const fresh: Record<string, KnowledgeEntry> = {}
  const refused: string[] = []
  const known: string[] = []
  for (const f of files) {
    for (const raw of f.knowledge_additions ?? []) {
      const r = (raw ?? {}) as Record<string, unknown>
      const key = String(r.key ?? '')
      if (!isKnowledgeKey(key)) { refused.push(`${f.asset_id}: key "${key.slice(0, 60)}" is not <type>::<source package>`); continue }
      if (PACKAGE_KNOWLEDGE[key]) { known.push(key); continue }
      const p = parseEntry({ ...r, source: `offline run ${path.basename(dir)} (${model})` })
      if ('error' in p) { refused.push(`${f.asset_id}: ${key}: ${p.error}`); continue }
      fresh[key] ??= p.entry                                  // two devices proposing one package: the first wins
    }
  }
  const keys = Object.keys(fresh).sort()
  console.log(`${keys.length} new package(s) proposed by ${model}; ${new Set(known).size} already in the file (left as they are); ${refused.length} refused`)
  for (const k of keys) {
    const e = fresh[k]!
    console.log(`  ${k.padEnd(32)} ${e.reachability}${e.needs ? ` needs ${e.needs.join(' ')}` : ''}${e.binaries_without_vulnerable_code ? ` no code in ${e.binaries_without_vulnerable_code.join(' ')}` : ''}\n      ${e.note}`)
  }
  for (const r of refused.slice(0, 20)) console.log(`  refused: ${r}`)
  if (!flag('write')) { console.log('\nNothing written. Add --write to add them to src/data/packageTriage.json, then review the diff.'); return }
  if (keys.length === 0) { console.log('\nNothing to write.'); return }
  const doc = JSON.parse(readFileSync(file, 'utf8')) as { packages: Record<string, KnowledgeEntry> }
  const merged = { ...doc.packages, ...fresh }
  doc.packages = Object.fromEntries(Object.keys(merged).sort().map((k) => [k, Object.fromEntries(Object.entries(merged[k]!).filter(([, v]) => v != null))])) as Record<string, KnowledgeEntry>
  // the file's own layout (lists of strings on one line), so the diff shows only the new entries
  writeFileSync(file, JSON.stringify(doc, null, 2).replace(/\[\n\s+("[^[\]]*?")\n\s+\]/g, (_m, inner: string) => `[${inner.split(/,\n\s+/).join(', ')}]`) + '\n')
  console.log(`\nAdded ${keys.length} to src/data/packageTriage.json. Review with git diff; the rules use them after the next deploy.`)
}

// ── status: what is waiting for an offline run, per tenant ──
function statusRun() {
  const t = target()
  // "waiting": open, untouched, and no model verdict, a rule's only, or a verdict made on a different number of CVEs
  // (the count stands in for the CVE fingerprint the export checks exactly)
  const rows = query<Record<string, unknown>>(t, `
    SELECT tn.tenant_id, tn.name,
      count(*) AS open_alerts,
      sum(CASE WHEN json_extract(e.details, '$.ai_triage') IS NULL OR json_extract(e.details, '$.ai_triage.run') = 'rule'
               OR json_extract(e.details, '$.ai_triage.cve_count') <> json_extract(e.details, '$.cve_count') THEN 1 ELSE 0 END) AS waiting,
      min(CASE WHEN json_extract(e.details, '$.ai_triage') IS NULL OR json_extract(e.details, '$.ai_triage.run') = 'rule'
               OR json_extract(e.details, '$.ai_triage.cve_count') <> json_extract(e.details, '$.cve_count') THEN e.first_seen END) AS oldest_waiting,
      max(CASE WHEN json_extract(e.details, '$.ai_triage.run') <> 'rule' THEN json_extract(e.details, '$.ai_triage.at') END) AS last_run
    FROM events e JOIN assets a ON a.asset_id = e.asset_id JOIN tenants tn ON tn.tenant_id = a.tenant_id
    WHERE e.event_type = 'cve_detected' AND json_extract(e.details, '$.shape') = 'package'
      AND e.status IN ('open', 'in_progress') AND e.assigned_to IS NULL
      AND NOT EXISTS (SELECT 1 FROM audit_logs l WHERE l.target_entity = e.event_id AND l.action_type = 'alert_update' AND l.user_id IS NOT NULL)
    GROUP BY tn.tenant_id, tn.name ORDER BY waiting DESC`)
  const days = (iso: unknown) => (iso ? `${Math.max(0, Math.round((Date.now() - new Date(String(iso)).getTime()) / 86400000))}d` : '-')
  console.log(`${t}: open package alerts waiting for an offline AI triage\n`)
  console.log(`  ${'tenant'.padEnd(26)} ${'id'.padEnd(36)} ${'waiting'.padStart(7)} ${'of open'.padStart(7)}  oldest  last run`)
  for (const r of rows) {
    console.log(`  ${String(r.name).slice(0, 26).padEnd(26)} ${String(r.tenant_id).padEnd(36)} ${String(r.waiting).padStart(7)} ${String(r.open_alerts).padStart(7)}  ${days(r.oldest_waiting).padStart(6)}  ${r.last_run ? String(r.last_run).slice(0, 10) : 'never'}`)
  }
  if (rows.length === 0) console.log('  none: no open, untouched package alerts')
  const mc = query<Record<string, unknown>>(t, `
    SELECT external_id, title, created_at, COALESCE(json_extract(source_meta, '$.cve_count'), 0) AS cves, COALESCE(json_extract(source_meta, '$.ioc_count'), 0) AS iocs,
      COALESCE(json_extract(source_meta, '$.affected_lines'), json_extract(source_meta, '$.products'), '[]') AS lines
    FROM ti_events WHERE origin = 'mycert' ORDER BY published_at DESC`)
  // nothing can flag a device for these: no CVE, no indicator, and no affected line naming a program the R12 rules know
  const dark = mc.filter((r) => Number(r.iocs) === 0 && isUnmatchable(Number(r.cves), json<string[]>(r.lines) ?? [], undefined, String(r.title)))
  const newest = mc.map((r) => String(r.created_at ?? '')).sort().at(-1)
  console.log(`\nMyCERT advisories stored: ${mc.length}, newest ${newest ? newest.slice(0, 10) : '-'}`)
  console.log(`  that can flag no device (no CVE, no indicator, no program in src/data/advisoryProducts.json): ${dark.length}`)
  for (const r of dark.slice(0, 15)) console.log(`    ${String(r.external_id).padEnd(16)} ${String(r.title).slice(0, 90)}`)
  if (dark.length > 15) console.log(`    ... ${dark.length - 15} more`)
  if (dark.length) console.log('  Read them: a product with versions is a candidate for src/data/advisoryProducts.json; best-practice notices need nothing.')
  console.log(`\nTo triage a tenant: npm run ai-triage -- export --target ${t} --tenant <id>   (only the waiting alerts are exported)`)
}

if (cmd === 'export') await exportRun()
else if (cmd === 'status') statusRun()
else if (cmd === 'import') await importRun()
else if (cmd === 'evaluate') evaluateRun()
else if (cmd === 'knowledge') knowledgeRun()
else die('usage: ai-triage status|export|import|evaluate|knowledge ... (see the top of scripts/ai-triage.ts)')
