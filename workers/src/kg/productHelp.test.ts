// Product help: how UMEagleEye itself works, for the chat's search_knowledge. The numbers in the text are pinned to
// the code that holds them, so an entry cannot drift from what the product does.
import test from 'node:test'
import assert from 'node:assert/strict'
import { PRODUCT_HELP, helpProblems, searchProductHelp } from './productHelp'
import { SLA_DEFAULTS, baseScore, tierOf } from '../lib/alertRank'
import { computeRiskScore } from '../lib/riskScore'
import { FEED_FRESH_DAYS } from '../services/threatIntel'
import { SBOM_STALE_HOURS } from '../lib/sbomCoverage'
import { readFileSync } from 'node:fs'
import { ACTIONS, ACTION_BY_KEY, ACTION_KEYS, GROUPS, PRESETS, decide } from '../lib/actions'
import { analystAccess, accessFor } from './access'
import { MAX_EXTRA_CARD_NETWORKS } from '../lib/endpointInventory'
import { MAX_WEEKLY_PREFIX } from '../services/discoverySensor'
import { weekRange } from '../lib/weekly'
import { reportTitle } from '../../../frontend/src/utils/reportTitle.js'

const byTag = (t: string) => { const e = PRODUCT_HELP.find(x => x.tags.includes(t)); assert.ok(e, `no entry tagged ${t}`); return e! }
const has = (text: string, phrase: string) => assert.match(text, new RegExp(`\\b${phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`), phrase)

test('entries follow the product-help rules', () => {
  assert.ok(PRODUCT_HELP.length >= 12 && PRODUCT_HELP.length <= 30, `got ${PRODUCT_HELP.length}`)
  for (const e of PRODUCT_HELP) assert.equal(helpProblems(e), null, e.id)
  PRODUCT_HELP.forEach((e, i) => assert.equal(e.id, `ph-${String(i + 1).padStart(3, '0')}`))
  assert.equal(helpProblems({ id: 'ph-1', title: 't', tags: ['a'], guidance: 'g', where: 'w' }), 'ph-1: bad id')
  assert.match(String(helpProblems({ id: 'ph-099', title: 't', tags: ['a'], guidance: 'see https://x.test', where: 'w' })), /link/)
  assert.match(String(helpProblems({ id: 'ph-099', title: 't', tags: ['a'], guidance: 'g', where: '' })), /where/)
})

test('the SLA entry states the defaults the code uses, and that BOD 26-04 replaced BOD 22-01', () => {
  const g = byTag('sla-defaults').guidance
  has(g, `${SLA_DEFAULTS.compromise} hours`)
  for (const k of ['kev_exposed', 'kev', 'critical', 'high', 'medium', 'low', 'review'] as const) has(g, `${SLA_DEFAULTS[k] / 24} days`)
  for (const k of ['ack_p1', 'ack_p2', 'ack_p3', 'ack_p4'] as const) has(g, `${SLA_DEFAULTS[k]} hour${SLA_DEFAULTS[k] === 1 ? '' : 's'}`)
  assert.match(g, /BOD 22-01/)
  assert.match(g, /BOD 26-04/)
})

test('the risk-score entry states the weights computeRiskScore uses', () => {
  const f = (c: number, e: number, k: number, t: boolean) => computeRiskScore(c, e, k, t)
  const g = byTag('risk-score').guidance
  has(g, ((f(1, 0, 1, false) - f(0, 0, 1, false)) / 10).toFixed(2))      // CVSS 0.40
  has(g, ((f(0, 1, 1, false) - f(0, 0, 1, false)) / 100).toFixed(2))     // EPSS 0.35
  has(g, ((f(0, 0, 2, false) - f(0, 0, 1, false)) / 10).toFixed(2))      // criticality 0.15
  has(g, `${f(0, 0, 1, true) - f(0, 0, 1, false)} points`)              // threat intel +10
})

test('the risk-score entry states how a package alert\'s score is changed after the formula', () => {
  const g = byTag('risk-score').guidance
  const pkg = (details: Record<string, unknown>, score = 80) => baseScore({ type: 'cve_detected', severity: 'high', compositeRiskScore: score, criticality: null, details: { shape: 'package', ...details } } as never)
  assert.equal(pkg({ fixable_count: 0 }), 40)
  assert.match(g, /halved/)                                                                  // no fix yet, or an AI "unlikely" verdict
  has(g, `at least ${pkg({ malware: true, malware_scope: 'version' }, 0)}`)                  // malware floor 90
  has(g, `at least ${pkg({ ai_triage: { exploitability: 'likely', confidence: 'high' } }, 10)}`) // AI likely, high: 85
  has(g, `or ${pkg({ ai_triage: { exploitability: 'likely', confidence: 'medium' } }, 10)}`)     // AI likely, medium: 70
})

test('the AI triage entry says what the ranking does with an unlikely verdict of medium or low confidence', () => {
  const unlikely = (confidence: string) => tierOf({ type: 'cve_detected', severity: 'high', details: { ai_triage: { exploitability: 'unlikely_on_this_host', confidence } } } as never)
  assert.equal(unlikely('medium'), 4)
  assert.equal(unlikely('low'), 4)
  assert.match(byTag('ai-triage').guidance, /medium or low confidence[^.]*P4/)
})

test('the freshness and SBOM entries state the windows the code uses', () => {
  const fresh = byTag('freshness').guidance
  has(fresh, `${FEED_FRESH_DAYS.ip} days`)
  has(fresh, `${FEED_FRESH_DAYS.domain} days`)
  has(byTag('sbom-pipeline').guidance, `${SBOM_STALE_HOURS} hours`)
})

test('the roles entry states the catalog and preset sizes the code holds', () => {
  const g = byTag('presets').guidance
  has(g, `${ACTION_KEYS.length} actions in ${GROUPS.length} groups`)
  const size = (k: string) => PRESETS.find(p => p.key === k)!.actions.length
  has(g, `Viewer (${size('viewer')} actions`)
  has(g, `Analyst (${size('analyst')}`)
  has(g, `Operator (${size('operator')}`)
  // the Platform Superadmin views but never changes; the Tenant Superadmin holds every action of its tenant
  assert.ok(ACTIONS.every(a => decide({ role: 'superadmin', actions: [] }, a.key).ok === a.readOnly))
  assert.ok(ACTIONS.every(a => decide({ role: 'tenant_superadmin', tenantId: 't', actions: [] }, a.key).ok))
  assert.ok(PRESETS.find(p => p.key === 'viewer')!.actions.every(k => ACTION_BY_KEY[k].readOnly), 'the Viewer preset changes nothing')
})

test('the task entry names what each preset holds, and every high-impact action is in no preset', () => {
  const g = byTag('high-impact').guidance
  const holds = (preset: string, k: string) => (PRESETS.find(p => p.key === preset)!.actions as readonly string[]).includes(k)
  assert.deepEqual([...ACTION_BY_KEY['advisory.close_via_chat'].requires].sort(), ['advisory.update', 'chatbot.use'])
  assert.ok(holds('analyst', 'advisory.close_via_chat') && holds('operator', 'advisory.close_via_chat') && !holds('viewer', 'advisory.close_via_chat'))
  assert.ok(holds('operator', 'scan.active.run') && !holds('analyst', 'scan.active.run'))
  const high = ACTIONS.filter(a => a.impact === 'high')
  assert.equal(high.length, 12)
  for (const a of high) for (const p of PRESETS) assert.ok(!holds(p.key, a.key), `${a.key} in ${p.key}`)
  for (const p of PRESETS) assert.ok(!holds(p.key, 'breach.view'), `breach.view in ${p.key}`)
  for (const phrase of ['deleting or merging assets', 'deleting SBOMs, reports or threat events', 'clearing software inventory', 'enrolling agents',
    'replacing agent keys', 'updating or removing agents', 'threat sightings', 'recording breaches', 'View the breach register']) has(g, phrase)
})

test('the assistant entry matches kg/access.ts', () => {
  const g = byTag('counts-only').guidance
  has(g, 'five view actions')
  const viewer = { role: 'tenant_user', tenantId: 't', actions: PRESETS.find(p => p.key === 'viewer')!.actions }
  assert.equal(analystAccess(viewer), true)
  for (const k of ['asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'])
    assert.equal(analystAccess({ ...viewer, actions: viewer.actions.filter(a => a !== k) }), false, k)
  assert.equal(accessFor(viewer).breach, false)
  assert.equal(accessFor({ ...viewer, actions: [...viewer.actions, 'breach.view'] }).breach, true)
  assert.equal(accessFor({ role: 'tenant_user', tenantId: null, actions: [] }).none, true)
  assert.equal(accessFor({ role: 'superadmin', actions: [] }).platform, true)
  assert.equal(accessFor(viewer).platform, false)
})

test('the discovery and SBOM schedule entries state the numbers the agent and Worker use', () => {
  const disc = byTag('discovery-sensor').guidance
  const config = readFileSync('../agent-gui/eagleeye/config.py', 'utf8')
  const inv = Number(/inventory_interval: int = (\d+)/.exec(config)?.[1])
  has(disc, `${inv / 3600} hours`)
  has(disc, `up to ${MAX_EXTRA_CARD_NETWORKS} further networks`)
  has(disc, (2 ** (32 - MAX_WEEKLY_PREFIX)).toLocaleString('en-US'))

  const g = byTag('sbom-schedule').guidance
  const service = readFileSync('../agent-gui/eagleeye/service.py', 'utf8')
  const sbom = readFileSync('../agent-gui/eagleeye/sbom.py', 'utf8')
  const num = (src: string, re: RegExp) => { const m = re.exec(src); assert.ok(m, String(re)); return Number(m![1]) * Number(m![2] ?? 1) }
  assert.equal(num(config, /sbom_interval: int = (\d+)/), 86400)                   // once a day
  has(g, `${num(service, /SBOM_FIRST_DELAY = (\d+) \* (\d+)/) / 60} minutes after the agent starts`)
  has(g, `${num(service, /SBOM_RESUME_DELAY = (\d+)/) / 60} minutes after the agent starts`)
  assert.equal(num(sbom, /WEEK_SECONDS = (\d+) \* (\d+)/), 7 * 86400)               // the weekly full run
  has(g, `${num(sbom, /SYFT_TIMEOUT = (\d+) \* (\d+)/) / 60} minutes for a daily run`)
  has(g, `${num(sbom, /SYFT_FULL_TIMEOUT = (\d+) \* (\d+)/) / 60} for a full one`)
})

test('the change-alert entry follows the drift schedule and the reports entry the file names', () => {
  has(byTag('config-change').guidance, 'every 6 hours')
  assert.match(readFileSync('src/cron/triggers.ts', 'utf8'), /'0 \*\/6 \* \* \*':\s*'drift-audit'/)
  assert.match(readFileSync('src/services/drift.ts', 'utf8'), /Packages are not compared/)
  const title = reportTitle(`weekly_${weekRange('2026-12-21')}_e0322546.pdf`)
  assert.equal(title, 'Weekly Summary · 21–27 Dec 2026')
  assert.ok(byTag('weekly-report').guidance.includes(title))
  assert.equal(reportTitle('weekly_2026-W52_e0322546.pdf'), title)
})

test('product questions find the right entry', () => {
  for (const [q, tag] of [['how does UMEagleEye calculate the risk score', 'risk-score'], ['why is this alert P1', 'priority'], ['what is rule R12', 'rules'],
    ['why did this indicator stop alerting', 'freshness'], ['is the baseline score RMiT compliance', 'baseline'], ['how is the SLA deadline set', 'sla-defaults'],
    ['how does the AI triage close alerts', 'ai-triage'], ['when is the monthly report made', 'monthly-report'],
    ['what can a viewer do', 'presets'], ['what roles and permissions are there', 'rbac'], ['which permission do I need to close an advisory from the chat', 'close-advisory'],
    ['what can the platform superadmin see in the assistant', 'counts-only'], ['how does the discovery sensor find devices', 'discovery-sensor'],
    ['how is a device identified', 'identification'], ['why are two assets marked as duplicate', 'duplicate'],
    ['when does the agent run the weekly full SBOM', 'sbom-schedule'], ['why did the SBOM run again after a restart', 'sbom-schedule'],
    ['what does a config_change alert mean', 'config-change'], ['what is a version_downgrade alert', 'version-downgrade'],
    ['why are there no new_package alerts', 'new-package'], ['how is the weekly report named', 'weekly-report']] as const)
    assert.ok(searchProductHelp(q).some(e => e.tags.includes(tag)), q)
  assert.deepEqual(searchProductHelp('how do I harden ssh on ubuntu'), [])
})

test('the contract entries state the rule the code holds (frontend/src/utils/tenantContract.js)', async () => {
  const { CONTRACT_RULE } = await import('../../../frontend/src/utils/tenantContract.js')
  const rule = byTag('contract').guidance
  has(rule, `${CONTRACT_RULE.noticeDays} days before`)
  has(rule, `${CONTRACT_RULE.graceDays} days after`)
  has(rule, `${CONTRACT_RULE.deleteAfterDays} days after`)
  assert.match(rule, /no end date/i)
  const ext = byTag('contract-extension').guidance
  assert.match(ext, /Request extension/)
  assert.match(ext, /no payment|takes no payment/i)
  has(ext, `${CONTRACT_RULE.deletionWaitDays} days`)
  assert.equal(searchProductHelp('when does our contract end and what happens after')[0]?.tags.includes('contract'), true)
  assert.equal(searchProductHelp('how do I request a contract extension')[0]?.tags.includes('contract-extension'), true)
})

test('the fix check entry states the numbers the learning sweep uses (playbooks/learn.ts, lib/alertRank.ts)', async () => {
  const { CAME_BACK_DAYS, NOTICE_DAYS } = await import('../playbooks/learn')
  const { FIX_FAILED_BUMP } = await import('../lib/alertRank')
  const { MAX_ACTIVE_RUNS_PER_TENANT } = await import('../playbooks/logic')
  const g = byTag('fix-check').guidance
  has(g, `${CAME_BACK_DAYS} days`)
  has(g, `${FIX_FAILED_BUMP} points`)
  has(g, `${MAX_ACTIVE_RUNS_PER_TENANT} fix checks`)
  has(g, `${NOTICE_DAYS} days`)
  assert.match(g, /approv/i, 'a person still approves closing')
  assert.equal(searchProductHelp('why did a fix check start by itself')[0]?.tags.includes('fix-check'), true)
  assert.equal(searchProductHelp('the problem came back after the fix')[0]?.tags.includes('fix-check'), true)
})

test('the knowledge entry states the self-correction rules (knowledge/selfCorrect.ts) and names no review page', async () => {
  const { FEEDBACK_MIN_USERS, RECHECK_LIMIT, RECHECK_DAYS } = await import('../knowledge/selfCorrect')
  const { REMOVED_DAYS } = await import('../knowledge/autoLearn')
  const e = PRODUCT_HELP.find(x => x.id === 'ph-026')!
  has(e.guidance, `${FEEDBACK_MIN_USERS} different users`); has(e.guidance, `${RECHECK_LIMIT} entries`)
  has(e.guidance, `${RECHECK_DAYS} days`); has(e.guidance, `${REMOVED_DAYS} days`)
  assert.doesNotMatch(`${e.guidance} ${e.where}`, /review page|Knowledge review/i)
  assert.equal(searchProductHelp('how does the chatbot remove wrong knowledge')[0]?.id, 'ph-026')
})
