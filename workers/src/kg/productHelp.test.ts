// Product help: how UMEagleEye itself works, for the chat's search_knowledge. The numbers in the text are pinned to
// the code that holds them, so an entry cannot drift from what the product does.
import test from 'node:test'
import assert from 'node:assert/strict'
import { PRODUCT_HELP, helpProblems, searchProductHelp } from './productHelp'
import { SLA_DEFAULTS } from '../lib/alertRank'
import { computeRiskScore } from '../lib/riskScore'
import { FEED_FRESH_DAYS } from '../services/threatIntel'
import { SBOM_STALE_HOURS } from '../lib/sbomCoverage'

const byTag = (t: string) => { const e = PRODUCT_HELP.find(x => x.tags.includes(t)); assert.ok(e, `no entry tagged ${t}`); return e! }
const has = (text: string, phrase: string) => assert.match(text, new RegExp(`\\b${phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`), phrase)

test('entries follow the product-help rules', () => {
  assert.ok(PRODUCT_HELP.length >= 12 && PRODUCT_HELP.length <= 20, `got ${PRODUCT_HELP.length}`)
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

test('the freshness and SBOM entries state the windows the code uses', () => {
  const fresh = byTag('freshness').guidance
  has(fresh, `${FEED_FRESH_DAYS.ip} days`)
  has(fresh, `${FEED_FRESH_DAYS.domain} days`)
  has(byTag('sbom-pipeline').guidance, `${SBOM_STALE_HOURS} hours`)
})

test('product questions find the right entry', () => {
  for (const [q, tag] of [['how does UMEagleEye calculate the risk score', 'risk-score'], ['why is this alert P1', 'priority'], ['what is rule R12', 'rules'],
    ['why did this indicator stop alerting', 'freshness'], ['is the baseline score RMiT compliance', 'baseline'], ['how is the SLA deadline set', 'sla-defaults'],
    ['how does the AI triage close alerts', 'ai-triage'], ['when is the monthly report made', 'monthly-report']] as const)
    assert.ok(searchProductHelp(q).some(e => e.tags.includes(tag)), q)
  assert.deepEqual(searchProductHelp('how do I harden ssh on ubuntu'), [])
})
