// The entries added on 24 Dec 2026 for the chat's SLA, threat-intel, SBOM and compliance answers (kb-233 on).
import test from 'node:test'
import assert from 'node:assert/strict'
import { KNOWLEDGE, entryProblems, searchKnowledge } from './knowledge'

const added = KNOWLEDGE.filter(e => Number(e.id.slice(3)) >= 233 && Number(e.id.slice(3)) <= 257)

test('the added entries follow the knowledge-base rules', () => {
  assert.ok(added.length >= 25 && added.length <= 35, `got ${added.length}`)
  for (const e of added) assert.equal(entryProblems(e), null, e.id)
})

test('each new topic has enough entries', () => {
  const n = (t: string) => KNOWLEDGE.filter(e => e.tags.includes(t)).length
  assert.ok(n('iso27001') >= 3, `iso27001 ${n('iso27001')}`)
  assert.ok(n('mycert') >= 1)
  assert.ok(n('threat-intel') >= 5, `threat-intel ${n('threat-intel')}`)
  assert.ok(n('sla') >= 6, `sla ${n('sla')}`)
  assert.ok(n('sbom') >= 6, `sbom ${n('sbom')}`)
})

test('the ISO threat-intelligence entry quotes ISO/IEC 27002:2022 5.7: relevant, insightful, contextual and actionable', () => {
  const g = KNOWLEDGE.find(e => e.id === 'kb-244')!.guidance
  assert.match(g, /relevant, insightful, contextual and actionable/)
  assert.doesNotMatch(g, /timely/)
})

test('the right entry is in the top 4 for each new question', () => {
  for (const [q, tag] of [['what is MTTR', 'mttr'], ['traffic light protocol TLP', 'tlp'], ['ISO 27001 statement of applicability', 'iso27001'],
    ['Cyber Security Act 2024 NCII', 'nacsa'], ['what is a MAL- id osv', 'osv'], ['SBOM minimum elements', 'sbom'], ['PCI DSS 6.3.3 patch', 'pci'],
    ['what is MyCERT', 'mycert'], ['why did an old indicator stop alerting', 'ageing'], ['typosquatting npm package', 'typosquatting']] as const)
    assert.ok(searchKnowledge(q, [], 4).some(e => e.tags.includes(tag)), q)
})
