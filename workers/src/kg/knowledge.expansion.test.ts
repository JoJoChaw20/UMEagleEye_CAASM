import test from 'node:test'
import assert from 'node:assert/strict'
import { KNOWLEDGE, entryProblems, searchKnowledge } from './knowledge'

const TOPICS = ['azure', 'aws', 'pdpa', 'rmit', 'snmp', 'printer', 'iot', 'discovery', 'sbom', 'license', 'incident-response', 'sla']

test('knowledge base has at least 180 entries', () => {
  assert.ok(KNOWLEDGE.length >= 180, `got ${KNOWLEDGE.length}`)
})

test('each expansion topic has at least 3 entries', () => {
  for (const t of TOPICS) {
    const n = KNOWLEDGE.filter(e => e.tags.includes(t)).length
    assert.ok(n >= 3, `${t} has ${n}`)
  }
})

test('ids are unique and the entries added on 2026-12-08 follow the rules', () => {
  assert.equal(new Set(KNOWLEDGE.map(e => e.id)).size, KNOWLEDGE.length)
  for (const e of KNOWLEDGE.filter(x => x.reviewed === '2026-12-08')) assert.equal(entryProblems(e), null)
})

test('PDPA breach question finds a pdpa entry first', () => {
  assert.ok(searchKnowledge('PDPA breach notification commissioner', [], 4)[0]!.tags.includes('pdpa'))
})

test('IMDSv2 question finds an aws entry', () => {
  assert.ok(searchKnowledge('how do I enforce IMDSv2 on EC2', [], 4).some(e => e.tags.includes('aws')))
})

test('kb-004 no longer presents the revoked BOD 22-01 as current', () => {
  const e = KNOWLEDGE.find(x => x.id === 'kb-004')!
  assert.deepEqual(e.tags, ['kev', 'cisa', 'deadline', 'prioritisation'])
  assert.match(e.guidance, /BOD 26-04/)
  assert.match(e.guidance, /BOD 22-01[^.]*(revoked|replaced|superseded)/i)
  assert.equal(/typically two weeks/i.test(e.guidance), false)
  assert.ok(e.guidance.length <= 900, String(e.guidance.length))
  assert.equal(e.source.url, KNOWLEDGE.find(x => x.id === 'kb-188')!.source.url)
  assert.equal(e.reviewed, '2026-12-08')
  assert.equal(entryProblems(e), null)
})

test('R4: scoredKnowledge returns what searchKnowledge returns, in the same order, with scores', async () => {
  const { scoredKnowledge, searchKnowledge: search } = await import('./knowledge')
  for (const q of ['How should I secure SNMP on my switches?', 'CVSS or EPSS', 'port 22 exposed', 'nothing-matches-this-xyz']) {
    const scored = scoredKnowledge(q, [], 5)
    assert.deepEqual(scored.map(r => r.entry.id), search(q, [], 5).map(e => e.id), q)
    for (let i = 1; i < scored.length; i++) assert.ok(scored[i - 1]!.score >= scored[i]!.score)
  }
})
