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
