import test from 'node:test'
import assert from 'node:assert/strict'
import { KNOWLEDGE, entryProblems, searchKnowledge } from './knowledge'

// 9 Dec 2026: "which licences in my SBOM are risky for a commercial product, GPL or MIT?" found no entry
// saying what copyleft and permissive (non-copyleft) licences mean.
const copyleft = () => KNOWLEDGE.find(e => e.tags.includes('copyleft'))

test('copyleft: an entry explains copyleft and permissive licences', () => {
  const e = copyleft()
  assert.ok(e, 'no entry tagged copyleft')
  assert.equal(entryProblems(e), null)
  assert.match(e.guidance, /copyleft/i)
  assert.match(e.guidance, /permissive/i)
  assert.match(e.guidance, /proprietary/i)
})

test('copyleft: the commercial licence question finds it', () => {
  const hits = searchKnowledge('Which open-source licences in my SBOM are risky for a commercial product, GPL or MIT?', [], 4)
  assert.ok(hits.some(h => h.tags.includes('copyleft')), hits.map(h => h.id).join(','))
})
