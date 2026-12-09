import { test } from 'node:test'
import assert from 'node:assert/strict'
import { KNOWLEDGE, entryProblems, searchKnowledge } from './knowledge'

const NEW = () => KNOWLEDGE.filter(e => Number(e.id.slice(3)) >= 193)
const top = (q: string, n = 4) => searchKnowledge(q, [], n)

test('expansion 2 batch A: ten entries on ransomware, backup, phishing, email and log4j follow the rules', () => {
  const a = NEW().filter(e => Number(e.id.slice(3)) <= 202)
  assert.equal(a.length, 10)
  for (const e of a) assert.equal(entryProblems(e), null)
  const n = (t: string) => a.filter(e => e.tags.includes(t)).length
  assert.ok(n('ransomware') >= 2 && n('backup') >= 2 && n('phishing') >= 2 && n('email') >= 3 && n('log4j') >= 1)
  for (const t of ['spf', 'dkim', 'dmarc']) assert.ok(n(t) >= 1, t)
  assert.equal(new Set(KNOWLEDGE.map(e => e.id)).size, KNOWLEDGE.length)
})

test('expansion 2 batch A: the questions find them', () => {
  assert.ok(top('how do we recover from ransomware without paying').some(e => e.tags.includes('ransomware')))
  assert.ok(top('offline immutable backups tested restore').some(e => e.tags.includes('backup') && Number(e.id.slice(3)) >= 193))
  assert.ok(top('set up DMARC SPF DKIM for our email domain', 3).some(e => e.tags.includes('dmarc')))
  assert.ok(top('how can staff spot a phishing email').some(e => e.tags.includes('phishing')))
  assert.ok(top('is log4shell CVE-2021-44228 still a risk').some(e => e.tags.includes('log4j')))
})
