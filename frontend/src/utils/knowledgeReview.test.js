// Plan B: thumbs on a chatbot answer and the Knowledge review page's edits (knowledgeReview.js).
import test from 'node:test'
import assert from 'node:assert/strict'
import { canRate, draftEdits, feedbackBody, parseTags } from './knowledgeReview.js'

const answer = {
  role: 'bot', type: 'ai', ts: 1735689600000, content: 'Restrict SSH [K1].',
  tools: [{ name: 'search_knowledge', status: 'done' }, { name: 'search_knowledge', status: 'done' }, { name: 'lookup_cve', status: 'done' }],
  sources: [{ ref: 'K1', key: 'kb-001', type: 'knowledge', title: 'SSH hardening', url: 'https://www.cisecurity.org/' }],
}

test('feedbackBody sends the rating, the tools used and the refs cited, never the words', () => {
  const b = feedbackBody(answer, 'up')
  assert.deepEqual(b, { answer_key: '1735689600000', rating: 'up', tools: ['search_knowledge', 'lookup_cve'], sources: [{ type: 'knowledge', key: 'kb-001' }] })
  assert.ok(!JSON.stringify(b).includes('Restrict'))
  assert.deepEqual(feedbackBody({ ts: 1, sources: [{ ref: 'S1' }] }, 'down').sources, [], 'a ref without a type or key is left out')
})

test('canRate: only a finished AI answer without an error', () => {
  assert.equal(canRate(answer, false), true)
  assert.equal(canRate(answer, true), false, 'still streaming')
  assert.equal(canRate({ ...answer, error: 'Cut off' }, false), false)
  assert.equal(canRate({ ...answer, type: 'text' }, false), false, 'welcome and notices')
  assert.equal(canRate({ ...answer, content: '' }, false), false)
})

test('the review form sends only what changed, with tags split into words', () => {
  const draft = { title: 'Detect Kerberoasting', tags: ['kerberos', 'active-directory'], guidance: 'Alert on 4769.' }
  assert.deepEqual(parseTags(' Kerberos, active-directory ,, ad '), ['kerberos', 'active-directory', 'ad'])
  assert.deepEqual(draftEdits(draft, { title: 'Detect Kerberoasting', tags: 'kerberos, active-directory', guidance: 'Alert on 4769.' }), {})
  assert.deepEqual(draftEdits(draft, { title: ' Detect Kerberoasting attacks ', tags: 'kerberos', guidance: 'Alert on 4769.' }), { title: 'Detect Kerberoasting attacks', tags: ['kerberos'] })
})
