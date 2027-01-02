// Topic scope (docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md section 6): the chatbot answers
// about UMEagleEye, the company's data and security knowledge only, and a classifier that fails falls closed.
import test from 'node:test'
import assert from 'node:assert/strict'
import { CLASSIFY_AGAIN, CLASSIFY_PROMPT, classify, hasTopicWord, type ModelCall } from './guard'

const reply = (text: string) => ({ text, toolCalls: [], truncated: false })

test('classify: an unclear label is asked for once more and the clear answer wins', async () => {
  const answers = ['The label is: general', 'general']
  let n = 0
  const ai: ModelCall = async (m) => {
    n++
    if (n === 2) {
      assert.equal(m[m.length - 1]!.content, CLASSIFY_AGAIN)
      assert.equal(m[m.length - 2]!.content, 'The label is: general', 'the unclear reply is shown back')
    }
    return reply(answers.shift()!)
  }
  assert.equal(await classify(ai, 'What is a CVE?'), 'general')
  assert.equal(n, 2)
})

test('classify: a clear label is not asked for again', async () => {
  let n = 0
  assert.equal(await classify(async () => { n++; return reply('general') }, 'What is a CVE?'), 'general')
  assert.equal(n, 1)
})

test('classify: a thrown first call is asked once more with no assistant turn', async () => {
  let n = 0
  const ai: ModelCall = async (m) => {
    n++
    if (n === 1) throw new Error('down')
    assert.equal(m.length, 3)
    assert.equal(m[2]!.content, CLASSIFY_AGAIN)
    return reply('neither')
  }
  assert.equal(await classify(ai, 'is CVE-2024-3094 on my servers?'), 'neither')
})

test('classify: two failures fall back to the word check: no allowed word is neither', async () => {
  let n = 0
  const boom: ModelCall = async () => { n++; throw new Error('down') }
  assert.equal(await classify(boom, 'where is the nearest ayam gepuk near me'), 'neither')
  assert.equal(n, 2)
  assert.equal(await classify(async () => reply('hmm'), 'a recipe for pasta'), 'neither')
})

test('classify: two failures on an on-topic question go through as system', async () => {
  assert.equal(await classify(async () => { throw new Error('down') }, 'is CVE-2024-3094 on my servers?'), 'system')
  assert.equal(await classify(async () => reply('hmm'), 'what is CAASM?'), 'system')
})

test('hasTopicWord: security and UMEagleEye words only', () => {
  for (const q of ['is CVE-2024-3094 on my servers?', 'what is CAASM?', 'PDPA breach notice', 'serangan ransomware', 'how does UMEagleEye scan?', 'MITRE ATT&CK T1190', 'ISO 27001 controls'])
    assert.equal(hasTopicWord(q), true, q)
  for (const q of ['where is the nearest ayam gepuk near me', 'weather in KL tomorrow', 'my trip to the airport', 'write a poem about cats', 'ipsum lorem', 'reportable'])
    assert.equal(hasTopicWord(q), false, q)
})

test('the classify prompt names the allowed areas and the off-topic examples', () => {
  assert.match(CLASSIFY_PROMPT, /threat intelligence/)
  assert.match(CLASSIFY_PROMPT, /CAASM/)
  assert.match(CLASSIFY_PROMPT, /RMiT, PDPA, ISO 27001/)
  assert.match(CLASSIFY_PROMPT, /food, places, weather/)
})
