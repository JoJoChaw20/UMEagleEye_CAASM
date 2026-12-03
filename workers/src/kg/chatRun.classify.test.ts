import test from 'node:test'
import assert from 'node:assert/strict'
import { classify, type ModelCall } from './guard'
import { withLabelRetry } from './chatRun'

const reply = (text: string) => ({ text, toolCalls: [], truncated: false })

test('classify: an unreadable label is asked for once more, so a general question is not sent to the company-data path', async () => {
  const sent: number[] = []
  const answers = ['The label is: general', 'general']
  const ai: ModelCall = async (messages) => { sent.push(messages.length); return reply(answers.shift() ?? '') }
  assert.equal(await classify(withLabelRetry(ai), 'What is a CVE?'), 'general')
  assert.equal(sent.length, 2)
})

test('classify: a clear label is not asked for again', async () => {
  let calls = 0
  const ai: ModelCall = async () => { calls++; return reply('general') }
  assert.equal(await classify(withLabelRetry(ai), 'What is a CVE?'), 'general')
  assert.equal(calls, 1)
})

test('classify: still unreadable after the second ask: the strict company-data path', async () => {
  let calls = 0
  const ai: ModelCall = async () => { calls++; return reply('hmm') }
  assert.equal(await classify(withLabelRetry(ai), 'x'), 'system')
  assert.equal(calls, 2)
})
