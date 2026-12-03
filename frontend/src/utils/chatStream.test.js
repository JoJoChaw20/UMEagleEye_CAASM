import test from 'node:test'
import assert from 'node:assert/strict'
import { readChatStream, titleFor, modelOptionText, CUT_OFF_TEXT, STOPPED_TEXT, TIMEOUT_TEXT } from './chatStream.js'

const ev = (o) => `data: ${typeof o === 'string' ? o : JSON.stringify(o)}\n\n`
const res = (text) => new Response(text)

async function read(text) {
  let last = null
  const out = await readChatStream(res(text), (s) => { last = s })
  return { out, last }
}

test('readChatStream: a full answer is complete, with content, model and notices', async () => {
  const { out, last } = await read(
    ev({ tool: { name: 'search_graph', status: 'running' } }) +
    ev({ token: 'web-01 runs Ubuntu. [S1]' }) +
    ev({ model: { id: 'groq:gpt-oss-20b', label: 'GPT-OSS 20B (Groq)' }, notices: ['Switched from A to B: the free daily limit was reached.'] }) +
    ev({ sources: [{ ref: 'S1', key: 'asset:web-01', title: 'web-01', type: 'asset' }], kind: 'system' }) +
    ev('[DONE]'),
  )
  assert.equal(out.complete, true)
  assert.equal(last.content, 'web-01 runs Ubuntu. [S1]')
  assert.equal(last.model.id, 'groq:gpt-oss-20b')
  assert.deepEqual(last.notices, ['Switched from A to B: the free daily limit was reached.'])
  assert.equal(last.sources.length, 1)
})

test('readChatStream: a stream that ends after the text but before the sources is not complete', async () => {
  const { out, last } = await read(ev({ token: 'web-01 runs' }))
  assert.equal(out.complete, false)
  assert.equal(last.content, 'web-01 runs')
})

test('readChatStream: a malformed chunk is skipped and [DONE] stops reading', async () => {
  const { out, last } = await read(ev('{not json') + ev({ token: 'ok' }) + ev({ sources: [] }) + ev('[DONE]') + ev({ token: ' after' }))
  assert.equal(out.complete, true)
  assert.equal(last.content, 'ok')
})

test('readChatStream: an error event is an answer that ended, not a cut-off', async () => {
  const { out, last } = await read(ev({ error: 'The assistant failed. Please try again.' }) + ev('[DONE]'))
  assert.equal(out.complete, true)
  assert.equal(last.error, 'The assistant failed. Please try again.')
})

test('titleFor: the CVE id, or the first four words', () => {
  assert.deepEqual(titleFor('Critical CVE-2026-1234 in OpenSSL on web-01'), { name: 'CVE-2026-1234', category: 'CVE Vulnerability', emoji: '🔴' })
  assert.equal(titleFor('Open RDP port exposed to the internet').name, 'Open RDP port exposed')
  assert.equal(titleFor('').name, 'Security Advisory')
})

test('the messages for an unfinished answer', () => {
  assert.equal(CUT_OFF_TEXT, 'The answer was cut off. Please try again.')
  assert.equal(STOPPED_TEXT, 'Stopped.')
  assert.equal(TIMEOUT_TEXT, 'The assistant took too long. Please try again.')
})

test('modelOptionText: about how many AI answers are left today, or why the model is unavailable', () => {
  assert.equal(modelOptionText({ label: 'GPT-OSS 20B (Cloudflare)', available: true, left_estimate: 23 }), 'GPT-OSS 20B (Cloudflare) · about 23 AI answers left today')
  assert.equal(modelOptionText({ label: 'X', available: true, left_estimate: 1 }), 'X · about 1 AI answer left today')
  assert.equal(modelOptionText({ label: 'X', available: false, reason: 'daily_limit', left_estimate: 0 }), 'X · free daily limit reached')
  assert.equal(modelOptionText({ label: 'X', available: false, reason: 'cooling_down', left_estimate: 0 }), 'X · busy, try again later')
  assert.equal(modelOptionText({ label: 'X', available: true, left_estimate: null }), 'X')
})
