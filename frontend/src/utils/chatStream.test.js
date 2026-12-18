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

import { proposalExpiresAt } from './chatStream.js'

test('a proposal card expires expires_in seconds after it arrived, else after its chat message', () => {
  assert.equal(proposalExpiresAt({ received_at: 1000, expires_in: 600 }, 5), 1000 + 600_000)
  assert.equal(proposalExpiresAt({ expires_in: 600 }, 2000), 2000 + 600_000)
  assert.equal(proposalExpiresAt({ expires_in: 600 }, undefined), null)
  assert.equal(proposalExpiresAt({ received_at: 1000 }, 5), null)
  assert.equal(proposalExpiresAt({ received_at: 1000, expires_in: 0 }, 5), null)
  assert.equal(proposalExpiresAt(null, 5), null)
})

test('a streamed proposal is stamped with its arrival time', async () => {
  const before = Date.now()
  let last
  await readChatStream(new Response(`data: ${JSON.stringify({ proposal: { type: 'resolve_advisory', confirm_token: 't', expires_in: 600 } })}\n\ndata: ${JSON.stringify({ sources: [] })}\n\n`), (u) => { last = u })
  assert.ok(last.proposals[0].received_at >= before && last.proposals[0].received_at <= Date.now())
  assert.equal(last.proposals[0].expires_in, 600)
})
