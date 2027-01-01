// A contract question ("when does our contract end?", "how do I extend our contract?") is about this organisation's
// account with UMEagleEye: it goes to the grounded path with get_contract, whatever the sorter says (staging, 1 Jan
// 2027: both were sorted "neither" and refused).
import test from 'node:test'
import assert from 'node:assert/strict'
import { asksContract } from './agent'
import { CLASSIFY_PROMPT } from './guard'

test('asksContract: the organisation\'s contract, renewal or extension; not other extensions', () => {
  for (const q of [
    'When does our contract end, and what happens if we do not renew?', 'How do I extend our contract?',
    'Is our subscription expiring?', 'How do I renew our UMEagleEye service?', 'Bila kontrak kami tamat?',
    'Will our organisation be deleted when the contract ends?', 'contract status',
  ]) assert.ok(asksContract(q), q)
  for (const q of [
    'How do I extend a VLAN across switches?', 'Should we renew our TLS certificate?', 'What is a smart contract vulnerability?',
    'How long should we keep log retention?',
  ]) assert.equal(asksContract(q), false, q)
})

test('the sorter is told that the organisation\'s contract is a UMEagleEye question', () => {
  assert.match(CLASSIFY_PROMPT, /contract/)
})
