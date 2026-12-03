import test from 'node:test'
import assert from 'node:assert/strict'
import { generalAnswerProblems } from './guard'

const h = '‑' // the non-breaking hyphen GPT-OSS writes

test('general check: a format placeholder is not a record id', () => {
  assert.deepEqual(generalAnswerProblems(`Format: CVE${h}YYYY${h}NNNNN, for example CVE-2021-44228.`), [])
  assert.deepEqual(generalAnswerProblems('IDs look like CVE-YYYY-NNNN or GHSA-xxxx-xxxx-xxxx.'), [])
})

test('general check: a private address in a general answer is still refused', () => {
  assert.ok(generalAnswerProblems('Your server 10.0.0.5 is exposed.').length > 0)
})
