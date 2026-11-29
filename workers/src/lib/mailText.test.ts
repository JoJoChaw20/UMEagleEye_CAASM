import { test } from 'node:test'
import assert from 'node:assert/strict'
import { MAIL_MS, bilingual } from './mailText'

test('bilingual emails: Malay first, then English, both subjects', () => {
  const out = bilingual({ subject: 'Your MFA was reset', text: 'Your MFA was reset by aisyah.' }, MAIL_MS.mfaReset('aisyah', '2026-12-01'))
  assert.equal(out.subject, 'MFA anda telah ditetapkan semula | Your MFA was reset')
  assert.ok(out.text.startsWith('MFA akaun UMEagleEye anda telah ditetapkan semula oleh aisyah pada 2026-12-01.'))
  assert.ok(out.text.indexOf('English') < out.text.indexOf('Your MFA was reset by aisyah.'))
  assert.deepEqual(bilingual({ subject: 'S', text: 'T' }, undefined), { subject: 'S', text: 'T' })
})

test('every Malay email has a subject and a text, and none is left in English', () => {
  const all = [MAIL_MS.mfaReset('a', 'd'), MAIL_MS.recoveryCodeUsed('d', 2), ...[
    MAIL_MS.transferRequest, MAIL_MS.ownershipChanged, MAIL_MS.ownershipRestored, MAIL_MS.recoveryStarted,
    MAIL_MS.recoveryApproval, MAIL_MS.recoveryHold, MAIL_MS.recoveryStopped].map((f) => f())]
  for (const m of all) {
    assert.ok(m.subject.length > 10 && m.text.length > 30, m.subject)
    assert.doesNotMatch(`${m.subject} ${m.text}`, /\b(the|your|was|has been|please)\b/i, m.subject)
  }
})
