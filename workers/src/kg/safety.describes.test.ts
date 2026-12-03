import test from 'node:test'
import assert from 'node:assert/strict'
import { unsafeRecommendations } from './safety'

// "<asset> exposes <service> to the internet" reports a finding. The third-person "exposes" never tells
// anyone to do it; the advice forms ("expose", "exposing") are still caught.
test('safety: a finding that a device exposes a service to the internet is not advice', () => {
  assert.deepEqual(unsafeRecommendations('- **`DESKTOP-8RMHVMR`** – Exposes NetBIOS (139) and SMB (445) to the internet. This violates the baseline rule.'), [])
  assert.deepEqual(unsafeRecommendations('The web server exposes port 8080 to the internet without HTTPS.'), [])
})

test('safety: advice to expose a service to the internet is still caught', () => {
  assert.deepEqual(unsafeRecommendations('Expose port 445 to the internet so the branch office can reach it.'), ['opens a port to any address'])
  assert.deepEqual(unsafeRecommendations('Try exposing RDP to the internet for remote staff.'), ['opens a port to any address'])
  assert.deepEqual(unsafeRecommendations('Allow 3389 from anywhere.'), ['opens a port to any address'])
})
