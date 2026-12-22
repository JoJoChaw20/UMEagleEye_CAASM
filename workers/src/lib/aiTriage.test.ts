import test from 'node:test'
import assert from 'node:assert/strict'
import { closeNote, cveSetHash, decide, parseVerdict, type CurrentAlert, type Verdict } from './aiTriage'

const ID = '0009293a-0757-45d4-8c3d-3d1994c71e2a'
const CVES = ['CVE-2026-0002', 'CVE-2026-0001']
const raw = (over: Record<string, unknown> = {}) => ({
  event_id: ID, input_hash: cveSetHash(CVES), exploitability: 'unlikely_on_this_host', justification: 'vulnerable_code_not_present',
  confidence: 'high', reason: 'bpftool does not contain the kernel code these CVEs are in', ...over,
})
const verdict = (over: Record<string, unknown> = {}) => (parseVerdict(raw(over)) as { verdict: Verdict }).verdict
const alert = (over: Partial<CurrentAlert> = {}): CurrentAlert => ({
  eventId: ID, assetId: 'a', status: 'open', cveIds: CVES, kev: false, ctiMatch: false, touchedByPerson: false, ...over,
})
const run = { model: 'Claude Opus 5.5', run: 'r1', at: '2026-12-22T05:00:00.000Z' }

test('the CVE-set fingerprint ignores order and duplicates and changes with the set', () => {
  assert.equal(cveSetHash(['b', 'a', 'a']), cveSetHash(['a', 'b']))
  assert.notEqual(cveSetHash(['a', 'b']), cveSetHash(['a', 'b', 'c']))
  assert.match(cveSetHash([]), /^[0-9a-f]{16}$/)
})

test('only known values pass; text is cleaned and capped', () => {
  assert.ok('verdict' in parseVerdict(raw()))
  for (const [over, why] of [
    [{ exploitability: 'not_affected' }, 'exploitability'], [{ confidence: 'certain' }, 'confidence'],
    [{ justification: 'trust me' }, 'justification'], [{ event_id: "x'; DROP TABLE events" }, 'event_id'],
    [{ input_hash: '' }, 'input_hash'], [{ reason: 'ok' }, 'reason'],
  ] as const) {
    const r = parseVerdict(raw(over))
    assert.ok('error' in r && r.error.includes(why), JSON.stringify(over))
  }
  const long = verdict({ reason: `a\nb${'x'.repeat(500)}`, justification: null })
  assert.equal(long.reason.length, 200)
  assert.ok(!long.reason.includes('\n'))
  assert.equal(long.justification, null)
})

test('a high-confidence "unlikely" closes; medium, likely and review only mark', () => {
  const close = decide(verdict(), alert(), run)
  assert.equal(close.kind, 'close')
  if (close.kind === 'close') {
    assert.deepEqual([close.triage.closed, close.triage.cve_count, close.triage.model], [true, 2, 'Claude Opus 5.5'])
    assert.match(closeNote(close.triage), /^AI triage \(offline, Claude Opus 5\.5\): unlikely to be exploitable on this host\. bpftool/)
  }
  for (const over of [{ confidence: 'medium' }, { exploitability: 'likely', justification: null }, { exploitability: 'needs_review', justification: null }]) {
    const act = decide(verdict(over), alert(), run)
    assert.equal(act.kind, 'mark', JSON.stringify(over))
    assert.equal(act.kind === 'mark' && act.triage.closed, false)
  }
})

test('never closed: exploited, named by intel; skipped: closed, touched, changed CVEs, unknown', () => {
  assert.equal(decide(verdict(), alert({ kev: true }), run).kind, 'mark')
  assert.equal(decide(verdict(), alert({ ctiMatch: true }), run).kind, 'mark')
  const skip = (a: CurrentAlert | undefined) => { const r = decide(verdict(), a, run); return r.kind === 'skip' ? r.reason : r.kind }
  assert.match(skip(alert({ status: 'accepted_risk' })), /accepted_risk now/)
  assert.match(skip(alert({ touchedByPerson: true })), /a person changed/)
  assert.match(skip(alert({ cveIds: [...CVES, 'CVE-2026-0003'] })), /CVEs changed/)
  assert.match(skip(undefined), /not found/)
})
