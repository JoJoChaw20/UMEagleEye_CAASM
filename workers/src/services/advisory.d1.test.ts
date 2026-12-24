// generateAdvisory over the D1 test database: malware package alerts (rule R8) are written by the rules only, with no
// AI call and no automatic action; MyCERT alerts (rule R12) hand the model the MyCERT facts and a prompt rule.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { advisories, cveFindings, events } from '../db/schema.d1'
import { generateAdvisory } from './advisory'
import { MALWARE_BASIS, type AdvisoryContent } from '../lib/advisoryKit'
import { PACKAGE_SHAPE } from '../lib/packageAlerts'

type Call = { url: string; body: string }

/** Runs fn with fetch stubbed: every request is recorded and answered 500, so the AI and NVD/OSV both fail. */
async function withFetch<T>(fn: (calls: Call[]) => Promise<T>): Promise<T> {
  const real = globalThis.fetch
  const calls: Call[] = []
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input instanceof Request ? input.url : input), body: typeof init?.body === 'string' ? init.body : '' })
    return new Response('{}', { status: 500 })
  }) as typeof fetch
  try { return await fn(calls) } finally { globalThis.fetch = real }
}

const packageDetails = (o: Record<string, unknown> = {}) => ({
  shape: PACKAGE_SHAPE, package_name: 'ngllibmanager', package_type: 'npm', package_version: '1.0',
  cve_count: 1, no_fix_count: 0, max_cvss: 9, max_epss: 0, kev: false, has_cti_match: false, fix_to: '1.1',
  top_cves: [], ti_event_titles: [], cwe_ids: [], malware: false, malware_scope: null, ...o,
})

async function world(eventType: 'cve_detected' | 'cti_match', details: Record<string, unknown>, finding?: { cveId: string; description: string }) {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'pc1' })
  const [ev] = await t.db.insert(events).values({ assetId, eventType, severity: 'critical', details }).returning()
  if (finding) {
    await t.db.insert(cveFindings).values({ eventId: ev!.eventId, assetId, cveId: finding.cveId, packageName: 'ngllibmanager', packageVersion: '1.0',
      packageType: 'npm', severity: 'critical', cvss: 9, fixVersions: ['1.1'], description: finding.description })
  }
  return { t, eventId: ev!.eventId }
}

async function saved(t: ReturnType<typeof testDb>, eventId: string): Promise<AdvisoryContent> {
  const [row] = await t.db.select().from(advisories).where(eq(advisories.eventId, eventId)).limit(1)
  assert.ok(row, 'an advisory was saved')
  return (typeof row!.content === 'string' ? JSON.parse(row!.content) : row!.content) as AdvisoryContent
}

const aiCalls = (calls: Call[]) => calls.filter(c => /openrouter|deepseek/.test(c.url))
// the prompt rule for R12, verbatim (JSON-escaped as it travels in the request body, which has no quotes in it)
const R12_RULE = 'If facts.mycert is set, this is a vulnerable program version named in a MyCERT advisory, not a sign of compromise: advise updating every copy in mycert.copies to its own target version; never advise isolating the device or hunting for compromise because of this alert alone.'

test('R8 malicious package alert (cti_match): no AI call, remove-and-investigate steps, no action, OSV sources', async () => {
  const { t, eventId } = await world('cti_match', {
    match_scope: 'version', indicator_type: 'software', indicator_value: 'npm:ngllibmanager@1.0', match_kind: 'malicious_package',
    rule: 'R8', matched_on: 'package', observed: 'ngllibmanager@1.0', ecosystem: 'npm', package_name: 'ngllibmanager', package_version: '1.0',
    advisory_ids: ['MAL-2022-4848'], summary: 'Malicious code in ngllibmanager', sources: ['OSV'],
  })
  try {
    await withFetch(async (calls) => {
      await generateAdvisory(t.db, eventId, 'test-key', undefined, undefined, {})
      assert.deepEqual(aiCalls(calls).map(c => c.url), [])
    })
    const c = await saved(t, eventId)
    assert.equal(c.basis, MALWARE_BASIS)
    assert.ok(c.steps.some(s => /\bremove\b/i.test(s.text)))
    assert.ok(c.steps.every(s => !s.action && !/cut the device off/i.test(s.text)))
    assert.deepEqual(c.sources, [{ label: 'MAL-2022-4848', url: 'https://osv.dev/vulnerability/MAL-2022-4848' }])
  } finally { t.close() }
})

test('malware package alert: no AI call, fixed steps, no action, OSV source', async () => {
  const { t, eventId } = await world('cve_detected', packageDetails({ malware: true, malware_scope: 'version' }),
    { cveId: 'MAL-2022-4848', description: 'Malware in ngllibmanager' })
  try {
    await withFetch(async (calls) => {
      await generateAdvisory(t.db, eventId, 'test-key', undefined, undefined, {})
      assert.deepEqual(aiCalls(calls).map(c => c.url), [])
    })
    const c = await saved(t, eventId)
    assert.equal(c.basis, MALWARE_BASIS)
    assert.ok(c.steps.every(s => !s.action && s.kind === 'manual'))
    assert.ok(c.steps.some(s => /\bremove\b/i.test(s.text)))
    assert.ok(c.sources.some(s => s.url === 'https://osv.dev/vulnerability/MAL-2022-4848'))
    assert.ok(c.sources.every(s => !s.url.includes('nvd.nist.gov')))
    assert.deepEqual(c.commands ?? [], [])
  } finally { t.close() }
})

test('plain CVE package alert still asks the AI and keeps the automatic upgrade', async () => {
  const { t, eventId } = await world('cve_detected', packageDetails({ package_name: 'openssl', package_type: 'deb' }),
    { cveId: 'CVE-2024-0001', description: 'A flaw in openssl' })
  try {
    await withFetch(async (calls) => {
      await generateAdvisory(t.db, eventId, 'test-key', undefined, undefined, {})
      assert.ok(aiCalls(calls).length >= 1)
    })
    const c = await saved(t, eventId)
    assert.notEqual(c.basis, MALWARE_BASIS)
    assert.ok(c.steps.some(s => s.action?.key === 'pkg.upgrade'))
  } finally { t.close() }
})

test('R12 alert: MyCERT facts reach the AI, and the fallback names the advisory without isolation advice', async () => {
  const url = 'https://www.mycert.org.my/portal/advisory?id=MA-1'
  const { t, eventId } = await world('cti_match', {
    installed: [{ name: 'Foo Reader', version: '23.0', fixed_version: '24.1' }],
    match_kind: 'watchlist', rule: 'R12', indicator_type: 'advisory_product', indicator_value: 'MA-1:foo',
    matched_on: 'software', observed: 'Foo Reader 23.0', product: 'foo-reader',
    installed_name: 'Foo Reader', installed_version: '23.0', fixed_version: '24.1',
    advisory_line: 'Foo Reader versions before 24.1', exploited: true, advisory_url: url,
    sources: ['MyCERT'], ti_event_titles: ['MA-1 Vulnerability in Foo'], ti_event_ids: ['t1'],
  })
  try {
    await withFetch(async (calls) => {
      await generateAdvisory(t.db, eventId, 'test-key', undefined, undefined, {})
      const ai = aiCalls(calls)
      assert.ok(ai.length >= 1)
      assert.ok(ai[0]!.body.includes('mycert') && ai[0]!.body.includes('MA-1 Vulnerability in Foo'))
      assert.ok(ai[0]!.body.includes(R12_RULE))
    })
    const c = await saved(t, eventId)
    assert.ok(c.summary.includes('MA-1 Vulnerability in Foo'))
    assert.ok(c.steps.every(s => !/isolat/i.test(s.text)))
    assert.ok(c.sources.some(s => s.label === 'MyCERT advisory' && s.url === url))
  } finally { t.close() }
})
