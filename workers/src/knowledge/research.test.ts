// Plan B: research_official looks words up in official sources only (NVD keyword search, bundled ATT&CK and CWE names, CISA KEV).
import test from 'node:test'
import assert from 'node:assert/strict'
import { researchOfficial, researchWords, type ResearchDeps } from './research'

const NVD = {
  vulnerabilities: [{ cve: {
    id: 'CVE-2024-3094',
    descriptions: [{ lang: 'es', value: 'no' }, { lang: 'en', value: 'Malicious code was discovered in the upstream tarballs of xz.' }],
    metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10 } }] },
  } }],
}

function kvFake() {
  const store = new Map<string, string>()
  const puts: { key: string; ttl?: number }[] = []
  return {
    store, puts,
    kv: {
      get: async (key: string) => store.get(key) ?? null,
      put: async (key: string, value: string, opts?: { expirationTtl?: number }) => { store.set(key, value); puts.push({ key, ttl: opts?.expirationTtl }) },
    },
  }
}

function deps(reply: () => Response, kv = kvFake()) {
  const urls: string[] = []
  const d: ResearchDeps = {
    // like the Workers runtime: fetch called as a method of another object throws
    fetch: (async function (this: unknown, url: string) { if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation'); urls.push(String(url)); return reply() }) as unknown as typeof fetch,
    kv: kv.kv,
    isKev: async (ids) => new Set(ids.filter(id => id === 'CVE-2024-3094')),
  }
  return { d, urls, kv }
}

test('an NVD keyword reply is read, KEV-flagged and cached for a day', async () => {
  const { d, urls, kv } = deps(() => new Response(JSON.stringify(NVD), { status: 200 }))
  const r = await researchOfficial('xz utils backdoor', d)
  assert.equal(r.nvd, 'ok')
  assert.equal(r.label, 'From official data, not yet reviewed')
  assert.deepEqual(r.cves, [{ id: 'CVE-2024-3094', summary: 'Malicious code was discovered in the upstream tarballs of xz.', cvss: 10, kev: true, url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094' }])
  assert.equal(urls.length, 1)
  assert.match(urls[0]!, /^https:\/\/services\.nvd\.nist\.gov\/rest\/json\/cves\/2\.0\?keywordSearch=xz\+utils\+backdoor&resultsPerPage=5&noRejected$/)
  assert.deepEqual(kv.puts, [{ key: 'kb_research:xz utils backdoor', ttl: 86400 }])
  await researchOfficial('xz utils backdoor', d)
  assert.equal(urls.length, 1, 'second ask comes from the cache')
})

test('NVD down: marked unavailable, and the bundled ATT&CK and CWE names still match', async () => {
  const { d } = deps(() => new Response('busy', { status: 503 }))
  const r = await researchOfficial('process injection', d)
  assert.equal(r.nvd, 'unavailable')
  assert.deepEqual(r.cves, [])
  assert.equal(r.techniques[0]?.id, 'T1055')
  assert.equal(r.techniques[0]?.url, 'https://attack.mitre.org/techniques/T1055/')
  const x = await researchOfficial('cross site scripting', d)
  assert.ok(x.weaknesses.some(w => w.id === 'CWE-79' && w.url === 'https://cwe.mitre.org/data/definitions/79.html'))
  assert.ok(x.techniques.length <= 3 && x.weaknesses.length <= 3)
  const k = await researchOfficial('kerberoasting service ticket detection', d)
  assert.equal(k.techniques[0]?.id, 'T1558.003', 'a one-word name matched whole counts')
  assert.equal(k.techniques[0]?.url, 'https://attack.mitre.org/techniques/T1558/003/')
})

test('private words never leave: an address or host name is dropped before NVD is asked, too few words asks nothing', async () => {
  const { d, urls } = deps(() => new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 }))
  await researchOfficial('openssh 10.0.0.5 backdoor', d)
  assert.doesNotMatch(urls[0]!, /10\.0\.0\.5/)
  const r = await researchOfficial('hello', d)
  assert.equal(urls.length, 1)
  assert.equal(r.nvd, 'unavailable')
})

test('researchWords: an address with a port stays home, question words go, at most 4 words; no DEPRECATED CWE', async () => {
  assert.equal(researchWords('openssh 10.0.0.5:22 exploit'), 'openssh exploit')
  assert.equal(researchWords('how does i require rdp network level authentication'), 'require rdp network level')
  assert.equal(researchWords('web01.corp.local apache'), null)
  const { d } = deps(() => new Response('busy', { status: 503 }))
  const r = await researchOfficial('deprecated weakness', d)
  assert.ok(r.weaknesses.every((w) => !/^deprecated/i.test(w.name)))
})
