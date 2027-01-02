import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { asksAlertFacts, asksLicences, asksThreatFeed, asksMycert, asksSlaPerformance, namesFramework, runGraphAgent, type GraphCtx } from './agent'
import type { ChatMessage, ModelReply } from './guard'

const T = '11111111-1111-4111-8111-111111111111'
const user = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] as readonly string[] }
const text = (t: string): ModelReply => ({ text: t, toolCalls: [], truncated: false })
const call = (name: string, args = '{}'): ModelReply => ({ text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name, arguments: args } }], truncated: false })
const SECTION = { targets: [{ severity: 'critical', hours: 24 }] }
const FRAMEWORKS = { rmit: [{ requirement: '10.49', status: 'met', figure: '95%' }], pdpa: [], breaches: { open: 1, closed: 2 } }

function ctxWith(extra: Partial<GraphCtx>, replies: ModelReply[]) {
  const offered: string[][] = []
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    if (tools) offered.push((tools as { function: { name: string } }[]).map(t => t.function.name))
    return replies.shift() ?? text("I don't know.")
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, ...extra } as unknown as GraphCtx
  return { ctx, offered }
}

test('get_section: offered only when the route wires it', async () => {
  const without = ctxWith({}, [text('No data [S1].')])
  await runGraphAgent(without.ctx, 'What are our fix-time targets?', [], async () => {})
  assert.ok(!without.offered.flat().includes('get_section'))
  const wired = ctxWith({ sections: async () => SECTION }, [text('Nothing.')])
  await runGraphAgent(wired.ctx, 'What are our fix-time targets?', [], async () => {})
  assert.ok(wired.offered[0]!.includes('get_section'))
})

test('get_section: the section result grounds the answer, cited', async () => {
  const { ctx } = ctxWith({ sections: async () => SECTION }, [call('get_section', '{"section":"alert_rules"}'), text('Critical alerts are due in 24 hours [S1].')])
  const r = await runGraphAgent(ctx, 'What are our fix-time targets?', [], async () => {})
  assert.match(r.content, /due in 24 hours/)
  assert.equal(r.sources[0]?.type, 'section')
})

test('get_section: an unknown section name is refused by the schema', async () => {
  let ran = 0
  const { ctx } = ctxWith({ sections: async () => { ran++; return SECTION } }, [call('get_section', '{"section":"bogus"}'), text("I don't know.")])
  const r = await runGraphAgent(ctx, 'What are our fix-time targets?', [], async () => {})
  assert.equal(ran, 0)
  assert.equal(r.sources.length, 0)
})

test('get_frameworks: offered only when wired', async () => {
  const without = ctxWith({}, [text('No data [S1].')])
  await runGraphAgent(without.ctx, 'Are we meeting RMiT?', [], async () => {})
  assert.ok(!without.offered.flat().includes('get_frameworks'))
  const wired = ctxWith({ frameworks: async () => FRAMEWORKS }, [text('Nothing.')])
  await runGraphAgent(wired.ctx, 'Are we meeting RMiT?', [], async () => {})
  assert.ok(wired.offered[0]!.includes('get_frameworks'))
})

test('get_frameworks fits for a framework question without a fresh status: cited as frameworks', async () => {
  let ran = 0
  const { ctx } = ctxWith({ frameworks: async () => { ran++; return FRAMEWORKS } }, [call('get_frameworks'), text('RMiT 10.49 is met at 95% [S1].')])
  const r = await runGraphAgent(ctx, 'How do we stand on RMiT?', [], async () => {})
  assert.equal(ran, 1)
  assert.match(r.content, /RMiT 10.49 is met/)
  assert.equal(r.sources[0]?.type, 'frameworks')
})

test('namesFramework: framework words only', () => {
  for (const q of ['How are we doing on PDPA?', 'RMiT status', 'are we compliant', 'tahap pematuhan']) assert.equal(namesFramework(q), true, q)
  for (const q of ['which assets have no owner', 'drift on web-01']) assert.equal(namesFramework(q), false, q)
})

test('a non-framework question still refreshes problems', async () => {
  const sqls: string[] = []
  const { ctx } = ctxWith({ query: (async (sql: string) => { sqls.push(sql); return [] }) as any }, [text("I don't know.")])
  await runGraphAgent(ctx, 'Which assets have no owner?', [], async () => {})
  assert.ok(sqls.some(q => q.includes('FROM agents WHERE tenant_id')))
})

// ── F1: the frameworks result reaches the model whole ──────────────
import { RESULT_CHARS } from './agent'
import { evaluateFramework } from '../lib/frameworks/measures'
import { PDPA } from '../lib/frameworks/pdpa'
import { RMIT_ORG } from '../lib/frameworks/rmitOrg'
import { ISO27001 } from '../lib/frameworks/iso27001'
import { NOW, cleanMeasures } from '../lib/frameworks/testMeasures'

const realFrameworks = (only?: string) => {
  const all = [RMIT_ORG, PDPA, ISO27001].map(f => evaluateFramework(f, cleanMeasures(), NOW))
  return { frameworks: only ? all.filter(f => f.framework === only) : all, breaches: { total: 1, commissioner_notified: 1, subjects_notified: 0 } }
}

/** The tool message the model reads after one get_frameworks call with these arguments. */
async function frameworksToolMessage(args: string): Promise<{ content: string; asked: unknown[] }> {
  const asked: unknown[] = []
  const seen: ChatMessage[][] = []
  const replies = [call('get_frameworks', args), text('PDPA breach notified [S1].')]
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    if (tools) seen.push([...messages])
    return replies.shift() ?? text("I don't know.")
  }
  const frameworks = async (fw?: string) => { asked.push(fw); return realFrameworks(fw) }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, frameworks } as unknown as GraphCtx
  await runGraphAgent(ctx, 'How do we stand on PDPA and RMiT?', [], async () => {})
  const tool = seen.flat().find(m => m.role === 'tool')
  return { content: String(tool?.content ?? ''), asked }
}

test('get_frameworks: the realistic result for all three frameworks reaches the model untruncated', async () => {
  const before = JSON.stringify(realFrameworks()).length
  const { content } = await frameworksToolMessage('{}')
  assert.ok(content.length > 0)
  assert.equal(content.includes('"truncated":true'), false, `truncated (full result ${before} chars, limit ${RESULT_CHARS})`)
  assert.ok(content.includes('pdpa'))
  assert.ok(content.includes('iso27001'))
  assert.ok(content.includes('commissioner_notified'))
  // breaches first, so even a cut would keep it
  assert.ok(content.indexOf('breaches') < content.indexOf('"frameworks"'))
})

test('get_frameworks: one framework can be asked for', async () => {
  const { content, asked } = await frameworksToolMessage('{"framework":"pdpa"}')
  assert.deepEqual(asked, ['pdpa'])
  assert.equal(content.includes('"truncated":true'), false)
  assert.ok(content.includes('pdpa'))
  assert.ok(content.includes('commissioner_notified'))
})

test('get_frameworks: an unknown framework is refused by the schema', async () => {
  const { asked } = await frameworksToolMessage('{"framework":"gdpr"}')
  assert.deepEqual(asked, [])
})

// ── F5: a fix-time question is answered from the company's own targets ──
import * as agentModule from './agent'

const KEV_QUESTION = 'How quickly must I fix a known-exploited (KEV) vulnerability that is internet-exposed?'

async function kindOf(question: string, extra: Partial<GraphCtx>): Promise<string | undefined> {
  const ai = async (messages: ChatMessage[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('general')
    return text("I don't know.")
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, ...extra } as unknown as GraphCtx
  const r = await runGraphAgent(ctx, question, [], async () => {})
  return r.kind
}

test('a fix-time (SLA) question the classifier calls general goes to the company data when sections are wired', async () => {
  assert.equal(await kindOf(KEV_QUESTION, { sections: async () => SECTION }), 'system')
  assert.equal(await kindOf(KEV_QUESTION, {}), 'general')
  assert.equal(await kindOf('What is CVSS?', { sections: async () => SECTION }), 'general')
})

test('asksFixTime: fix-time and SLA wording only', () => {
  const asksFixTime = (agentModule as Record<string, unknown>).asksFixTime as ((q: string) => boolean) | undefined
  assert.equal(typeof asksFixTime, 'function')
  for (const q of [KEV_QUESTION, 'How fast should we fix critical alerts?', 'What is our SLA for high?', 'When is the deadline for this CVE?', 'what is the due date', 'fix-time for medium', 'Berapa tempoh untuk membaiki?', 'how long do I have to fix a critical?']) assert.equal(asksFixTime!(q), true, q)
  for (const q of ['What is CVSS?', 'How do I fix CVE-2024-3094?', 'How long is an IPv6 address?', 'explain KEV']) assert.equal(asksFixTime!(q), false, q)
})

// ── R1: threat-feed questions read the feed, not the graph's matched indicators ──
const FEED = { total: 119919, by_type: { sha256_hash: 50000, ip: 69919 }, by_source: { ThreatFox: 100000, URLhaus: 19919 } }

/** A grounded run that records the system prompt, the offered tools and the tool messages. */
function feedRun(question: string, replies: ModelReply[], extra: Partial<GraphCtx> = {}) {
  const prompts: string[] = []
  const tools: { function: { name: string; description: string; parameters: { properties: Record<string, { description?: string }> } } }[][] = []
  const toolMessages: string[] = []
  const sqls: string[] = []
  const ai = async (messages: ChatMessage[], offered?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('general')
    if (offered) { prompts.push(String(messages[0]?.content ?? '')); tools.push(offered as typeof tools[number]) }
    for (const m of messages) if (m.role === 'tool' && !toolMessages.includes(m.content)) toolMessages.push(m.content)
    return replies.shift() ?? text("I don't know.")
  }
  const query = (async (q: string) => { sqls.push(q); return [] }) as any
  const ctx = { query, env: {} as Env, ai, user, pickedTenant: null, sections: async () => FEED, ...extra } as unknown as GraphCtx
  return { ctx, prompts, tools, toolMessages, sqls, run: () => runGraphAgent(ctx, question, [], async () => {}) }
}

const FEED_QUESTION = 'How many indicators are in my threat feed, and from which sources?'

test('R1: a threat-feed question is told to read get_section threat_feed', async () => {
  const f = feedRun(FEED_QUESTION, [text("I don't know.")])
  await f.run()
  assert.match(f.prompts[0] ?? '', /threat_feed/)
})

test('R1: count_nodes on indicators sends a threat-feed question to get_section threat_feed', async () => {
  // indicators need cti.view and alert.view (kg/typeAccess.ts); without cti.view the count is refused, naming it
  const f = feedRun(FEED_QUESTION, [call('count_nodes', '{"type":"indicator"}'), text('There are 0 indicators in the feed [S1].')], { user: { ...user, actions: [...user.actions, 'cti.view'] } } as Partial<GraphCtx>)
  const r = await f.run()
  assert.match(f.toolMessages[0] ?? '', /get_section/)
  assert.match(f.toolMessages[0] ?? '', /threat_feed/)
  assert.doesNotMatch(r.content, /0 indicators/)
})

test('R1: without cti.view, count_nodes on indicators is refused, naming View threat intelligence', async () => {
  const f = feedRun(FEED_QUESTION, [call('count_nodes', '{"type":"indicator"}'), text('There are 0 indicators in the feed [S1].')])
  const r = await f.run()
  assert.match(f.toolMessages[0] ?? '', /View threat intelligence/)
  assert.doesNotMatch(r.content, /0 indicators/)
})

test('R1: the feed answer from get_section threat_feed is released, cited', async () => {
  const f = feedRun(FEED_QUESTION, [call('get_section', '{"section":"threat_feed"}'), text('The threat feed holds 119919 indicators, 100000 of them from ThreatFox [S1].')])
  const r = await f.run()
  assert.match(r.content, /119919 indicators/)
  assert.equal(r.sources[0]?.type, 'section')
})

test('R1: tool descriptions: get_section names the feed totals and sources, count_nodes does not claim the feed', async () => {
  const f = feedRun(FEED_QUESTION, [text("I don't know.")])
  await f.run()
  const byName = new Map((f.tools[0] ?? []).map(t => [t.function.name, t.function]))
  assert.match(byName.get('get_section')!.description, /threat_feed[^.]*(total|how many)[^.]*source/i)
  const countType = byName.get('count_nodes')!.parameters.properties.type?.description ?? ''
  assert.match(countType + byName.get('count_nodes')!.description, /indicator[^.]*(matched|alert)[^.]*threat_feed/i)
})

test('R1: indicators matched to our alerts are still counted from the graph', async () => {
  const f = feedRun('How many indicators matched our alerts?', [call('count_nodes', '{"type":"indicator"}'), text("I don't know.")])
  await f.run()
  assert.doesNotMatch(f.toolMessages[0] ?? '', /get_section/)
})

// ── R2: a live tool's answer, a match or a plain refusal, reaches the user ──
const HASH = '620d5b244d85b97bc7e0d7751c9797f4a57b52243b08b12431b984d6f198b0bb'
const HASH_QUESTION = `Is the hash ${HASH} in my threat feed?`

test('R2: a hash found in the threat feed can be named in the answer', async () => {
  const f = feedRun(HASH_QUESTION, [call('get_section', `{"section":"threat_feed","value":"${HASH}"}`), text(`Yes. \`${HASH}\` is in your threat feed, from ThreatFox [S1].`)],
    { sections: async () => ({ ...FEED, match: { indicator_type: 'sha256_hash', source: 'ThreatFox', malware_family: null } }) })
  const r = await f.run()
  assert.match(r.content, /from ThreatFox/)
  assert.equal(r.sources[0]?.type, 'section')
})

test('R2: the value in the question is looked up when the model leaves it out', async () => {
  const asked: unknown[] = []
  const f = feedRun(HASH_QUESTION, [call('get_section', '{"section":"threat_feed"}'), text("I don't know.")],
    { sections: async (_s: string, args: { value?: string }) => { asked.push(args.value); return FEED } })
  await f.run()
  assert.deepEqual(asked, [HASH])
})

test('R2: a section refusal is an answer the user is given, cited', async () => {
  const f = feedRun(HASH_QUESTION, [call('get_section', `{"section":"threat_feed","value":"${HASH}"}`), text('Your role cannot see the threat feed [S1].')],
    { sections: async () => ({ error: "This user's role cannot see that section." }) })
  const r = await f.run()
  assert.match(r.content, /cannot see the threat feed/)
  assert.equal(r.sources[0]?.type, 'section')
})

test('R2: a frameworks refusal is an answer the user is given, cited', async () => {
  const f = feedRun('How compliant are we with RMiT?', [call('get_frameworks', '{"framework":"rmit"}'), text('Your role cannot see the compliance frameworks [S1].')],
    { frameworks: async () => ({ error: "This user's role cannot see that section." }) })
  const r = await f.run()
  assert.match(r.content, /cannot see the compliance frameworks/)
  assert.equal(r.sources[0]?.type, 'frameworks')
})

test('R2: a section that failed is still not a source', async () => {
  const f = feedRun(HASH_QUESTION, [call('get_section', `{"section":"threat_feed","value":"${HASH}"}`), text('The threat feed could not be read [S1].')],
    { sections: async () => ({ error: 'The section failed; answer without it.' }) })
  const r = await f.run()
  assert.equal(r.sources.length, 0)
  assert.doesNotMatch(r.content, /could not be read \[S1\]/)
})

test('R2: feedValueOf finds the one hash, IP or domain in the question', () => {
  const { feedValueOf } = agentModule
  assert.equal(feedValueOf(HASH_QUESTION), HASH)
  assert.equal(feedValueOf('Is 45.33.2.1 in our threat feed?'), '45.33.2.1')
  assert.equal(feedValueOf('Is evil.example.com in the feed?'), 'evil.example.com')
  assert.equal(feedValueOf('How many indicators are in my threat feed?'), null)
  assert.equal(feedValueOf('Are 1.2.3.4 and 5.6.7.8 in the feed?'), null)
})

test('R2: plainOutcome keeps failures as errors', () => {
  const { plainOutcome } = agentModule
  assert.equal(plainOutcome({ error: 'No live integration is set up.' }), 'No live integration is set up.')
  assert.equal(plainOutcome({ error: "This user's role cannot see that section." }), "This user's role cannot see that section.")
  assert.equal(plainOutcome({ error: 'The section failed; answer without it.' }), null)
  assert.equal(plainOutcome({ error: 'Frameworks failed; answer without it.' }), null)
  assert.equal(plainOutcome({ error: 'AWS said no', synced_hint: 'x' }), null)
  assert.equal(plainOutcome({ error: 'Too many live lookups this minute; use the synced data.' }), null)
  assert.equal(plainOutcome({ total: 3 }), null)
})

// ── R3: questions about the company's own standing or devices take the company-data path ──
test('R3: "how compliant am I with RMiT" goes to the company data when frameworks are wired', async () => {
  assert.equal(await kindOf('How compliant am I with BNM RMiT right now?', { frameworks: async () => FRAMEWORKS }), 'system')
  assert.equal(await kindOf('Are we meeting PDPA?', { frameworks: async () => FRAMEWORKS }), 'system')
  assert.equal(await kindOf('How compliant am I with BNM RMiT right now?', {}), 'general')
})

test('R3: a pure framework question stays general', async () => {
  assert.equal(await kindOf('What is BNM RMiT?', { frameworks: async () => FRAMEWORKS }), 'general')
  assert.equal(await kindOf('What does PDPA require for breach notification?', { frameworks: async () => FRAMEWORKS }), 'general')
})

test('R3: a question naming one of the company\'s devices goes to the company data', async () => {
  assert.equal(await kindOf('How was the device type of KGTEST-alpha-web-01 identified?', {}), 'system')
  assert.equal(await kindOf('Is 10.20.30.40 exposed to the internet?', {}), 'system')
  assert.equal(await kindOf('Is 45.33.2.1 malicious?', {}), 'system')
})

test('R3: public names, versions and catalogue ids stay general', async () => {
  for (const q of ['What is CVE-2024-3094?', 'How do I harden SSH on Ubuntu 22.04?', 'What is T1190?', 'Is SHA-256 still safe?', 'Explain CWE-79', 'What does 0.0.0.0/0 mean in a firewall rule?', 'What is APT28?', 'What is the difference between TLS 1.2 and TLS 1.3?']) {
    assert.equal(await kindOf(q, { frameworks: async () => FRAMEWORKS, sections: async () => SECTION }), 'general', q)
  }
})

// ── R4: "what is an SLA" is a definition, not a fix-time question ──
test('R4: an SLA definition question stays general; own SLA and deadline questions do not', async () => {
  for (const q of ['What is an SLA in vulnerability management?', 'What does SLA mean?', 'Define SLA for patching', 'Explain what an SLA is']) {
    assert.equal(agentModule.asksFixTime(q), false, q)
  }
  for (const q of ['What is my SLA for critical?', 'What is our deadline for this CVE?', 'How long must I fix a high alert in?', 'What SLA do we have for KEV?']) {
    assert.equal(agentModule.asksFixTime(q), true, q)
  }
  assert.equal(await kindOf('What is an SLA in vulnerability management?', { sections: async () => SECTION }), 'general')
})

// ── Fix round 1, I1: public products, standards, ranges and addresses stay general ──
test('I1: product names, standards, private-range definitions and public addresses stay general', async () => {
  for (const q of ['How do I secure a FortiGate-60F firewall?', 'What does IEC-62443 require?', 'How should I configure Windows-Server-2022 hardening?', 'How to enable MFA on Office-365?', 'What does the 10.0.0.0/8 range mean?', 'What is 8.8.8.8?']) {
    assert.equal(agentModule.namesOwnAsset(q), false, q)
    assert.equal(await kindOf(q, {}), 'general', q)
  }
})

test('I1: own hosts, private addresses, and a public address asked about the company still go to the company data', async () => {
  for (const q of ['How was the device type of KGTEST-alpha-web-01 identified?', 'Is srv-db-02 patched?', 'What runs on 192.168.10.25?', 'Is 52.1.2.3 one of our addresses?', 'Is 45.33.2.1 on a blocklist?']) {
    assert.equal(await kindOf(q, { sections: async () => SECTION }), 'system', q)
  }
})

test('asksSlaPerformance: MTTR, breached, met SLA; not fix-time targets or the word', () => {
  for (const q of ['What is our MTTR for P1?', 'Which alerts breached SLA?', 'How many alerts missed the SLA this month?', 'SLA performance last 90 days', 'What % met the response SLA?', 'What is our mean time to acknowledge?'])
    assert.ok(asksSlaPerformance(q), q)
  for (const q of ['How fast must we fix critical?', 'What is our SLA for KEV?', 'What is an SLA?']) assert.ok(!asksSlaPerformance(q), q)
})

test('asksSlaPerformance: what a metric means is guidance, not the company figures', () => {
  for (const q of ['What is MTTR?', 'What does MTTA mean?', 'Explain MTTR', 'What is SLA compliance?', 'what is the SLA met definition', 'Define mean time to resolve'])
    assert.ok(!asksSlaPerformance(q), q)
  for (const q of ['What is our MTTR?', 'What is the MTTR for P1 this month?', 'Explain why our MTTR went up', 'What is my SLA compliance?'])
    assert.ok(asksSlaPerformance(q), q)
})

test('get_section: each section reserves its own cost; sla_performance refused when it does not fit, alert_rules still runs', async () => {
  let toolResults: string[] = []
  const tc = (id: string, section: string) => ({ id, type: 'function' as const, function: { name: 'get_section', arguments: JSON.stringify({ section }) } })
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    const tools_ = messages.filter(m => m.role === 'tool').map(m => String(m.content))
    if (tools_.length) { toolResults = tools_; return text('Done [S1].') }
    if (!tools) return text('Done.')
    // one reply: sla_performance (10), three alert_rules (1 each) to spend the budget down to under 10, then
    // sla_performance again (does not fit) and alert_rules (fits)
    return { text: '', truncated: false, toolCalls: [tc('a', 'sla_performance'), tc('b', 'alert_rules'), tc('c', 'alert_rules'), tc('d', 'alert_rules'), tc('e', 'sla_performance'), tc('f', 'alert_rules')] } as ModelReply
  }
  const sections = async (section: string) => ({ section })
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user, pickedTenant: null, sections } as unknown as GraphCtx
  await runGraphAgent(ctx, 'How did we do against the SLA, and what are the targets?', [], async () => {})
  assert.equal(toolResults.length, 6)
  assert.match(toolResults[0]!, /"section":"sla_performance"/)
  assert.match(toolResults[4]!, /No more lookups fit/)
  assert.match(toolResults[5]!, /"section":"alert_rules"/)
})

test('asksMycert: MyCERT advisories about us, an MA id; not "what is MyCERT"', () => {
  for (const q of ['Any new MyCERT advisories?', 'Does MA-1506 affect us?', 'Which MyCERT advisories affect our devices?', 'Latest MyCERT alerts']) assert.ok(asksMycert(q), q)
  for (const q of ['What is MyCERT?', 'Explain what MyCERT does']) assert.ok(!asksMycert(q), q)
})

test('asksLicences: our packages and licences; not what a licence means', () => {
  for (const q of ['Do we have any GPL packages?', 'Which devices have copyleft licences?', 'Any unknown licences in our SBOM?', 'List AGPL software on our servers']) assert.ok(asksLicences(q), q)
  for (const q of ['What is copyleft?', 'What does AGPL require?', 'Explain the GPL']) assert.ok(!asksLicences(q), q)
})

test('asksLicences: buying or legal licences are not open-source licences in our SBOM', () => {
  for (const q of ['Which licence do I need for Windows Server?', 'How many Microsoft 365 licences do we need?', 'Does the US require a licence to export encryption?', 'Is copyleft software safe to use?'])
    assert.ok(!asksLicences(q), q)
  for (const q of ['Are there any GPL packages?', 'Which open-source licences do our packages use?', 'Is there GPL software on our servers?', 'How many packages have no licence?'])
    assert.ok(asksLicences(q), q)
})

test('licences rule: says a truncated result is partial', async () => {
  let system = ''
  const ai = async (messages: ChatMessage[], tools?: unknown[]) => {
    if (String(messages[0]?.content ?? '').includes('Sort the question')) return text('system')
    system += messages.filter(m => m.role === 'system').map(m => String(m.content)).join('\n')
    return text("I don't know.")
  }
  const ctx = { query: (async () => []) as any, env: {} as Env, ai, user: { ...user, actions: [...user.actions, 'sbom.view'] }, pickedTenant: null, sections: async () => ({}) } as unknown as GraphCtx
  await runGraphAgent(ctx, 'Do we have any GPL packages?', [], async () => {})
  assert.match(system, /section "licences"/)
  assert.match(system, /truncated/)
})

test('feed freshness goes to threat_feed; asksAlertFacts: one alert by id, or how many the AI triage closed', () => {
  for (const q of ['When did the threat feed last update?', 'Is our threat feed current?']) assert.ok(asksThreatFeed(q), q)
  const id = '3f2a1b4c-1111-4111-8111-111111111111'
  for (const q of [`Why was alert ${id} closed?`, `What did the AI triage say about ${id}?`, 'How many alerts did AI triage close?', `Is ${id} a malware alert?`]) assert.ok(asksAlertFacts(q), q)
  for (const q of ['What is AI triage?', 'Which alerts are open?']) assert.ok(!asksAlertFacts(q), q)
})
