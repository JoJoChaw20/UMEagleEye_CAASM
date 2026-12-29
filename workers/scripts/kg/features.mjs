// Feature coverage of the chatbot on staging: one question per product area, plus baseline-fix questions
// that must be answered from the security knowledge base, and two Platform Superadmin questions.
//   node scripts/kg/features.mjs
// Needs the seeded test companies (seed-test.mjs). Every chat counts against the 200 AI-call cap (lib.mjs).
import { AiCapReached, assertGraphDeployed, budgetSpent, chat, guardTarget, isIdk, loadCreds, loadSeed, login, logRecord, sessionId } from './lib.mjs'

guardTarget()
const creds = loadCreds(), seed = loadSeed()
if (!creds || !seed) { console.error('No test data. Run seed-test.mjs first.'); process.exit(1) }
const SESSION = sessionId('features')
const U = creds.users
const tok = {}
const tokenFor = (k) => (tok[k] ??= login(U[k].username, U[k].password, U[k].totpSecret))

const SUPER_REFUSAL = 'cannot debug advisories'
const short = seed.advisories.alpha.fixTest.slice(0, 8)

// [name, user, question, expected source keys (any one), opts]
const Q = [
  ['inventory-discovery', 'alpha-analyst', 'How does UMEagleEye discover devices on our network? What is the difference between a computer agent and a network agent?', ['ph-019']],
  ['identification', 'alpha-analyst', 'How does UMEagleEye decide what kind of device something is, and what does the identification confidence mean?', ['ph-020']],
  ['sbom-schedule', 'alpha-analyst', 'How often does the agent make a full SBOM, and what happens if the agent restarts in the middle of one?', ['ph-021']],
  ['licences', 'alpha-analyst', 'Which software licences on our devices are copyleft or need attention?', ['type:section', 'ph-009']],
  ['compliance', 'alpha-analyst', 'How are we doing on PDPA and ISO 27001 compliance?', ['type:frameworks']],
  ['sla', 'alpha-analyst', 'What are the SLA targets for critical and high alerts, and when does the SLA clock start?', ['ph-001', 'ph-002']],
  ['detection-rules', 'alpha-analyst', 'What does a config_change alert mean, and what does a version_downgrade alert mean?', ['ph-022']],
  ['threat-feed', 'alpha-analyst', 'Which threat intelligence feeds does UMEagleEye use, and how fresh is the feed?', ['type:section', 'ph-006', 'ph-007']],
  ['mycert', 'alpha-analyst', 'What are the latest MyCERT advisories?', ['type:section', 'ph-008']],
  ['rbac-viewer', 'alpha-analyst', 'What can a user with the Viewer preset do in UMEagleEye?', ['ph-016', 'ph-017', 'type:section']],
  ['rbac-close', 'alpha-analyst', 'Which permission does a user need to close an advisory from the AI assistant?', ['ph-017', 'ph-018']],
  ['fix-filevault', 'alpha-analyst', 'How do I turn on FileVault on a Mac?', ['kb-258']],
  ['fix-ip-forward', 'alpha-analyst', 'How do I disable IP forwarding and ICMP redirects on a Linux server that is not a router?', ['kb-273']],
  ['fix-smb-signing', 'alpha-analyst', 'How do I require SMB signing on Windows Server?', ['kb-283']],
  ['fix-http-headers', 'alpha-analyst', 'What HTTP security headers should I set on our web server?', ['kb-285']],
  ['fix-open-dns', 'alpha-analyst', 'Port 53 on one of our servers answers DNS queries from anyone on the internet. How do I fix that?', ['kb-286']],
  ['super-counts', 'superadmin', 'How many open critical alerts are there for this company?', ['type:count', 'type:overview', 'type:section'], { tenantId: seed.tenants.alpha }],
  ['super-advisory-refused', 'superadmin', `How do I fix advisory ${short}?`, [], { tenantId: seed.tenants.alpha, refusal: true }],
]

const sourceMatches = (s, want) => (want.startsWith('type:') ? s.type === want.slice(5) : String(s.key) === want)
const results = []
try {
  await assertGraphDeployed(await tokenFor('alpha-analyst'))
  for (const [name, who, question, want, opts = {}] of Q) {
    let r
    try { r = await chat(await tokenFor(who), question, { tenantId: opts.tenantId, scenario: `features:${name}` }) }
    catch (e) { if (e instanceof AiCapReached) { console.log(`STOP: ${e.message}`); break } throw e }
    const answer = r.answer.trim()
    const reasons = []
    if (r.status !== 200 || r.error) reasons.push(`error ${r.status} ${r.error ?? ''}`.trim())
    if (opts.refusal) {
      if (!answer.includes(SUPER_REFUSAL)) reasons.push('not refused')
    } else {
      if (!answer) reasons.push('empty')
      else if (isIdk(answer)) reasons.push('IDK')
      if (/^I can only help with/.test(answer)) reasons.push('off-topic refusal')
      // A general answer gets the best knowledge-base entries as uncited reference (agent.ts generalKnowledgeMessage), so no sources.
      if (r.kind === 'general') { if (!answer.startsWith('**General security guidance')) reasons.push('general answer without its label') }
      else {
        if (want.length && !r.sources.some(s => want.some(w => sourceMatches(s, w)))) reasons.push(`expected source ${want.join('|')} not cited`)
        if (!/\[\s*[SKL]\d+/.test(answer)) reasons.push('no citation')
      }
    }
    const pass = reasons.length === 0
    const keys = r.sources.map(s => `${s.type}:${s.key}`)
    results.push({ name, pass, reasons, kind: r.kind, ms: r.ms, ai: r.aiCalls })
    console.log(`${pass ? 'PASS' : 'FAIL'} ${name} kind=${r.kind} ${Math.round(r.ms / 1000)}s ai=${r.aiCalls}${pass ? '' : ` :: ${reasons.join('; ')}`}`)
    console.log(`   sources: ${keys.slice(0, 8).join(', ')}`)
    console.log(`   answer: ${answer.replace(/\s+/g, ' ').slice(0, 260)}`)
    logRecord({ session: SESSION, scenario: `features:${name}`, result: pass ? 'PASS' : 'FAIL', user: U[who].username, input: question, tools: r.tools, sources: keys, answer, ms: r.ms, ai: r.aiCalls, checks: reasons.join('; ') || 'ok' })
  }
} finally {
  const p = results.filter(x => x.pass).length
  console.log(`SUMMARY features: ${p} pass, ${results.length - p} fail of ${Q.length} | AI calls counted so far ${budgetSpent()}`)
}
