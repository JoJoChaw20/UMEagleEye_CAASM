// The chatbot's answer stream (server-sent events, workers/src/kg/agent.ts and kg/chatRun.ts).
// Events: tool, token, model (+ notices), sources, proposal, error, then [DONE].

export const CUT_OFF_TEXT = 'The answer was cut off. Please try again.'
export const STOPPED_TEXT = 'Stopped.'
export const TIMEOUT_TEXT = 'The assistant took too long. Please try again.'

/**
 * Reads the answer stream and calls onUpdate with everything received so far.
 * Resolves { complete }: true when the answer ended properly (its sources, or an error message, arrived),
 * false when the stream stopped before that, such as a dropped connection.
 */
export async function readChatStream(res, onUpdate) {
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  const state = { content: '', error: null, tools: [], proposals: [], sources: [], model: null, notices: [] }
  let complete = false
  let buf = ''
  try {
    outer: while (true) {
      const { done, value } = await reader.read()
      if (done) break
      buf += decoder.decode(value, { stream: true })
      const lines = buf.split('\n')
      buf = lines.pop() ?? ''
      for (const line of lines) {
        if (!line.startsWith('data: ')) continue
        const chunk = line.slice(6).trim()
        if (chunk === '[DONE]') break outer
        let parsed
        try { parsed = JSON.parse(chunk) } catch { continue /* skip malformed chunk */ }
        if (typeof parsed.error === 'string') {
          state.error = state.error ? `${state.error} ${parsed.error}` : parsed.error
          complete = true
        }
        if (typeof parsed.token === 'string') state.content += parsed.token
        if (parsed.tool) {
          // one chip per call: "running" is replaced by its "done"
          const last = state.tools.findLastIndex(t => t.name === parsed.tool.name && t.status === 'running')
          if (parsed.tool.status === 'done' && last !== -1) state.tools[last] = parsed.tool
          else state.tools.push(parsed.tool)
        }
        if ('model' in parsed) {
          state.model = parsed.model ?? null
          if (Array.isArray(parsed.notices)) state.notices = parsed.notices.filter(n => typeof n === 'string')
        }
        if (Array.isArray(parsed.sources)) { state.sources = parsed.sources; complete = true }
        if (parsed.proposal) state.proposals.push({ ...parsed.proposal, received_at: Date.now() })
        if (!(parsed.error || parsed.token || parsed.tool || parsed.sources || parsed.proposal || 'model' in parsed)) continue
        onUpdate({ content: state.content, error: state.error, tools: [...state.tools], proposals: [...state.proposals], sources: [...state.sources], model: state.model, notices: [...state.notices] })
      }
    }
  } finally {
    await reader.cancel().catch(() => {})
  }
  return { complete }
}

/** A chat name from the advisory summary alone (the same rule as the server's): its CVE id, or its first four words. */
export const PROPOSAL_EXPIRED_TEXT = 'This proposal has expired. Ask again to get a new one.'

/**
 * When a proposal's confirm token stops working: the server's lifetime (expires_in, seconds) from when the card arrived.
 * A card saved by an older version has no arrival time, so the time of its chat message is used (a little early, never late).
 * Null when it cannot be told, so the card stays and the server decides.
 */
export function proposalExpiresAt(proposal, messageTs) {
  const from = Number.isFinite(proposal?.received_at) ? proposal.received_at : messageTs
  const life = Number(proposal?.expires_in)
  if (!Number.isFinite(from) || !Number.isFinite(life) || life <= 0) return null
  return from + life * 1000
}

export function titleFor(summary) {
  const cve = String(summary ?? '').match(/CVE-\d{4}-\d{4,}/i)?.[0]
  if (cve) return { name: cve.toUpperCase(), category: 'CVE Vulnerability', emoji: '🔴' }
  const words = String(summary ?? '').trim().split(/\s+/).filter(Boolean).slice(0, 4).join(' ')
  return { name: words || 'Security Advisory', category: 'Other', emoji: '🔴' }
}

/** The model picker's option text: the model, with about how many AI answers it has left today or why it is unavailable. */
export function modelOptionText(m) {
  if (m.reason === 'daily_limit') return `${m.label} · free daily limit reached`
  if (m.reason === 'cooling_down') return `${m.label} · busy, try again later`
  if (typeof m.left_estimate === 'number') return `${m.label} · about ${m.left_estimate} AI answer${m.left_estimate === 1 ? '' : 's'} left today`
  return m.label
}
