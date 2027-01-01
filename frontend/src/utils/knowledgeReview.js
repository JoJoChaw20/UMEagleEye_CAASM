// Plan B (docs/superpowers/specs/2027-01-01-learning-knowledge-design.md): thumbs on a chatbot answer. PURE.

/** What a thumbs press sends: the rating, the tools used and the refs cited. Never the question or the answer. */
export function feedbackBody(msg, rating) {
  const tools = [...new Set((msg?.tools ?? []).map((t) => t?.name).filter((n) => typeof n === 'string'))].slice(0, 20)
  const sources = (msg?.sources ?? [])
    .filter((s) => typeof s?.type === 'string' && typeof s?.key === 'string')
    .slice(0, 20)
    .map((s) => ({ type: s.type.slice(0, 30), key: s.key.slice(0, 80) }))
  return { answer_key: String(msg?.ts ?? ''), rating, tools, sources }
}

/** A finished AI answer without an error may be rated; the welcome and notices may not. */
export function canRate(msg, streaming) {
  return !streaming && msg?.role !== 'user' && msg?.type === 'ai' && !msg?.error && typeof msg?.content === 'string' && msg.content.trim() !== ''
}
