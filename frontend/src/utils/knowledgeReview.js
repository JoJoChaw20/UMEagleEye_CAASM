// Plan B (docs/superpowers/specs/2027-01-01-learning-knowledge-design.md): thumbs on a chatbot answer, and the
// Knowledge review page's edit form. PURE.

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

/** "Kerberos, active-directory" as tags: lowercase words, empty ones dropped. */
export function parseTags(text) {
  return String(text ?? '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean)
}

/** Only what the reviewer changed in the form ({ title, tags as text, guidance }), for the approve call. */
export function draftEdits(draft, form) {
  const out = {}
  const title = String(form.title ?? '').trim()
  const guidance = String(form.guidance ?? '').trim()
  const tags = parseTags(form.tags)
  if (title !== draft.title) out.title = title
  if (tags.join(',') !== (draft.tags ?? []).join(',')) out.tags = tags
  if (guidance !== draft.guidance) out.guidance = guidance
  return out
}
