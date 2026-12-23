/** Output hygiene: nothing token-like leaves this machine, and never more than 200 characters. */
export const MAX_DETAIL = 200

export function scrub(text: string): string {
  return String(text ?? '')
    .replace(/Bearer\s+\S+/gi, '[hidden]')
    .replace(/\b[A-Fa-f0-9]{20,}\b/g, '[hidden]')
    .replace(/[A-Za-z0-9+/_-]{20,}={0,2}/g, '[hidden]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, MAX_DETAIL)
}
