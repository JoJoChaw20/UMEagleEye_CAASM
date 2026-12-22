// The addresses the Worker may fetch for a connector a person set up (Snipe-IT, a custom API): https on a public host
// name, never an IP literal, localhost or an internal name, never credentials in the URL. PURE. Tested by the
// connectors' tests (snipeit.test.ts, custom.test.ts).

export function publicHttpsUrlError(raw: string): string | null {
  let u: URL
  try { u = new URL(raw) } catch { return 'Not a valid URL' }
  if (u.protocol !== 'https:') return 'The URL must start with https://'
  const host = u.hostname.toLowerCase()
  if (/^[\d.]+$/.test(host) || host.includes(':') || host.startsWith('[')) return 'Use a host name, not an IP address'
  if (host === 'localhost' || /\.(local|localhost|internal|lan|home|corp)$/.test(host) || !host.includes('.')) {
    return 'The address must be reachable from the internet (a server inside your network needs the network agent, not yet available)'
  }
  if (u.username || u.password) return 'Do not put a user name or password in the URL'
  return null
}
