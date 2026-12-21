// Checks and cleans one kind's settings from the Integrations form. Pure: tested in settings.test.ts.
import { awsSettingsError, cleanRegions } from './aws'
import { azureSettingsError } from './azure'
import { cleanCustomSettings } from './custom'
import { snipeBase, snipeUrlError } from './snipeit'

export type CleanedSettings = { ok: true; settings: Record<string, unknown> } | { ok: false; error: string }

/** `previous` = the stored settings (an edit): the region search results are kept while the role is the same. */
export function cleanSettings(kind: string, raw: Record<string, unknown>, previous?: Record<string, unknown> | null): CleanedSettings {
  if (kind === 'azure') {
    const s = {
      directory_id: String(raw['directory_id'] ?? '').trim().toLowerCase(),
      client_id: String(raw['client_id'] ?? '').trim().toLowerCase(),
      subscription_id: String(raw['subscription_id'] ?? '').trim().toLowerCase(),
    }
    const error = azureSettingsError(s)
    return error ? { ok: false, error } : { ok: true, settings: s }
  }
  if (kind === 'aws') {
    const role_arn = String(raw['role_arn'] ?? '').trim()
    const error = awsSettingsError({ role_arn })
    if (error) return { ok: false, error }
    const settings: Record<string, unknown> = { role_arn }
    const regions = cleanRegions(raw['regions'])
    if (regions.length) settings['regions'] = regions
    if (previous && previous['role_arn'] === role_arn) {
      if (Array.isArray(previous['found_regions'])) settings['found_regions'] = previous['found_regions']
      if (typeof previous['regions_checked_at'] === 'string') settings['regions_checked_at'] = previous['regions_checked_at']
    }
    return { ok: true, settings }
  }
  if (kind === 'custom') {
    const c = cleanCustomSettings(raw)
    return c.ok ? { ok: true, settings: c.value as unknown as Record<string, unknown> } : { ok: false, error: c.error }
  }
  if (kind === 'snipeit') {
    const url = String(raw['url'] ?? '').trim()
    const error = snipeUrlError(url)
    return error ? { ok: false, error } : { ok: true, settings: { url: snipeBase(url) } }
  }
  return { ok: false, error: `Unknown integration kind ${kind}` }
}
