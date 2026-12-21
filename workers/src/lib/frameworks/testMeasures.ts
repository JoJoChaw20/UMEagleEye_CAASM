// Test fixture for the framework rows (rmitOrg.test.ts, pdpa.test.ts): an organisation with nothing to flag.
import type { Measures } from './measures'

export const NOW = new Date('2026-11-29T08:00:00Z')

export function cleanMeasures(): Measures {
  return {
    generated_at: NOW.toISOString(),
    assets: { total: 20, computers: 5, computers_with_agent: 5, my_assets: 12, my_assets_no_owner: 0, my_assets_importance_auto: 0 },
    sources: { tools: 2, confirmed: 8, confirmed_percent: 40, listed_only: 3, not_seen: 0, not_in_register: 0, retired_active: 0 },
    new_devices_open: 0,
    baseline: {
      percent: 96.2, assessed: 5, at_target: 5, target: 95, weakest: { title: 'Passwords and sign-in', paras: '10.53', percent: 90 },
      groups: { patches: 100, endpoint: 100, disk: 100, privilege: 96, passwords: 95, remote: 100, network: 98, logging: 97, hardening: 95 },
    },
    pdpa: {
      marked: 3, sensitive: 1, suggested: 0, marked_assessed: 2, marked_below_target: 0,
      marked_exploited: 0, marked_critical: 0, marked_overdue: 0, marked_internet_facing: 0, marked_exposure_alerts: 0,
      marked_retired_active: 0, marked_unseen_30d: 0,
      compromise_open: 0, compromise_on_marked: 0, compromise_unassessed: 0,
      breaches: 1, breaches_open: 0, breaches_overdue: 0,
      dpo: { status: 'appointed', name: 'Aisyah Rahman', email: 'dpo@example.my', registered_on: '2026-10-01' },
      removable: { computers: 5, blocked: 3, read_only: 0, encryption_required: 2, allowed: 0, unknown: 0 },
    },
    vulns: { open_cve_alerts: 4, exploited_open: 0, unsupported_os: 0 },
    fix: { overdue: 0, due_7d: 2, on_time_pct: 100, on_time_resolved: 6, time_to_resolve: [] },
    sbom: { computers: 5, current: 5 },
    networks: { active: 2, mapped_by_network_agent: 1, not_assessed: [] },
    feeds: ['MyCERT', 'CISA KEV', 'ThreatFox'].map((source) => ({ source, ok: true, last_ok_at: '2026-11-28T22:10:00Z' })),
    sightings: { open: 0, host_agents: 5, agents_on: 5 },
    monthly_report: { last_at: '2026-11-01T00:05:00Z', checked: true },
  }
}
