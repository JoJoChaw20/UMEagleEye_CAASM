// The Reports page list: the chosen organisation's reports of the chosen type (pages/ReportsPage.jsx).
// "all" shows every report, those made before the three types (an older report_type) included.

export const LIST_TYPES = ['all', 'executive', 'weekly', 'monthly']

/** tenant: an organisation id, or empty for every one; type: one of LIST_TYPES (none: all). */
export function filterReports(reports, { tenant = '', type = 'all' } = {}) {
  return reports.filter((r) => (!tenant || r.tenant_id === tenant) && (type === 'all' || r.report_type === type))
}

/** How many reports each type tab holds, for the chosen organisation. */
export function typeCounts(reports, tenant = '') {
  const mine = filterReports(reports, { tenant })
  return Object.fromEntries(LIST_TYPES.map((k) => [k, k === 'all' ? mine.length : mine.filter((r) => r.report_type === k).length]))
}
