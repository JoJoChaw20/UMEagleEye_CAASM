// The Reports page list: the chosen organisation's reports of the chosen type (pages/ReportsPage.jsx).
// "all" shows every report, those made before the three types (an older report_type) included.

/** tenant: an organisation id, or empty for every one; type: executive, weekly, monthly or all (the default). */
export function filterReports(reports, { tenant = '', type = 'all' } = {}) {
  return reports.filter((r) => (!tenant || r.tenant_id === tenant) && (type === 'all' || r.report_type === type))
}
