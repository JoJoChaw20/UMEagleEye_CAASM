// The Reports page lists (pages/ReportsPage.jsx). An organisation sees its own reports, every type. The platform
// superadmin sees two: 1. My reports, those it made and kept (of no organisation, deletable by it), and 2. Organisation
// reports, read-only, filtered by organisation, type and language. "all" shows every report, those made before the three types
// (an older report_type) included.

/**
 * tenant: an organisation id, or empty for every one; type: executive, weekly, monthly or all (the default);
 * lang: en, ms or all (the default). A report whose language could not be read from its PDF (services/reportIdentify.ts)
 * shows under "all" only.
 */
export function filterReports(reports, { tenant = '', type = 'all', lang = 'all' } = {}) {
  return reports.filter((r) => (!tenant || r.tenant_id === tenant) && (type === 'all' || r.report_type === type)
    && (lang === 'all' || r.language === lang))
}

/** The superadmin's own reports (no organisation) apart from the organisations'. */
export function splitReports(reports) {
  return { mine: reports.filter((r) => r.tenant_id == null), orgs: reports.filter((r) => r.tenant_id != null) }
}

/** What a superadmin report covers: the portfolio summary of a type, or one organisation's report of a type. */
export function platformTitle(t, type, organisation) {
  return organisation ? `${t.typeNames[type]} - ${organisation}` : `${t.portfolio.name} (${t.typeNames[type]})`
}

/**
 * The organisation an organisation report belongs to, by its tenant_id (names: the superadmin's /tenants, id to name;
 * null while loading). An organisation since deleted is named as such: its report and PDF keep no name of their own.
 */
export function organisationName(names, tenantId) {
  if (!names) return '…'
  return names[tenantId] ?? 'Deleted organisation'
}
