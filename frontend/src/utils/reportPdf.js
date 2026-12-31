// The security reports (PDF, built in the browser with jsPDF from GET /reports/data, and in the Worker for queued and
// scheduled reports: workers/src/queues/consumer.ts). Three reports for three readers
// (docs/plans/2026-12-31-reports-split-design.md):
//   executive  reportExecutive.js  the director: situation, top 3 risks, decisions, trend, compliance (1 to 2 pages)
//   weekly     reportWeekly.js     the team lead: act now, late fixes by person, due soon, changes, week against week
//   monthly    reportMonthly.js    management and auditors: scorecard, trends, deadlines, risk, coverage, compliance
// Every organisation together (the platform superadmin's All tenants) is the portfolio summary: reportPortfolio.js.
// The drawing primitives are in reportPdfKit.js; the words in reportText.js, in English or Bahasa Melayu.
import { jsPDF } from 'jspdf'
import { reportDateTime, reportText } from './reportText.js'
import { createKit } from './reportPdfKit.js'
import { buildExecutive } from './reportExecutive.js'
import { buildWeekly } from './reportWeekly.js'
import { buildMonthly } from './reportMonthly.js'
import { buildPortfolio } from './reportPortfolio.js'

const BUILDERS = { executive: buildExecutive, weekly: buildWeekly, monthly: buildMonthly }

export function buildPdf(data, reportType = data?.report_type, lang = data?.language ?? 'en') {
  const type = BUILDERS[reportType] ? reportType : (BUILDERS[data?.report_type] ? data.report_type : 'executive')
  const t = reportText(lang)
  const doc = new jsPDF({ unit: 'mm', format: 'a4' })
  // every organisation (the platform superadmin's All tenants): the portfolio summary for this type's period
  if (data?.portfolio) {
    const kit = createKit(doc, t, lang, `${t.portfolio.name}: ${t.typeNames[type]}`)
    kit.band(t.portfolio.header(t.typeNames[type]), t.periodText[type](data.period, data.generated_at), t.generated(reportDateTime(data.generated_at, lang)))
    kit.situation(data.verdict?.level, t.situation[data.verdict?.level] ?? t.situation.stable, t.portfolio.sentence(data.portfolio.totals))
    buildPortfolio(kit, data, t)
    kit.footer()
    return doc
  }
  const title = t.header[type](data.organisation)
  const kit = createKit(doc, t, lang, `${t.typeNames[type]}: ${data.organisation ?? t.allOrgs}`)
  kit.band(title, t.periodText[type](data.period, data.generated_at), t.generated(reportDateTime(data.generated_at, lang)))
  kit.situation(data.verdict?.level, t.situation[data.verdict?.level] ?? t.situation.stable, t.sentence(data.state))
  BUILDERS[type](kit, data, t)
  kit.footer()
  return doc
}
