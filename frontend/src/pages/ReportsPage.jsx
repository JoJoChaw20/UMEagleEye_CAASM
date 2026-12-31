import { useState, useEffect } from 'react'
import { FileText, Download, RefreshCw, Clock, ChevronDown, Loader2, Trash2 } from 'lucide-react'
import { buildPdf } from '../utils/reportPdf'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import { reportTitle } from '../utils/reportTitle'
import { reportText } from '../utils/reportText'
import { filterReports, organisationName, platformTitle, splitReports } from '../utils/reportList'

const REPORT_TYPES = ['executive', 'weekly', 'monthly']
const LANGUAGE_NAMES = { en: 'English', ms: 'Bahasa Melayu' }

// ── Helpers ───────────────────────────────────────────────────────

// Save a PDF to the user's computer under the given name
function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const a   = document.createElement('a')
  a.href = url; a.download = filename
  document.body.appendChild(a); a.click()
  document.body.removeChild(a); URL.revokeObjectURL(url)
}

const fileSafe = (name) => name.replace(/[\\/:*?"<>|]/g, '-')
/** The name a report is shown and saved under: the server's ("lab network_report_weekly_….pdf"), else its own. */
const fileName = (r) => r.display_name ?? r.filename
const malaysiaDay = (d = new Date()) => d.toLocaleDateString('en-CA', { timeZone: 'Asia/Kuala_Lumpur' })

/** A list of reports: name, organisation (the superadmin's organisation list), type, when made, and its buttons. */
function ReportTable({ rows, orgName, canDownload, canDelete, onDownload, onDelete, downloading, deleting, empty }) {
  if (!rows.length) {
    return (
      <div className="text-center py-12 text-dark-400">
        <FileText className="w-12 h-12 mx-auto mb-3 opacity-20" />
        <p className="text-sm">{empty}</p>
      </div>
    )
  }
  return (
    <table className="data-table">
      <thead><tr><th>Report Name</th>{orgName && <th>Organisation</th>}<th>Type</th><th>Language</th><th>Generated</th><th>Actions</th></tr></thead>
      <tbody>
        {rows.map(r => (
          <tr key={r.filename}>
            <td className="flex items-center gap-2">
              <FileText className="w-4 h-4 text-accent-red flex-shrink-0" />
              {/* A readable title (what it covers, or the dates a weekly report covers), the file name under it:
                  an organisation's report is named "<organisation>_<file>" (services/reportStore.ts reportFileName) */}
              <span className="min-w-0">
                <span className="block font-medium text-dark-50 text-sm">{r.title ?? reportTitle(r.filename)}</span>
                {(r.title ?? reportTitle(r.filename)) !== fileName(r) && (
                  <span className="block font-mono text-[11px] text-dark-400 truncate" title={fileName(r)}>{fileName(r)}</span>
                )}
              </span>
            </td>
            {orgName && <td className="text-dark-300 text-sm">{orgName(r.tenant_id)}</td>}
            <td className="text-dark-300 text-sm">{reportText('en').typeNames[r.report_type] ?? r.report_type?.replace('_', ' ') ?? '—'}</td>
            <td className="text-dark-300 text-sm">{LANGUAGE_NAMES[r.language] ?? '—'}</td>
            <td className="text-dark-400 text-xs">{r.created_at ? new Date(r.created_at).toLocaleString() : '—'}</td>
            <td>
              <div className="flex items-center gap-2">
                {canDownload && (
                  <button onClick={() => onDownload(r)} disabled={downloading === r.filename}
                    className="btn-secondary text-xs flex items-center gap-1 py-1 px-2">
                    {downloading === r.filename ? <RefreshCw className="w-3 h-3 animate-spin" /> : <Download className="w-3 h-3" />}
                    Download
                  </button>
                )}
                {canDelete && (
                  <button onClick={() => onDelete(r)} disabled={deleting === r.filename}
                    className="text-xs flex items-center gap-1 py-1 px-2 rounded border border-red-500/40 text-red-400 hover:bg-red-500/10 transition-colors disabled:opacity-50">
                    {deleting === r.filename ? <RefreshCw className="w-3 h-3 animate-spin" /> : <Trash2 className="w-3 h-3" />}
                    Delete
                  </button>
                )}
              </div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

// The PDF itself (storyline and layout): utils/reportPdf.js

export default function ReportsPage() {
  const { can, user } = useAuth()
  // the report's language: English or Bahasa Melayu (utils/reportText.js); the user's own by default
  const [reportLang, setReportLang] = useState(user?.language === 'ms' ? 'ms' : 'en')
  const canSnapshot = can('report.snapshot')
  const canGenerate = can('report.generate')
  const canDownload = can('report.download')
  const canRemoveReports = can('report.delete')
  // The platform superadmin is read-only inside organisations: it builds any organisation's report (or the portfolio of
  // all of them), downloads it and keeps it in its own list (1. My reports, POST /reports/platform/upload), which it may
  // delete; the organisations' reports (2.) it can only read
  const isPlatform = user?.role === 'superadmin'
  const canBuild = canGenerate || (isPlatform && can('report.view') && canDownload)
  const [reports,     setReports]     = useState([])
  const [tenantFilter, setTenantFilter] = useState('')   // whose report to make (superadmin); empty: all organisations
  const [orgFilter,   setOrgFilter]   = useState('')     // 2. Organisation reports: whose
  const [orgType,     setOrgType]     = useState('all')  // 2. Organisation reports: which type
  const [orgLang,     setOrgLang]     = useState('all')  // 2. Organisation reports: which language
  const [orgNames,    setOrgNames]    = useState(null)   // tenant_id to name; null until loaded
  const [listLoading, setListLoading] = useState(true)
  const [generating,  setGenerating]  = useState(false)
  const [downloading, setDownloading] = useState(null)
  const [deleting,    setDeleting]    = useState(null)
  const [reportType,  setReportType]  = useState('executive')

  useEffect(() => { loadReports() }, [])
  useEffect(() => {
    if (!isPlatform) return
    client.get('/tenants')
      .then(res => setOrgNames(Object.fromEntries((res.data.tenants ?? []).map(t => [t.tenant_id, t.name]))))
      .catch(() => {})   // names unknown: the column shows … rather than call any organisation deleted
  }, [isPlatform])

  // added: a report just saved, listed at once though KV's list may not show it for a few seconds
  const loadReports = async (added) => {
    setListLoading(true)
    try {
      const res = await client.get('/reports/list')
      const listed = res.data.reports || []
      setReports(added && !listed.some(r => r.filename === added.filename) ? [added, ...listed] : listed)
    } catch (err) { console.error(err) }
    finally { setListLoading(false) }
  }

  const generateReport = async () => {
    setGenerating(true)
    try {
      // the superadmin's organisation picker chooses whose report it is; empty means all organisations
      const params = { type: reportType, lang: reportLang, ...(isPlatform ? { tenant_id: tenantFilter } : {}) }
      const res  = await client.get('/reports/data', { params })
      const doc  = buildPdf(res.data, reportType, reportLang)
      const blob = doc.output('blob')

      if (isPlatform) {
        const t = reportText(reportLang)
        // one organisation's report, or (All tenants) the portfolio summary
        const title = platformTitle(t, reportType, res.data.portfolio ? null : (res.data.organisation ?? t.allOrgs))
        saveBlob(blob, fileSafe(`${title} - ${malaysiaDay()}.pdf`))
        // and kept in 1. My reports, in the platform area (no organisation sees it)
        try {
          const form = new FormData()
          form.append('pdf', blob, `report_${reportType}.pdf`)
          form.append('report_type', reportType)
          form.append('title', title)
          form.append('language', reportLang)
          const kept = await client.post('/reports/platform/upload', form, { headers: { 'Content-Type': 'multipart/form-data' } })
          await loadReports(kept.data?.report)
        } catch (err) {
          console.error('[ReportsPage] keeping the report failed:', err?.message ?? err)
          alert('The PDF downloaded, but it could not be kept in My reports.')
        }
        return
      }
      const form = new FormData()
      form.append('pdf', blob, `report_${reportType}.pdf`)
      form.append('report_type', reportType)
      form.append('language', reportLang)
      const kept = await client.post('/reports/upload', form, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })
      await loadReports(kept.data?.report)
    } catch (err) {
      console.error('[ReportsPage] generation failed:', err?.message ?? err)
      alert(`Failed to generate report: ${err?.message ?? 'Unknown error'}. Check browser console for details.`)
    } finally {
      setGenerating(false)
    }
  }

  const downloadReport = async (r) => {
    setDownloading(r.filename)
    try {
      const res = await client.get(`/reports/download/${r.filename}`, { responseType: 'blob' })
      // a superadmin report downloads under what it covers, as it did when made
      saveBlob(res.data, r.title ? fileSafe(`${r.title} - ${malaysiaDay(new Date(r.created_at))}.pdf`) : fileSafe(fileName(r)))
    } catch (err) { console.error('Download failed:', err) }
    finally { setDownloading(null) }
  }

  const deleteReport = async (r) => {
    if (!window.confirm(`Delete "${r.title ?? fileName(r)}"? This cannot be undone.`)) return
    setDeleting(r.filename)
    try {
      // the superadmin deletes its own reports only (the platform area); an organisation deletes its own
      await client.delete(isPlatform ? `/reports/platform/${r.filename}` : `/reports/delete/${r.filename}`)
      setReports(prev => prev.filter(x => x.filename !== r.filename))
    } catch (err) {
      console.error('Delete failed:', err)
      alert('Failed to delete report.')
    } finally {
      setDeleting(null)
    }
  }

  const triggerSnapshot = async () => {
    try { await client.post('/reports/snapshot'); alert('Posture snapshot saved.') }
    catch (err) { console.error(err) }
  }

  const { mine, orgs } = splitReports(reports)
  const listProps = { canDownload, onDownload: downloadReport, onDelete: deleteReport, downloading, deleting }
  const spinner = (
    <div className="flex justify-center py-20">
      <div className="w-8 h-8 border-4 border-eagle-500/30 border-t-eagle-500 rounded-full animate-spin" />
    </div>
  )

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="page-title">Reports</h1>
          <p className="text-dark-400 text-sm mt-1">Generate and download security posture reports as PDF</p>
        </div>
        <div className="flex gap-2 items-center flex-wrap">
          <TenantSelector value={tenantFilter} onChange={setTenantFilter} />
          {canSnapshot && (
            <button onClick={triggerSnapshot} className="btn-secondary flex items-center gap-2 text-sm">
              <Clock className="w-4 h-4" /> Snapshot Now
            </button>
          )}
          {canBuild && (
            <div className="flex items-stretch">
              <div className="relative">
                <select value={reportType} onChange={e => setReportType(e.target.value)}
                  className="input-field text-sm py-2 pl-3 pr-8 rounded-r-none border-r-0 appearance-none">
                  {REPORT_TYPES.map(v => <option key={v} value={v}>{reportText('en').typeNames[v]}</option>)}
                </select>
                <ChevronDown className="absolute right-2 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-dark-400 pointer-events-none" />
              </div>
              <div className="relative">
                <select value={reportLang} onChange={e => setReportLang(e.target.value)} aria-label="Report language"
                  className="input-field text-sm py-2 pl-3 pr-8 rounded-none border-r-0 appearance-none">
                  <option value="en">English</option>
                  <option value="ms">Bahasa Melayu</option>
                </select>
                <ChevronDown className="absolute right-2 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-dark-400 pointer-events-none" />
              </div>
              <button onClick={generateReport} disabled={generating}
                className="btn-primary flex items-center gap-2 rounded-l-none">
                {generating ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileText className="w-4 h-4" />}
                {generating ? 'Generating...' : isPlatform ? 'Download PDF' : 'Generate PDF'}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Who the chosen report is for and the period it covers */}
      {canBuild && (
        <p className="text-dark-300 text-sm -mt-3">
          {reportText('en').typeHelp[reportType]}
          {isPlatform && (tenantFilter
            ? ' The report is for the organisation chosen above. It downloads to your computer and is kept in My reports below.'
            : ' With All tenants it is a portfolio summary for this period: one row per organisation, worst first, with no device names or usernames. It downloads to your computer and is kept in My reports below.')}
        </p>
      )}

      {isPlatform ? (
        <>
          {/* 1. My reports: what the superadmin made and kept; its own to delete */}
          <section className="space-y-2">
            <div>
              <h2 className="text-base font-semibold text-dark-50">My reports</h2>
              <p className="text-dark-400 text-xs">Reports you downloaded above: the portfolio summary, or one organisation&apos;s report. No organisation sees them.</p>
            </div>
            <div className="glass-card overflow-hidden">
              {listLoading ? spinner : (
                <ReportTable rows={mine} canDelete {...listProps} empty="No reports yet. Choose a type and click Download PDF." />
              )}
            </div>
          </section>

          {/* 2. Organisation reports: each organisation's own, read-only */}
          <section className="space-y-2">
            <div className="flex items-end justify-between flex-wrap gap-3">
              <div>
                <h2 className="text-base font-semibold text-dark-50">Organisation reports</h2>
                <p className="text-dark-400 text-xs">Reports each organisation made or received on schedule. You can download them, not change them.</p>
              </div>
              <div className="flex gap-2 items-center flex-wrap">
                <TenantSelector value={orgFilter} onChange={setOrgFilter} />
                <div className="relative">
                  <select value={orgType} onChange={e => setOrgType(e.target.value)} aria-label="Organisation report type"
                    className="appearance-none bg-dark-800 border border-dark-700 text-dark-200 text-sm rounded-lg pl-3 pr-8 py-1.5 focus:outline-none focus:ring-1 focus:ring-eagle-500/50">
                    <option value="all">All types</option>
                    {REPORT_TYPES.map(v => <option key={v} value={v}>{reportText('en').typeNames[v]}</option>)}
                  </select>
                  <ChevronDown className="absolute right-2 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-dark-400 pointer-events-none" />
                </div>
                <div className="relative">
                  <select value={orgLang} onChange={e => setOrgLang(e.target.value)} aria-label="Organisation report language"
                    className="appearance-none bg-dark-800 border border-dark-700 text-dark-200 text-sm rounded-lg pl-3 pr-8 py-1.5 focus:outline-none focus:ring-1 focus:ring-eagle-500/50">
                    <option value="all">All languages</option>
                    {Object.entries(LANGUAGE_NAMES).map(([v, name]) => <option key={v} value={v}>{name}</option>)}
                  </select>
                  <ChevronDown className="absolute right-2 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-dark-400 pointer-events-none" />
                </div>
              </div>
            </div>
            <div className="glass-card overflow-hidden">
              {listLoading ? spinner : (
                <ReportTable rows={filterReports(orgs, { tenant: orgFilter, type: orgType, lang: orgLang })} orgName={(id) => organisationName(orgNames, id)}
                  canDelete={false} {...listProps}
                  empty={orgType === 'all' && orgLang === 'all' ? 'No organisation reports yet.' : 'No organisation reports match these filters.'} />
              )}
            </div>
          </section>
        </>
      ) : (
        <div className="glass-card overflow-hidden">
          {listLoading ? spinner : reports.length > 0 ? (
            <ReportTable rows={reports} canDelete={canRemoveReports} {...listProps} empty="" />
          ) : (
            <div className="text-center py-20 text-dark-400">
              <FileText className="w-16 h-16 mx-auto mb-4 opacity-20" />
              <p className="text-lg font-medium mb-2">No reports yet</p>
              {canBuild && (
                <>
                  <p className="text-sm mb-4">Select a report type and click Generate PDF</p>
                  <button onClick={generateReport} disabled={generating} className="btn-primary">
                    {generating ? 'Generating...' : 'Generate PDF'}
                  </button>
                </>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
