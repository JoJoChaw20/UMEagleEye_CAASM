import { useState, useEffect } from 'react'
import { FileText, Download, RefreshCw, Clock, ChevronDown, Loader2, Trash2 } from 'lucide-react'
import { buildPdf } from '../utils/reportPdf'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import { reportTitle } from '../utils/reportTitle'
import { reportText } from '../utils/reportText'
import { filterReports } from '../utils/reportList'

const REPORT_TYPES = ['executive', 'weekly', 'monthly']

// ── Helpers ───────────────────────────────────────────────────────

// Save a PDF to the user's computer under the given name
function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const a   = document.createElement('a')
  a.href = url; a.download = filename
  document.body.appendChild(a); a.click()
  document.body.removeChild(a); URL.revokeObjectURL(url)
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
  // The platform superadmin is read-only: it builds any organisation's report (or all of them) and downloads it,
  // without storing it in the list (POST /reports/upload is refused to it)
  const isPlatform = user?.role === 'superadmin'
  const canBuild = canGenerate || (isPlatform && can('report.view') && canDownload)
  const [reports,     setReports]     = useState([])
  const [tenantFilter, setTenantFilter] = useState('')
  const [listLoading, setListLoading] = useState(true)
  const [generating,  setGenerating]  = useState(false)
  const [downloading, setDownloading] = useState(null)
  const [deleting,    setDeleting]    = useState(null)
  const [reportType,  setReportType]  = useState('executive')

  useEffect(() => { loadReports() }, [])

  const loadReports = async () => {
    setListLoading(true)
    try {
      const res = await client.get('/reports/list')
      setReports(res.data.reports || [])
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
        const day = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kuala_Lumpur' })
        // one organisation's report, or (All tenants) the portfolio summary
        const name = res.data.portfolio ? `${t.portfolio.name} (${t.typeNames[reportType]})` : `${t.typeNames[reportType]} - ${res.data.organisation ?? t.allOrgs}`
        saveBlob(blob, `${name} - ${day}.pdf`.replace(/[\\/:*?"<>|]/g, '-'))
        return
      }
      const form = new FormData()
      form.append('pdf', blob, `report_${reportType}.pdf`)
      form.append('report_type', reportType)
      await client.post('/reports/upload', form, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })
      await loadReports()
    } catch (err) {
      console.error('[ReportsPage] generation failed:', err?.message ?? err)
      alert(`Failed to generate report: ${err?.message ?? 'Unknown error'}. Check browser console for details.`)
    } finally {
      setGenerating(false)
    }
  }

  const downloadReport = async (filename) => {
    setDownloading(filename)
    try {
      const res = await client.get(`/reports/download/${filename}`, { responseType: 'blob' })
      saveBlob(res.data, filename)
    } catch (err) { console.error('Download failed:', err) }
    finally { setDownloading(null) }
  }

  const deleteReport = async (filename) => {
    if (!window.confirm(`Delete "${filename}"? This cannot be undone.`)) return
    setDeleting(filename)
    try {
      await client.delete(`/reports/delete/${filename}`)
      setReports(prev => prev.filter(r => r.filename !== filename))
    } catch (err) {
      console.error('Delete failed:', err)
      alert('Failed to delete report.')
    } finally {
      setDeleting(null)
    }
  }

  // the superadmin's portfolio summary (All tenants) as a spreadsheet: the same rows as the PDF
  const [exportingCsv, setExportingCsv] = useState(false)
  const downloadPortfolioCsv = async () => {
    setExportingCsv(true)
    try {
      const res = await client.get('/reports/portfolio.csv', { params: { type: reportType }, responseType: 'blob' })
      const day = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kuala_Lumpur' })
      saveBlob(res.data, `portfolio-summary-${reportType}-${day}.csv`)
    } catch (err) {
      console.error('[ReportsPage] CSV export failed:', err?.message ?? err)
      alert('Failed to export the portfolio summary.')
    } finally { setExportingCsv(false) }
  }

  const triggerSnapshot = async () => {
    try { await client.post('/reports/snapshot'); alert('Posture snapshot saved.') }
    catch (err) { console.error(err) }
  }

  // the platform superadmin's organisation and type dropdowns also filter the list; others see every type
  const listType = isPlatform ? reportType : 'all'
  const filteredReports = filterReports(reports, { tenant: tenantFilter, type: listType })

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
          {canBuild && isPlatform && !tenantFilter && (
            <button onClick={downloadPortfolioCsv} disabled={exportingCsv} className="btn-secondary flex items-center gap-2 text-sm">
              {exportingCsv ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
              Download CSV
            </button>
          )}
        </div>
      </div>

      {/* Who the chosen report is for and the period it covers */}
      {canBuild && (
        <p className="text-dark-300 text-sm -mt-3">
          {reportText('en').typeHelp[reportType]}
          {isPlatform && (tenantFilter
            ? ' The report is for the organisation chosen above; it downloads to your computer and is not stored here.'
            : ' With All tenants it is a portfolio summary for this period: one row per organisation, worst first, with no device names or usernames. It downloads to your computer and is not stored here. Download CSV gives the same rows as a spreadsheet.')}
        </p>
      )}

      <div className="glass-card overflow-hidden">
        {listLoading ? (
          <div className="flex justify-center py-20">
            <div className="w-8 h-8 border-4 border-eagle-500/30 border-t-eagle-500 rounded-full animate-spin" />
          </div>
        ) : filteredReports.length > 0 ? (
          <table className="data-table">
            <thead><tr><th>Report Name</th><th>Type</th><th>Generated</th><th>Actions</th></tr></thead>
            <tbody>
              {filteredReports.map(r => (
                <tr key={r.filename}>
                  <td className="flex items-center gap-2">
                    <FileText className="w-4 h-4 text-accent-red flex-shrink-0" />
                    {/* A readable title (the dates a weekly report covers, not its ISO week), the file name under it */}
                    <span className="min-w-0">
                      <span className="block font-medium text-dark-50 text-sm">{reportTitle(r.filename)}</span>
                      {reportTitle(r.filename) !== r.filename && (
                        <span className="block font-mono text-[11px] text-dark-400 truncate" title={r.filename}>{r.filename}</span>
                      )}
                    </span>
                  </td>
                  <td className="text-dark-300 text-sm">{reportText('en').typeNames[r.report_type] ?? r.report_type?.replace('_', ' ') ?? '—'}</td>
                  <td className="text-dark-400 text-xs">{r.created_at ? new Date(r.created_at).toLocaleString() : '—'}</td>
                  <td>
                    <div className="flex items-center gap-2">
                      {canDownload && (
                        <button onClick={() => downloadReport(r.filename)} disabled={downloading===r.filename}
                          className="btn-secondary text-xs flex items-center gap-1 py-1 px-2">
                          {downloading===r.filename ? <RefreshCw className="w-3 h-3 animate-spin" /> : <Download className="w-3 h-3" />}
                          Download
                        </button>
                      )}
                      {canRemoveReports && (
                        <button onClick={() => deleteReport(r.filename)} disabled={deleting===r.filename}
                          className="text-xs flex items-center gap-1 py-1 px-2 rounded border border-red-500/40 text-red-400 hover:bg-red-500/10 transition-colors disabled:opacity-50">
                          {deleting===r.filename ? <RefreshCw className="w-3 h-3 animate-spin" /> : <Trash2 className="w-3 h-3" />}
                          Delete
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="text-center py-20 text-dark-400">
            <FileText className="w-16 h-16 mx-auto mb-4 opacity-20" />
            <p className="text-lg font-medium mb-2">{listType === 'all' ? 'No reports yet' : `No ${reportText('en').typeNames[listType]} reports yet`}</p>
            {canBuild && (
              <>
                <p className="text-sm mb-4">Select a report type and click {isPlatform ? 'Download PDF' : 'Generate PDF'}</p>
                <button onClick={generateReport} disabled={generating} className="btn-primary">
                  {generating ? 'Generating...' : isPlatform ? 'Download PDF' : 'Generate PDF'}
                </button>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
