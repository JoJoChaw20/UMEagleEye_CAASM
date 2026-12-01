import { useState, useEffect, useCallback, useMemo } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  ArrowLeft, Pencil, Bookmark, MinusCircle, CheckCircle, Trash2, Zap,
  Server, Cpu, Network, Bell, GitBranch, History, Link2, ShieldAlert, Eraser, Package, ClipboardList, Archive, ArchiveRestore,
} from 'lucide-react'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import CriticalityBadge from '../components/common/CriticalityBadge'
import BlastRadiusModal from '../components/common/BlastRadiusModal'
import DuplicatesPanel from '../components/common/DuplicatesPanel'
import { EditAssetModal } from '../components/assets/AssetModals'
import AdoptMatchModal from '../components/assets/AdoptMatchModal'
import { DEVICE_TYPE_META, LIFECYCLE_META, ORIGIN_LABEL, SEEN_BY_META, assetName, buildMatchIndex } from '../components/assets/assetMeta'
import { Section, Field, Empty, fmtDateTime } from '../components/assets/DetailParts'
import {
  AgentOsFields, HardwareSection, InterfacesSection, ListeningSection, PatchesSection, SecuritySection, SoftwareSection, isPhone,
} from '../components/assets/EndpointSections'
import { RISKY_PORTS, SevBadge, StatusBadge, alertLabel, renderDetail, timeAgo } from '../components/common/alertMeta'
import { formatSeen } from '../utils/time'
import { isLocallyAdministeredMac } from '../utils/mac'
import DeviceTypePicker from '../components/assets/DeviceTypePicker'
import { NetworkDeviceSection, NetworkLocationField } from '../components/assets/NetworkSections'
import BaselineSection, { OpenScapSection } from '../components/assets/BaselineSection'
import SourcesSection from '../components/assets/SourcesSection'
import MergeHistory from '../components/assets/MergeHistory'
import PersonalDataField, { UsbStorageField } from '../components/assets/PersonalDataField'
import { BASELINE_PLATFORMS } from '../utils/osLabel'

// How long a device has been up: "18 min", "5 h", "12 days".
function uptimeText(seconds) {
  if (seconds < 3600) return `${Math.max(1, Math.round(seconds / 60))} min`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h`
  const days = Math.floor(seconds / 86400)
  return `${days} day${days === 1 ? '' : 's'}`
}

// An active scan's SNMPv3 engine discovery (agent engine/udp.py): "Huawei · up 12 days · 3 reboots".
function snmpEngineText(v) {
  if (!v || typeof v !== 'object') return String(v)
  return [v.vendor ?? (v.enterprise ? `enterprise ${v.enterprise}` : 'SNMPv3 agent'),
    typeof v.uptime_seconds === 'number' && `up ${uptimeText(v.uptime_seconds)}`,
    typeof v.boots === 'number' && `${v.boots} reboot${v.boots === 1 ? '' : 's'}`].filter(Boolean).join(' · ')
}

// Human labels for the os_info keys written by scan ingest (active, passive, SNMP).
const OS_FIELDS = [
  ['name', 'Operating system'],
  ['accuracy', 'OS match accuracy', (v) => `${v}%`],
  ['os_hint', 'OS named by a service'],
  ['smb_computer_name', 'SMB computer name'],
  ['smb_domain', 'SMB domain'],
  ['smb_fqdn', 'SMB FQDN'],
  ['netbios_name', 'NetBIOS name'],
  ['netbios_workgroup', 'NetBIOS workgroup'],
  ['snmp_engine', 'SNMP agent', (v) => snmpEngineText(v)],
  ['dhcp_device_hint', 'DHCP device hint'],
  ['dhcp_vendor_class', 'DHCP vendor class'],
  ['fingerbank_device', 'Fingerbank device', (v, os) => (os.fingerbank_score ? `${v} (score ${os.fingerbank_score})` : v)],
  ['mdns_name', 'mDNS name'],
  ['mdns_offered', 'mDNS services offered', (v) => (Array.isArray(v) ? v.join(', ') : String(v))],
  ['ssdp_server', 'UPnP server'],
  ['ssdp_types', 'UPnP device types', (v) => (Array.isArray(v) ? v.join(', ') : String(v))],
  ['snmp_sysdescr', 'SNMP description'],
  ['snmp_sysobjectid', 'SNMP object ID'],
  ['snmp_interfaces', 'SNMP interfaces', (v) => (Array.isArray(v) ? `${v.length} interface${v.length === 1 ? '' : 's'}` : String(v))],
]

// Where a field's value came from (assets.field_origin): "from the agent", "set by hand"
function Origin({ asset, field }) {
  const o = asset.fieldOrigin?.[field]
  if (!o?.from) return null
  return <span className="block text-[11px] text-dark-400">{ORIGIN_LABEL[o.from] ?? o.from}</span>
}

// "Seen by": each source with its last time; our sensors first, then what the organisation told us
function SeenByList({ seenBy }) {
  if (!seenBy?.length) return null
  return (
    <span className="flex flex-col gap-0.5">
      {seenBy.map((s) => {
        const m = SEEN_BY_META[s.kind] ?? { label: s.kind }
        return (
          <span key={`${s.kind}|${s.ref}`} className="text-xs">
            <span className="text-dark-100">{m.label}</span>
            {s.name && <span className="text-dark-400"> · {s.name}</span>}
            <span className="text-dark-500"> · {m.sensor ? 'last seen' : 'listed'} {fmtDateTime(s.lastSeen)}</span>
          </span>
        )
      })}
    </span>
  )
}

export default function AssetDetailPage() {
  const { assetId } = useParams()
  const navigate = useNavigate()
  const { can } = useAuth()
  const canEditAsset = can('asset.edit')
  const canViewGraph = can('relationship.view')
  // The asset page needs asset.view only: alerts (alert.view) and SBOMs (sbom.view) are
  // fetched and shown only with their own action
  const canViewAlerts = can('alert.view')
  const canViewSbom = can('sbom.view')

  const [asset, setAsset] = useState(null)
  const [status, setStatus] = useState('loading')   // loading | ready | notfound | error
  const [score, setScore] = useState(null)
  const [addresses, setAddresses] = useState(null)
  const [alerts, setAlerts] = useState(null)        // { items, total }
  const [sbom, setSbom] = useState(undefined)       // undefined = loading, null = none
  const [software, setSoftware] = useState(undefined) // { items, total } from the agent inventory
  const [graph, setGraph] = useState(null)
  const [dupGroups, setDupGroups] = useState([])
  const [notice, setNotice] = useState(null)

  const [editing, setEditing] = useState(false)
  const [showBlast, setShowBlast] = useState(false)
  const [showDuplicates, setShowDuplicates] = useState(false)
  const [adoptTarget, setAdoptTarget] = useState(null)
  const [sbomScan, setSbomScan] = useState(null)    // { status, message } of an SBOM scan started here
  const [invJob, setInvJob] = useState(null)        // { status, message } of a "Collect inventory" job

  const loadAsset = useCallback(async () => {
    try {
      const res = await client.get(`/assets/${assetId}`)
      setAsset(res.data)
      setStatus('ready')
    } catch (err) {
      setStatus(err?.response?.status === 404 ? 'notfound' : 'error')
    }
  }, [assetId])

  // Secondary panels load independently, so one failing never blanks the page.
  const loadPanels = useCallback(() => {
    client.get(`/assets/${assetId}/score`).then((r) => setScore(r.data)).catch(() => setScore(null))
    client.get(`/assets/${assetId}/addresses`).then((r) => setAddresses(r.data.addresses || [])).catch(() => setAddresses([]))
    if (canViewAlerts) {
      client.get('/events', { params: { asset_id: assetId, status: 'open', page_size: 10, sort: 'priority' } })
        .then((r) => setAlerts({ items: r.data.items || [], total: r.data.total ?? (r.data.items || []).length }))
        .catch(() => setAlerts({ items: [], total: 0 }))
    }
    client.get(`/assets/${assetId}/software`).then((r) => setSoftware(r.data)).catch(() => setSoftware({ items: [], total: 0 }))
    if (canViewSbom) {
      client.get('/sboms', { params: { asset_id: assetId, page_size: 1 } })
        .then((r) => setSbom(r.data.items?.[0] ?? null)).catch(() => setSbom(null))
      // An SBOM already running (daily or weekly run, or one asked for elsewhere): follow it
      // too, so "Run SBOM scan" is unavailable until it finishes.
      client.get(`/assets/${assetId}/sbom-scan-status`).then(({ data }) => {
        if (data.status === 'pending' || data.status === 'running') {
          setSbomScan((cur) => cur ?? { status: data.status, mode: data.mode })
        }
      }).catch(() => {})
    } else {
      setSbom(null)
    }
    client.get(`/assets/${assetId}/inventory-job-status`).then(({ data }) => {
      if (data.status === 'pending' || data.status === 'running') setInvJob((cur) => cur ?? { status: data.status })
    }).catch(() => {})
    if (canViewGraph) {
      client.get(`/relationships/graph/${assetId}`).then((r) => setGraph(r.data)).catch(() => setGraph({ nodes: [], edges: [] }))
    }
  }, [assetId, canViewGraph, canViewAlerts, canViewSbom])

  // Duplicates are tenant-wide; scope to the asset's tenant (matters for superadmin).
  const tenantId = asset?.tenantId
  useEffect(() => {
    if (!tenantId) return
    client.get('/assets/duplicates', { params: { tenant_id: tenantId } })
      .then((r) => setDupGroups(r.data.groups || [])).catch(() => setDupGroups([]))
  }, [tenantId, asset?.updatedAt])

  useEffect(() => {
    // Same component is reused when navigating between assets, so close any open
    // dialogs from the previous asset as well.
    setEditing(false); setShowBlast(false); setShowDuplicates(false); setAdoptTarget(null); setNotice(null)
    setStatus('loading'); setAsset(null); setScore(null); setAddresses(null); setAlerts(null)
    setSbom(undefined); setSoftware(undefined); setGraph(null); setDupGroups([]); setSbomScan(null); setInvJob(null)
    loadAsset()
    loadPanels()
  }, [loadAsset, loadPanels])

  useEffect(() => {
    if (!notice) return
    const t = setTimeout(() => setNotice(null), 6000)
    return () => clearTimeout(t)
  }, [notice])

  // While an SBOM scan started here is queued or running, follow it, then reload the panels.
  const sbomActive = sbomScan?.status === 'pending' || sbomScan?.status === 'running'
  useEffect(() => {
    if (!sbomActive) return
    const t = setInterval(async () => {
      try {
        const { data } = await client.get(`/assets/${assetId}/sbom-scan-status`)
        if (data.status === 'pending' || data.status === 'running') {
          setSbomScan((cur) => ({ ...cur, status: data.status, mode: data.mode }))
          return
        }
        setSbomScan({ status: data.status, message: data.status === 'completed'
          ? 'SBOM scan finished. The SBOM and any CVE alerts are updated.'
          : (data.failure_reason || `SBOM scan ${data.status}.`) })
        if (data.status === 'completed') loadPanels()
      } catch { /* keep polling */ }
    }, 10000)
    return () => clearInterval(t)
  }, [sbomActive, assetId, loadPanels])

  // Same for a "Collect inventory" job: it takes seconds once the agent picks it up.
  const invActive = invJob?.status === 'pending' || invJob?.status === 'running'
  useEffect(() => {
    if (!invActive) return
    const t = setInterval(async () => {
      try {
        const { data } = await client.get(`/assets/${assetId}/inventory-job-status`)
        if (data.status === 'pending' || data.status === 'running') {
          setInvJob((cur) => ({ ...cur, status: data.status }))
          return
        }
        setInvJob({ status: data.status, message: data.status === 'completed'
          ? 'Inventory collected. Hardware, OS, patch and software details are up to date.'
          : (data.failure_reason || `Inventory ${data.status}.`) })
        if (data.status === 'completed') { await loadAsset(); loadPanels() }
      } catch { /* keep polling */ }
    }, 5000)
    return () => clearInterval(t)
  }, [invActive, assetId, loadAsset, loadPanels])

  const match = useMemo(() => buildMatchIndex(dupGroups).get(assetId) ?? null, [dupGroups, assetId])

  // ── Actions ──
  const refresh = async () => { await loadAsset(); loadPanels() }

  const setMembership = async (inMyAssets) => {
    await client.patch(`/assets/${assetId}`, { in_my_assets: inMyAssets })
    setNotice(inMyAssets ? 'Added to My Assets.' : 'Moved to Discovered.')
    await refresh()
  }

  const handleAdopt = async () => {
    const mine = (match?.others || []).filter((o) => o.inMyAssets)
    if (mine.length > 0) { setAdoptTarget({ matches: mine, reasons: match.reasons }); return }
    try { await setMembership(true) } catch (err) { alert(err?.response?.data?.detail || 'Failed to add asset to My Assets') }
  }

  const handleRemove = async () => {
    if (!confirm(
      `Move ${assetName(asset)} to Discovered?\n\n` +
      '• It keeps its history, owner and criticality.\n' +
      '• You can adopt it again at any time.'
    )) return
    try { await setMembership(false) } catch (err) { alert(err?.response?.data?.detail || 'Failed to remove asset from My Assets') }
  }

  // Confirming a suggested type sets it by hand (PATCH marks it manual), so scans and
  // hints never change it afterwards.
  const handleConfirmType = async (type) => {
    try {
      await client.patch(`/assets/${assetId}`, { device_type: type })
      setNotice(`Device type set to ${DEVICE_TYPE_META[type]?.label ?? type}.`)
      await refresh()
    } catch (err) {
      alert(err?.response?.data?.detail || 'Failed to set the device type')
    }
  }

  // Archived (not seen for 30 days in Discovered): shown again, and kept 30 more days
  const handleRestore = async () => {
    try {
      await client.patch(`/assets/${assetId}`, { restore: true })
      setNotice('Restored to Discovered.')
      await loadAsset()
    } catch (err) {
      alert(err?.response?.data?.detail || 'Failed to restore the asset')
    }
  }

  const handleBaseline = async () => {
    if (!confirm('Set the baseline to this asset\'s current state?\n\nThis replaces the current baseline (ports, packages, hostname, MAC, exposure and device type).')) return
    try {
      await client.post(`/assets/${assetId}/baseline`, { confirm: true })
      setNotice('Baseline set.')
      await loadAsset()
    } catch (err) {
      alert(err?.response?.data?.detail || 'Failed to set baseline')
    }
  }

  const handleClearInventory = async () => {
    if (!confirm(
      `Clear the agent inventory of ${assetName(asset)}?\n\n` +
      '• Removes the hardware, OS, patch, security and network details and the installed-software list.\n' +
      '• The asset, its scans and alerts are kept.\n' +
      '• The agent on this machine sends a new inventory at its next run unless it is stopped or started with --no-inventory.'
    )) return
    try {
      const res = await client.delete(`/assets/${assetId}/inventory`)
      setNotice(`Inventory cleared (${res.data.software_removed} software entr${res.data.software_removed === 1 ? 'y' : 'ies'} removed).`)
      await refresh()
    } catch (err) {
      alert(err?.response?.data?.detail || 'Failed to clear inventory')
    }
  }

  const handleRunSbom = async () => {
    try {
      const { data } = await client.post(`/assets/${assetId}/scan-sbom`)
      setSbomScan({ status: 'pending', message: data.message })
    } catch (err) {
      setSbomScan({ status: 'failed', message: err?.response?.data?.detail || 'Failed to queue the SBOM scan' })
    }
  }

  const handleCollectInventory = async () => {
    try {
      const { data } = await client.post(`/assets/${assetId}/collect-inventory`)
      setInvJob({ status: data.status, message: data.message })
    } catch (err) {
      setInvJob({ status: 'failed', message: err?.response?.data?.detail || 'Failed to request an inventory' })
    }
  }

  const handleDelete = async () => {
    if (!confirm(
      `Delete ${assetName(asset)} permanently?\n\n` +
      'This permanently deletes the asset and its events, SBOMs, dependencies and relationships, and removes it from the Discovery log. This cannot be undone.'
    )) return
    try {
      await client.delete(`/assets/${assetId}`)
      navigate(asset.inMyAssets ? '/inventory' : '/inventory?scope=discovered', { replace: true })
    } catch (err) {
      alert(err?.response?.data?.detail || 'Failed to delete asset')
    }
  }

  // ── States ──
  if (status === 'loading') {
    return (
      <div className="flex items-center justify-center py-32">
        <div className="w-8 h-8 border-4 border-eagle-500/30 border-t-eagle-500 rounded-full animate-spin" />
      </div>
    )
  }
  if (status !== 'ready') {
    return (
      <div className="glass-card p-10 text-center space-y-3">
        <Server className="w-12 h-12 mx-auto opacity-20" />
        <p className="text-dark-50 font-medium">{status === 'notfound' ? 'Asset not found' : 'Could not load this asset'}</p>
        <p className="text-sm text-dark-400">
          {status === 'notfound' ? 'It may have been deleted or merged into another asset.' : 'Check your connection and try again.'}
        </p>
        <div className="flex justify-center gap-2">
          {status === 'error' && <button onClick={loadAsset} className="btn-secondary text-sm">Retry</button>}
          <Link to="/inventory" className="btn-primary text-sm">Back to inventory</Link>
        </div>
      </div>
    )
  }

  const os = (asset.osInfo ?? {})
  const deviceMeta = DEVICE_TYPE_META[asset.deviceType] ?? DEVICE_TYPE_META.unknown
  const lifecycle = LIFECYCLE_META[asset.lifecycle]
  // the one Last seen: the newest sighting by any of our sensors (scans, listening, the agent)
  const lastSeen = formatSeen(asset.lastSeen, { nullText: 'Not seen yet' })
  const services = Array.isArray(os.services) && os.services.length
    ? os.services
    : (Array.isArray(os.ports) ? os.ports.map((p) => {
        const [port, protocol] = String(p).split('/')
        return { port: Number(port), protocol: protocol || 'tcp' }
      }) : [])
  const osRows = OS_FIELDS.filter(([k]) => os[k] != null && os[k] !== '' && !(Array.isArray(os[k]) && os[k].length === 0))
  const inv = asset.endpointInventory || null
  // The EagleEye app on a phone reports its inventory only (no SBOM, ports, listening services, MAC or
  // serial): its page shows only the cards and rows it fills, unless a network scan found more.
  const phone = isPhone(inv)
  const machine = phone ? 'phone' : 'computer'
  const phoneHides = (v) => phone && (v == null || v === '')
  const baseline = asset.baselineState
  const backHref = asset.inMyAssets ? '/inventory' : '/inventory?scope=discovered'
  const neighbors = graph ? graph.nodes.filter((n) => n.asset_id !== assetId) : []
  const neighborEdges = (id) => (graph?.edges || []).filter((e) => e.source === id || e.target === id)

  return (
    <div className="space-y-6">
      {/* Breadcrumb + header */}
      <div className="space-y-3">
        <Link to={backHref} className="inline-flex items-center gap-1.5 text-sm text-dark-400 hover:text-dark-100">
          <ArrowLeft className="w-4 h-4" /> {asset.inMyAssets ? 'My Assets' : 'Discovered'}
        </Link>

        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div className="flex items-start gap-3">
            <span className="text-3xl leading-none mt-1" aria-hidden="true">{deviceMeta.icon}</span>
            <div>
              <h1 className="page-title break-all">{assetName(asset)}</h1>
              {asset.ipAddress
                ? <div className="font-mono text-sm text-accent-cyan mt-0.5">{asset.ipAddress}</div>
                : <div className="text-sm text-dark-400 mt-0.5">No address yet: listed by your organisation, not seen on a network</div>}
              <div className="flex items-center gap-1.5 flex-wrap mt-2">
                <span className={`text-xs px-2 py-0.5 rounded-full border font-medium ${asset.inMyAssets
                  ? 'bg-green-500/20 text-green-400 border-green-500/30'
                  : 'bg-dark-600/40 text-dark-300 border-dark-500/30'}`}>
                  {asset.inMyAssets ? 'My Assets' : 'Discovered'}
                </span>
                <span className="text-xs px-2 py-0.5 rounded-md border font-medium bg-dark-700/40 text-dark-200 border-dark-600/40">{deviceMeta.label}</span>
                {lifecycle && asset.lifecycle !== 'in_use' && (
                  <span className={`text-xs px-2 py-0.5 rounded-md border font-medium ${lifecycle.inService ? 'bg-dark-700/40 text-dark-200 border-dark-600/40' : 'bg-red-500/10 text-red-300 border-red-500/30'}`}
                    title={lifecycle.inService ? undefined : 'Left out of the counts and scores; an alert says so if it is still seen on the network'}>{lifecycle.label}</span>
                )}
                {asset.isInternetFacing && (
                  <span className="text-xs px-2 py-0.5 rounded-md border font-medium bg-yellow-500/10 text-yellow-400 border-yellow-500/30">Internet-facing</span>
                )}
                {inv && (
                  <span className="text-xs px-2 py-0.5 rounded-md border font-medium bg-eagle-500/10 text-eagle-400 border-eagle-500/30"
                    title={`Inventory reported by the EagleEye agent on ${fmtDateTime(asset.inventoryCollectedAt)}`}>
                    Agent installed
                  </span>
                )}
                {(asset.agents_here ?? []).filter((g) => g.kind === 'network').map((g) => (
                  <Link key={g.agent_id} to="/agents"
                    className="text-xs px-2 py-0.5 rounded-md border font-medium bg-eagle-500/10 text-eagle-400 border-eagle-500/30 hover:underline"
                    title="The EagleEye network agent runs on this machine: it reads the routers and switches">
                    Runs network agent {g.name}
                  </Link>
                ))}
                <span className={`text-xs ${lastSeen.stale ? 'text-amber-400' : 'text-dark-400'}`} title={lastSeen.title || ''}>Last seen {lastSeen.text}</span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {canViewGraph && (
              <button onClick={() => setShowBlast(true)} className="btn-secondary text-sm flex items-center gap-2">
                <Zap className="w-4 h-4 text-yellow-400" /> Blast radius
              </button>
            )}
            {canEditAsset && asset.inMyAssets && (
              <>
                <button onClick={() => setEditing(true)} className="btn-secondary text-sm flex items-center gap-2"><Pencil className="w-4 h-4" /> Edit</button>
                <button onClick={handleBaseline} className="btn-secondary text-sm flex items-center gap-2"><Bookmark className="w-4 h-4" /> Set baseline</button>
                <button onClick={handleRemove} className="btn-secondary text-sm flex items-center gap-2"><MinusCircle className="w-4 h-4" /> Move to Discovered</button>
              </>
            )}
            {canEditAsset && !asset.inMyAssets && (
              <button onClick={handleAdopt} className="btn-primary text-sm flex items-center gap-2"><CheckCircle className="w-4 h-4" /> Adopt into My Assets</button>
            )}
            {can('asset.inventory.collect') && inv && (
              <button onClick={handleCollectInventory} disabled={invActive} className="btn-secondary text-sm flex items-center gap-2"
                title={invActive ? `Waiting for the agent on this ${machine} to send its inventory` : `Ask the EagleEye agent on this ${machine} for a fresh inventory now`}>
                <ClipboardList className={`w-4 h-4 ${invActive ? 'animate-pulse' : ''}`} /> {invActive ? 'Collecting inventory…' : 'Collect inventory'}
              </button>
            )}
            {can('sbom.scan') && inv && !phone && (
              <button onClick={handleRunSbom} disabled={sbomActive} className="btn-secondary text-sm flex items-center gap-2"
                title={sbomActive ? sbomBusyText(sbomScan?.mode) : 'The EagleEye agent on this computer lists its packages and checks them for CVEs'}>
                <Package className={`w-4 h-4 ${sbomActive ? 'animate-pulse' : ''}`} /> {sbomActive ? 'SBOM scan running…' : 'Run SBOM scan'}
              </button>
            )}
            {can('asset.inventory.clear') && (asset.endpointInventory || software?.items?.length > 0) && (
              <button onClick={handleClearInventory} className="btn-secondary text-sm flex items-center gap-2" title="Remove the inventory the agent reported for this machine">
                <Eraser className="w-4 h-4" /> Clear inventory
              </button>
            )}
            {can('asset.delete') && (
              <button onClick={handleDelete} className="btn-secondary text-sm flex items-center gap-2 hover:text-red-400" title="Delete permanently">
                <Trash2 className="w-4 h-4" /> Delete
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Archived: a Discovered device not seen for 30 days (backend services/assetArchive.ts) */}
      {asset.archived && (
        <div className="glass-card flex flex-wrap items-center gap-2 border-dark-500/40 px-4 py-2.5 text-sm" role="status">
          <Archive className="h-4 w-4 shrink-0 text-dark-300" />
          <span className="text-dark-200">
            Archived: not seen for 30 days, so it is hidden from the lists and counts.
            {asset.archive_deletes_at && <> It is deleted on {new Date(asset.archive_deletes_at).toLocaleDateString()} unless it is seen again.</>}
          </span>
          {canEditAsset && (
            <button type="button" onClick={handleRestore} className="btn-secondary ml-auto flex items-center gap-1.5 py-1 text-xs">
              <ArchiveRestore className="h-3.5 w-3.5" /> Restore
            </button>
          )}
        </div>
      )}

      {/* Merges into this asset, undoable for 30 days */}
      <MergeHistory key={asset.assetId} assetId={asset.assetId} canUndo={can('asset.merge')}
        onUndone={(names) => { setNotice(`Merge undone: ${names} ${names.includes(',') ? 'are' : 'is'} back as separate assets.`); loadAsset(); loadPanels() }} />

      {sbomScan && (
        <div className={`glass-card px-4 py-2.5 flex items-center gap-2 text-sm ${sbomScan.status === 'failed' ? 'border-red-500/30' : 'border-eagle-500/30'}`} role="status">
          <Package className={`w-4 h-4 ${sbomScan.status === 'failed' ? 'text-red-400' : 'text-eagle-400'}`} />
          <span className="text-dark-100">
            {sbomScan.status === 'running' ? sbomBusyText(sbomScan.mode) : (sbomScan.message || 'SBOM scan queued: the agent picks it up within 30 seconds.')}
          </span>
          {!sbomActive && <button onClick={() => setSbomScan(null)} className="ml-auto text-xs text-dark-400 hover:text-dark-100">Dismiss</button>}
        </div>
      )}

      {invJob && (
        <div className={`glass-card px-4 py-2.5 flex items-center gap-2 text-sm ${invJob.status === 'failed' ? 'border-red-500/30' : 'border-eagle-500/30'}`} role="status">
          <ClipboardList className={`w-4 h-4 ${invJob.status === 'failed' ? 'text-red-400' : 'text-eagle-400'}`} />
          <span className="text-dark-100">
            {invJob.status === 'running' ? `The agent is collecting the inventory of this ${machine}…`
              : (invJob.message || (phone   // a job still waiting when the page was opened: the server's message is not here
                ? 'Inventory requested. The phone sends it within 15 minutes, at its next check-in, or within 30 seconds while its EagleEye app is open.'
                : 'Inventory requested: the agent sends it within a minute.'))}
          </span>
          {!invActive && <button onClick={() => setInvJob(null)} className="ml-auto text-xs text-dark-400 hover:text-dark-100">Dismiss</button>}
        </div>
      )}

      {notice && (
        <div className="glass-card px-4 py-2.5 flex items-center gap-2 text-sm border-green-500/30" role="status">
          <CheckCircle className="w-4 h-4 text-green-400" /> <span className="text-dark-100">{notice}</span>
        </div>
      )}

      {match && (
        <div className="glass-card px-4 py-3 border-yellow-500/30 space-y-1.5">
          <div className="flex items-center gap-2 text-sm">
            <Link2 className="w-4 h-4 text-yellow-400" />
            <span className="text-dark-100">
              Possible duplicate of {match.others.map((o, i) => (
                <span key={o.assetId}>
                  {i > 0 && ', '}
                  <Link to={`/inventory/${o.assetId}`} className="text-eagle-400 hover:underline">{assetName(o)}</Link>
                  {o.inMyAssets && <span className="text-dark-400"> (My Assets)</span>}
                </span>
              ))}
            </span>
            <button onClick={() => setShowDuplicates(true)} className="ml-auto text-xs text-eagle-400 hover:underline">Review duplicates</button>
          </div>
          <p className="text-xs text-dark-400 pl-6">{match.reasons.join(' · ')}{match.confidence === 'safe' ? ' · safe to merge' : ' · needs review'}</p>
        </div>
      )}

      {/* dense: a one-column card fills a gap left beside a wider one (no phone-style card next to Patches on a computer) */}
      <div className="grid grid-cols-1 xl:grid-cols-3 xl:grid-flow-row-dense gap-6">
        {/* Identity */}
        <Section icon={Server} title="Identity" className="xl:col-span-1">
          <dl>
            <Field label="Hostname">{asset.hostname}</Field>
            <Field label="IP address">{asset.ipAddress ? <span className="font-mono">{asset.ipAddress}</span> : <span className="text-dark-400">Not seen on a network yet</span>}</Field>
            {!phoneHides(asset.macAddress) && <Field label="MAC address">
              {asset.macAddress
                ? <span className="font-mono lowercase">{asset.macAddress}{isLocallyAdministeredMac(asset.macAddress) && <span className="block text-[11px] text-dark-400 normal-case">Private (randomized)</span>}</span>
                : null}
            </Field>}
            {!phoneHides(asset.hardwareVendor) && <Field label="Vendor">{asset.hardwareVendor}</Field>}
            <NetworkLocationField location={asset.networkLocation} />
            <Field label="Device type">
              {!canEditAsset
                ? deviceMeta.label
                : <DeviceTypePicker asset={asset} onChanged={async () => { setNotice('Device type updated.'); await refresh() }} />}
              <span className="block text-[11px] text-dark-400">{typeSourceText(asset)}</span>
              <TypeSuggestion asset={asset} canConfirm={canEditAsset} onConfirm={handleConfirmType} />
            </Field>
            <Field label="Owner">{asset.owner}<Origin asset={asset} field="owner" /></Field>
            {/* What the organisation knows; each says where it came from (field_origin) */}
            {asset.serialNumber && <Field label="Serial number"><span className="font-mono">{asset.serialNumber}</span><Origin asset={asset} field="serial_number" /></Field>}
            {asset.model && <Field label="Model">{asset.model}<Origin asset={asset} field="model" /></Field>}
            {asset.assetTag && <Field label="Asset tag"><span className="font-mono">{asset.assetTag}</span><Origin asset={asset} field="asset_tag" /></Field>}
            {asset.department && <Field label="Department">{asset.department}<Origin asset={asset} field="department" /></Field>}
            {asset.location && <Field label="Location">{asset.location}<Origin asset={asset} field="location" /></Field>}
            {(asset.tags ?? []).length > 0 && <Field label="Tags">
              <span className="flex flex-wrap gap-1">{asset.tags.map((t) => <span key={t} className="text-[11px] px-1.5 py-0.5 rounded border bg-dark-700/40 text-dark-200 border-dark-600/40">{t}</span>)}</span>
            </Field>}
            <Field label="Status">{lifecycle?.label ?? asset.lifecycle}<Origin asset={asset} field="lifecycle" /></Field>
            {!phoneHides(asset.hostKey) && <Field label="Host key">{asset.hostKey}</Field>}
            <Field label="Internet-facing">
              {asset.isInternetFacing ? 'Yes' : 'No'}
              {asset.internetFacingOverride != null && <span className="block text-[11px] text-dark-400">Confirmed by an analyst</span>}
            </Field>
            <PersonalDataField key={asset.assetId} asset={asset} canEdit={canEditAsset} onSaved={() => setNotice('Personal data marking saved.')} />
            <UsbStorageField asset={asset} />
            <Field label="First seen">{fmtDateTime(asset.createdAt)}</Field>
            <Field label="Last seen">{asset.lastSeen ? fmtDateTime(asset.lastSeen) : 'Not seen yet'}</Field>
            <Field label="Seen by"><SeenByList seenBy={asset.seenBy} /></Field>
          </dl>
          {os.ai_description && (
            <p className="mt-3 text-xs text-dark-300"><span className="text-eagle-400/80 font-medium mr-1">AI:</span>{os.ai_description}</p>
          )}
        </Section>

        {/* What connected tools say about this device (only when one lists it) */}
        <SourcesSection asset={asset} inv={inv} />

        {/* Criticality */}
        <Section icon={ShieldAlert} title="Criticality" right={<CriticalityBadge score={asset.criticalityScore} assetId={asset.assetId} footer="computed" />}>
          {score ? <CriticalityExplain score={score} stored={asset.criticalityScore} /> : <Empty>Score breakdown unavailable.</Empty>}
        </Section>

        {/* Operating system */}
        <Section icon={Cpu} title="Operating system">
          {inv || osRows.length ? (
            <dl>
              {inv && <AgentOsFields inv={inv} />}
              {osRows.length > 0 && inv && <p className="pt-3 pb-1 text-[11px] uppercase tracking-wide text-dark-500">Seen by network scans</p>}
              {osRows.map(([k, label, fmt]) => (
                <Field key={k} label={label}>{fmt ? fmt(os[k], os) : String(os[k])}</Field>
              ))}
            </dl>
          ) : <Empty>No OS details collected yet. An active scan, SNMP poll or the EagleEye agent fills this in.</Empty>}
        </Section>

        <NetworkDeviceSection assetId={asset.assetId} device={asset.networkDevice} />
        {inv && <HardwareSection inv={inv} />}
        {/* computers: the security baseline below; this card for phones, and for a computer whose agent is older than the baseline */}
        {inv && (!BASELINE_PLATFORMS.includes(inv.platform) || !asset.baseline) && (
          <SecuritySection inv={inv} checks={asset.postureChecks} score={asset.postureScore}
            title={BASELINE_PLATFORMS.includes(inv.platform) ? 'Security checks (agent older than the baseline)' : 'Phone security checks'} />
        )}
        {inv && <PatchesSection inv={inv} checks={asset.postureChecks} />}
        {inv && BASELINE_PLATFORMS.includes(inv.platform) && <BaselineSection baseline={asset.baseline} />}
        {inv?.openscap && <OpenScapSection result={inv.openscap} />}

        {/* Services (a phone: only when a network scan found some, the app never lists ports) */}
        {(!phone || services.length > 0) && <Section icon={Network} title="Open ports & services" className="xl:col-span-2"
          right={<span className="text-xs text-dark-400">{services.length} open</span>}>
          {services.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead><tr><th>Port</th><th>Service</th><th>Product</th><th>Version</th></tr></thead>
                <tbody>
                  {services.map((s) => (
                    <tr key={`${s.port}/${s.protocol}`}>
                      <td className="font-mono text-sm whitespace-nowrap">
                        {s.port}/{s.protocol}
                        {RISKY_PORTS[s.port] && <span className="ml-2 text-[11px] px-1.5 py-0.5 rounded border bg-red-500/10 text-red-400 border-red-500/30">Risky</span>}
                      </td>
                      <td className="text-sm">{s.service || RISKY_PORTS[s.port] || '—'}</td>
                      <td className="text-sm text-dark-300">{s.product || '—'}</td>
                      <td className="text-sm text-dark-300">{s.version || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty>{asset.source === 'scan_passive' ? 'Passive scans cannot see ports. Run an active scan to list services.'
              : asset.source === 'scan_network' ? 'The network agent reads addresses from the routers and switches, not ports. Run an active scan to list services.'
              : 'No open ports recorded.'}</Empty>
          )}
        </Section>}

        {/* Software */}
        <SoftwareSection software={software} sbom={sbom} inventoryAt={asset.inventoryCollectedAt} phone={phone} />

        {inv && !phone && <ListeningSection inv={inv} className="xl:col-span-2" />}
        {inv && <InterfacesSection inv={inv} />}

        {/* Alerts: only with alert.view */}
        {canViewAlerts && <Section icon={Bell} title="Open alerts" className="xl:col-span-2"
          right={alerts?.total > 0 && (
            <Link to={`/alerts?${new URLSearchParams({ asset_id: assetId, label: assetName(asset) })}`} className="text-xs text-eagle-400 hover:underline">
              View all {alerts.total}
            </Link>
          )}>
          {!alerts ? <Empty>Loading…</Empty> : alerts.items.length ? (
            <ul className="divide-y divide-dark-700/40">
              {alerts.items.map((e) => (
                <li key={e.event_id} className="py-2 flex items-center gap-3">
                  <SevBadge sev={e.severity} />
                  <div className="min-w-0 flex-1">
                    <div className="text-sm text-dark-50 truncate">{alertLabel(e)}</div>
                    <div className="text-xs text-dark-400 truncate">{renderDetail(e)}</div>
                  </div>
                  <StatusBadge status={e.status} note={e.resolution_note} />
                  <span className="text-xs text-dark-400 whitespace-nowrap">{timeAgo(e.last_seen)}</span>
                </li>
              ))}
            </ul>
          ) : <Empty>No open alerts for this asset.</Empty>}
        </Section>}

        {/* Baseline */}
        <Section icon={Bookmark} title="Baseline">
          {baseline ? (
            <dl>
              <Field label="Captured">{fmtDateTime(baseline.captured_at)}</Field>
              <Field label="Set">{baseline.auto_set ? 'Automatically, on first scan' : baseline.captured_from === 'manual' ? 'At creation' : 'By hand'}</Field>
              {!(phone && !baseline.ports?.length) && <Field label="Ports">{baseline.ports_known === false ? 'Not known (passive)' : (baseline.ports?.length ? baseline.ports.join(', ') : 'None')}</Field>}
              <Field label="Packages">{baseline.packages_known ? Object.keys(baseline.packages || {}).length : 'Not known yet'}</Field>
              <Field label="OS version">{baseline.os_version}</Field>
            </dl>
          ) : <Empty>No baseline yet. Drift is tracked once a baseline is set.</Empty>}
        </Section>

        {/* Relationships */}
        {canViewGraph && (
          <Section icon={GitBranch} title="Relationships" className="xl:col-span-2"
            right={graph && <span className="text-xs text-dark-400">{neighbors.length} connected</span>}>
            {!graph ? <Empty>Loading…</Empty> : neighbors.length ? (
              <ul className="divide-y divide-dark-700/40">
                {neighbors.map((n) => (
                  <li key={n.asset_id} className="py-2 flex items-center gap-3">
                    <span aria-hidden="true">{(DEVICE_TYPE_META[n.device_type] ?? DEVICE_TYPE_META.unknown).icon}</span>
                    <div className="min-w-0 flex-1">
                      <Link to={`/inventory/${n.asset_id}`} className="text-sm text-dark-50 hover:text-eagle-400">{n.hostname || n.ip_address}</Link>
                      <div className="font-mono text-xs text-accent-cyan">{n.ip_address}</div>
                    </div>
                    <span className="text-xs text-dark-300">
                      {[...new Set(neighborEdges(n.asset_id).map((e) => e.relationship_type.replace(/_/g, ' ')))].join(', ')}
                    </span>
                  </li>
                ))}
              </ul>
            ) : <Empty>No relationships yet. They are worked out from scans and measured cables, and updated when devices come or go.</Empty>}
          </Section>
        )}

        {/* Address history */}
        <Section icon={History} title="Address history" className={!canViewGraph ? 'xl:col-span-3' : ''}>
          {!addresses ? <Empty>Loading…</Empty> : addresses.length ? (
            <ul className="divide-y divide-dark-700/40">
              {addresses.map((r) => (
                <li key={r.addressId} className="py-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-sm text-accent-cyan">{r.ipAddress}</span>
                    {r.isCurrent
                      ? <span className="text-[11px] px-1.5 py-0.5 rounded border bg-green-500/10 text-green-400 border-green-500/30">Current</span>
                      : <span className="text-[11px] text-dark-400">Ended {new Date(r.endedAt).toLocaleDateString()}</span>}
                  </div>
                  <div className="text-xs text-dark-400 font-mono lowercase">{r.macAddress || 'no MAC'}{r.networkKey ? ` · net ${r.networkKey.slice(0, 8)}` : ''}</div>
                  <div className="text-[11px] text-dark-500">{new Date(r.firstSeen).toLocaleDateString()} – {new Date(r.lastSeen).toLocaleDateString()}</div>
                </li>
              ))}
            </ul>
          ) : <Empty>No address records.</Empty>}
        </Section>
      </div>

      {editing && (
        <EditAssetModal
          asset={asset}
          onClose={() => setEditing(false)}
          onSave={async (patch) => { await client.patch(`/assets/${assetId}`, patch); await refresh() }}
        />
      )}
      {adoptTarget && (
        <AdoptMatchModal
          asset={asset}
          matches={adoptTarget.matches}
          reasons={adoptTarget.reasons}
          onClose={() => setAdoptTarget(null)}
          onReviewDuplicates={() => { setAdoptTarget(null); setShowDuplicates(true) }}
          onAdopt={async () => {
            try { await setMembership(true); setAdoptTarget(null) } catch (err) { alert(err?.response?.data?.detail || 'Failed to add asset to My Assets') }
          }}
        />
      )}
      {showBlast && <BlastRadiusModal assetId={assetId} onClose={() => setShowBlast(false)} />}
      {showDuplicates && (
        <DuplicatesPanel
          tenantId={asset.tenantId ?? ''}
          canMerge={can('asset.merge')}
          canDismiss={can('asset.duplicate.dismiss')}
          onClose={() => setShowDuplicates(false)}
          onMerged={refresh}
        />
      )}
    </div>
  )
}

// ── Criticality explanation ──
// The formula (v2) with each factor and where it came from.
// What the SBOM run in progress is (agents 2.2.6+ say full or quick), for the button and banner.
function sbomBusyText(mode) {
  if (mode === 'quick') return 'A daily SBOM of this device is running (only the folders that changed); it usually finishes within a few minutes.'
  if (mode === 'full') return 'A full SBOM of this device is running; its result will appear here when it finishes.'
  return 'Running: the agent is listing packages and checking them for CVEs.'
}

const SOURCE_TAG = {
  agent: 'agent', manual: 'set by hand', scan: 'scan', analyst: 'analyst', inferred: 'inferred', hostname: 'hostname',
}
const CONFIDENCE_CLS = { high: 'text-green-400', medium: 'text-amber-400', low: 'text-red-400' }

function FactorList({ result }) {
  if (result.details) {
    return (
      <ul className="space-y-1">
        {result.details.map((d) => (
          <li key={d.label} className="text-sm text-dark-100 flex items-start gap-2">
            <span className={`mt-0.5 w-7 flex-shrink-0 text-right tabular-nums ${d.points < 0 ? 'text-green-400' : 'text-eagle-400'}`}>{d.points > 0 ? `+${d.points}` : d.points}</span>
            <span className="flex-1">{d.label}</span>
            <span className="text-[11px] px-1.5 py-0.5 rounded border border-dark-600 text-dark-400 whitespace-nowrap">{SOURCE_TAG[d.source] ?? d.source}</span>
          </li>
        ))}
      </ul>
    )
  }
  return (
    <ul className="space-y-1">
      {result.factors.map((f) => (
        <li key={f} className="text-sm text-dark-100 flex items-start gap-2"><span className="text-eagle-400 mt-0.5">•</span>{f}</li>
      ))}
    </ul>
  )
}

function CriticalityExplain({ score, stored }) {
  return (
    <>
      <p className="text-xs text-dark-400 mb-2">
        How important this asset is if it were compromised, from its own facts. Each line adds to or subtracts from the score.
        Security weaknesses (patches, antivirus, encryption) are in the posture score, not here.
        {score.confidence && <> Confidence: <span className={CONFIDENCE_CLS[score.confidence]}>{score.confidence}</span>.</>}
      </p>
      <FactorList result={score} />
      {score.unknowns?.length > 0 && <p className="mt-2 text-xs text-dark-400">Not known yet: {score.unknowns.join(', ')}.</p>}
      {(score.score !== stored || (score.stored_model != null && score.stored_model !== score.model)) && (
        <p className="mt-3 text-xs text-amber-400">The stored score ({stored}) is not from the current formula ({score.score}). It updates on the next scan or inventory, or overnight.</p>
      )}
    </>
  )
}

// ── Device type: where it came from, and a pending suggestion (classifier v2) ──
function typeSourceText(asset) {
  const hint = asset.deviceTypeHint
  if (asset.deviceTypeSource === 'manual') return 'Set by hand'
  if (asset.deviceTypeSource === 'agent') return 'Confirmed by agent'
  if (asset.deviceType === 'unknown') return 'Not identified yet'
  if (hint?.auto && hint.type === asset.deviceType) return `Inferred from ${hint.evidence}`
  return 'Inferred from scans'
}

const HINT_CONF_CLS = { high: 'text-green-400', medium: 'text-amber-400', low: 'text-dark-300' }

function TypeSuggestion({ asset, canConfirm, onConfirm }) {
  const hint = asset.deviceTypeHint
  if (!hint || asset.deviceType !== 'unknown') return null
  return (
    <span className="block mt-1.5 rounded border border-dark-700/60 bg-dark-900/40 px-2 py-1.5 text-[11px] text-dark-300">
      Suggested: <span className="text-dark-100">{hint.label}</span>
      {' '}(<span className={HINT_CONF_CLS[hint.confidence]}>{hint.confidence} confidence</span>), from {hint.evidence}.
      {hint.type && canConfirm && (
        <button onClick={() => onConfirm(hint.type)} className="block mt-1 text-eagle-400 hover:underline">
          Confirm as {DEVICE_TYPE_META[hint.type]?.label ?? hint.type}
        </button>
      )}
      {!hint.type && <span className="block mt-1 text-dark-400">The exact type is not known; choose it above.</span>}
    </span>
  )
}
