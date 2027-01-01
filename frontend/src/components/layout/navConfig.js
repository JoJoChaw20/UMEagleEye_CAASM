import {
  LayoutDashboard, Bell, FileSearch, Globe, FileText,
  Settings, Radar, Bot, Building2, Package, Boxes, Users, Share2, Crown, ListChecks, Crosshair, BookOpen, Download, SlidersHorizontal, Plug,
  Landmark, ScrollText, Gauge,
} from 'lucide-react'

// One source for the sidebar and the command palette. Items are filtered by the same
// actions the routes in App.jsx are guarded with.
export function buildNavSections(can, role) {
  const item = (action, entry) => (can(action) ? [entry] : [])

  const sections = [
    { label: 'Overview', items: [
      ...item('dashboard.view', { to: '/', icon: LayoutDashboard, label: 'Dashboard', keywords: 'home overview posture' }),
    ]},
    { label: 'Assets', items: [
      ...item('asset.view', { to: '/inventory', icon: Boxes, label: 'Inventory', keywords: 'assets my assets discovered devices graph' }),
      ...item('scan.view', { to: '/discovery', icon: Radar, label: 'Discovery', keywords: 'scan networks nmap passive' }),
      ...item('network.view', { to: '/network-map', icon: Share2, label: 'Network', keywords: 'network map topology routers switches ports cables vlan cdp lldp gateways relationships' }),
    ]},
    { label: 'Security', items: [
      // end: Alerts is not lit while its sub-page is open
      ...item('alert.view', { to: '/alerts', end: true, icon: Bell, label: 'Alerts', keywords: 'events findings cve drift' }),
      // sub-pages of Alerts (sub: drawn indented under it): the SLA, how it is kept, and the detection rules
      ...item('alert.view', { to: '/alerts/sla', end: true, sub: true, icon: ScrollText, label: 'SLA policy',
        keywords: 'sla service level response resolution targets priority p1 p2 p3 p4 fix-time due deadline escalation policy' }),
      ...item('alert.view', { to: '/alerts/sla/performance', sub: true, icon: Gauge, label: 'SLA performance',
        keywords: 'sla compliance mtta mttr breached at risk response resolution trend soc metrics' }),
      ...item('alert.view', { to: '/alerts/rules', sub: true, icon: ListChecks, label: 'Detection rules',
        keywords: 'alert rules detection what raises alerts sources priority tiers ranking' }),
      ...item('advisory.view', { to: '/advisories', icon: FileSearch, label: 'Advisories', keywords: 'remediation ai sla' }),
      ...item('cti.view', { to: '/threat-intel', end: true, icon: Globe, label: 'Threat Intel', keywords: 'ioc feeds kev mitre attack coverage indicators' }),
      // its sub-pages (sub: drawn indented under it), each with its own view action too
      ...(can('cti.view') ? [
        ...item('alert.view', { to: '/threat-intel/matches', sub: true, icon: Crosshair, label: 'Matches', keywords: 'threat intel matches compromise sightings assets' }),
        ...item('ti_event.view', { to: '/threat-intel/events', sub: true, icon: BookOpen, label: 'Events', keywords: 'threat intel events misp campaign share indicators' }),
      ] : []),
      ...item('sbom.view', { to: '/sbom', icon: Package, label: 'SBOM', keywords: 'software packages syft grype' }),
    ]},
    { label: 'Reports', items: [
      ...item('report.view', { to: '/reports', icon: FileText, label: 'Reports', keywords: 'pdf export' }),
      ...item('report.view', { to: '/compliance', icon: Landmark, label: 'Compliance',
        keywords: 'frameworks rmit bnm bank negara pdpa iso 27001 isms annex a regulation standard requirements evidence organisation breach register dpo' }),
    ]},
    { label: 'System', items: [
      ...item('agent.view', { to: '/agents', end: true, icon: Bot, label: 'Agents', keywords: 'eagleeye agent heartbeat status online' }),
      // its sub-pages (sub: drawn indented under it)
      ...item('agent.view', { to: '/agents/install', sub: true, icon: Download, label: 'Install',
        keywords: 'install agent download connection code install code enrol register windows linux macos' }),
      ...item('agent.view', { to: '/agents/defaults', sub: true, icon: SlidersHorizontal, label: 'Defaults',
        keywords: 'agent defaults settings scan policy passive listening sightings' }),
      // Settings is for every signed-in user (profile, password, MFA)
      { to: '/settings', icon: Settings, label: 'Settings', keywords: 'profile mfa password' },
      // Every tenant member: the recipient, successor and approvers are Tenant users
      ...(role === 'tenant_user' || role === 'tenant_superadmin'
        ? [{ to: '/ownership', icon: Crown, label: 'Ownership', keywords: 'transfer owner recovery successor approver handover' }]
        : []),
    ]},
  ]

  const admin = [
    ...(role === 'superadmin' ? [{ to: '/tenants', icon: Building2, label: 'Tenants', keywords: 'organisations contract extension renewal deactivate delete' }] : []),
    // Plan B: drafts from official pages wait here; the chatbot uses one only once it is approved
    ...(role === 'superadmin' ? [{ to: '/knowledge', icon: BookOpen, label: 'Knowledge review', keywords: 'knowledge base drafts gaps learned chatbot feedback thumbs attack cwe release' }] : []),
    ...(role === 'tenant_superadmin' ? [{ to: '/users', icon: Users, label: 'Users', keywords: 'tenant invite roles access actions contract extension renewal' }] : []),
    // Other tools' inventories (Azure, Snipe-IT): connected by the Tenant Superadmin only
    ...(role === 'tenant_superadmin' ? [{ to: '/integrations', icon: Plug, label: 'Integrations', keywords: 'azure cloud snipe-it asset register connect import sync sources' }] : []),
  ]
  if (admin.length) sections.push({ label: 'Admin', items: admin })

  return sections.filter((s) => s.items.length)
}
