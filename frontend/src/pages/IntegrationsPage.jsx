// Integrations: other tools' inventories read through their APIs (backend routes/integrations.ts). Built
// like the Threat Intelligence pages: summary tiles, one table of connections, and the side panel for a
// connection's details and records (a short paged list inside it) and for the connect / edit form, which
// asks before discarding changes. The Tenant Superadmin connects Azure VMs and Amazon EC2 (no stored secret: they
// trust UMEagleEye's token issuer), Snipe-IT and any other REST/JSON tool (Custom API; key stored encrypted, never
// shown again). An uploaded spreadsheet is listed here too. Read-only. Statuses: synced, out of date (missed the
// nightly sync), failed, paused, uploaded.
import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Archive, Check, Cloud, Copy, Database, ExternalLink, FileSpreadsheet, FlaskConical, Link2, ListX, Pause, Pencil, Play, Plug, Plus, RefreshCw, Trash2, Upload } from 'lucide-react'
import client from '../api/client'
import { ConfirmDialog, RowMenu, SidePanel, Spinner, StatTile, Toast, ago, useToast } from '../components/common/PageParts'
import { EmptyState, FilterBar, FilterChip, ListTotal, PanelList, plural } from '../components/common/ListParts'
import { Badge } from '../components/threatintel/tiParts'
import { matchedByText } from '../components/assets/ListedOnly'
import { PERMISSIONS_POLICY, accountFromArn, trustPolicy } from '../utils/awsPolicy'
import CustomApiForm, { customReady } from '../components/integrations/CustomApiForm'

const CUSTOM_START = { auth: 'bearer', mapping: {}, paging: { type: 'none' }, category: 'register' }

const KINDS = {
  azure: { label: 'Azure virtual machines', short: 'Azure', icon: Cloud, hint: 'Your cloud servers, from Azure Resource Graph' },
  aws: { label: 'Amazon EC2', short: 'AWS', icon: Cloud, hint: 'Your cloud servers, from the EC2 API' },
  snipeit: { label: 'Snipe-IT asset register', short: 'Snipe-IT', icon: Archive, hint: 'Your asset register: tags, owners, status' },
  // any other tool with a REST API (components/integrations/CustomApiForm.jsx)
  custom: { label: 'Custom API', short: 'Custom API', icon: Plug, hint: 'Any other tool with a REST API that answers JSON: you map its fields' },
  // made by uploading a list on Inventory (Add asset → Import your asset list), not connected here
  spreadsheet: { label: 'Spreadsheet', short: 'Spreadsheet', icon: FileSpreadsheet, hint: 'Your own asset list, uploaded from Excel', uploaded: true },
}
const kindOf = (k) => KINDS[k] ?? { label: k, short: k, icon: Plug }
const errText = (err, fallback) => err?.response?.data?.detail || fallback
const regionList = (v) => (Array.isArray(v) ? v : String(v ?? '').split(',')).map((r) => String(r).trim()).filter(Boolean)
const awsWhere = (s) => {
  const account = accountFromArn(s?.role_arn)
  const regions = regionList(s?.regions)
  return `${account ? `Account ${account}` : '—'}${regions.length ? ` · ${regions.join(', ')}` : ' · regions found automatically'}`
}
const where = (i) => (i.kind === 'azure' ? `Subscription ${i.settings?.subscription_id ?? '—'}`
  : i.kind === 'aws' ? awsWhere(i.settings)
  : i.kind === 'spreadsheet' ? `Uploaded file${i.settings?.file_name ? ` ${i.settings.file_name}` : ''}` : i.settings?.url ?? '—')

const STATUS = {
  ok:      { label: 'Synced', cls: 'border-green-500/40 bg-green-500/10 text-green-300' },
  failed:  { label: 'Last sync failed', cls: 'border-red-500/40 bg-red-500/10 text-red-300' },
  paused:  { label: 'Paused', cls: 'border-amber-500/40 bg-amber-500/10 text-amber-300' },
  never:   { label: 'Not synced yet', cls: 'border-dark-600 bg-dark-700/60 text-dark-300' },
  // synced fine once, but the nightly sync has not run for it since (a failing nightly job, or no job at all)
  stale:   { label: 'Out of date', cls: 'border-amber-500/40 bg-amber-500/10 text-amber-300' },
  // a spreadsheet is never synced: it is as current as its last upload
  uploaded: { label: 'Uploaded', cls: 'border-sky-500/40 bg-sky-500/10 text-sky-300' },
}
// Synced every night: a connection whose last sync is older than this missed one (the Threat Intel page's 36 h)
const STALE_HOURS = 36
const statusOf = (i) => {
  if (!i.enabled) return 'paused'
  if (i.last_sync_at == null) return 'never'
  if (!i.last_sync_ok) return 'failed'
  if (KINDS[i.kind]?.uploaded) return 'uploaded'
  return Date.now() - new Date(i.last_sync_at).getTime() > STALE_HOURS * 3_600_000 ? 'stale' : 'ok'
}
const statusTitle = (i, s) => (s === 'failed' ? i.last_error ?? ''
  : s === 'stale' ? `Synced every night, but its last sync was ${ago(i.last_sync_at)}: the nightly sync has not run for it since. Sync now updates it.`
  : s === 'paused' ? 'Paused: not synced at night until resumed (Sync once now is in the ⋯ menu).'
  : undefined)
const RECORD_STATUS = { active: 'text-green-400', inactive: 'text-dark-400', retired: 'text-amber-400', lost: 'text-red-400' }

// ── Shared actions: test, sync, pause / resume (toasts for the result) ──
function useActions(showToast, onChanged) {
  const [busy, setBusy] = useState('')
  const run = useCallback(async (what, i) => {
    setBusy(`${what}:${i.integration_id}`)
    try {
      if (what === 'test') {
        const { data } = await client.post(`/integrations/${i.integration_id}/test`)
        const names = (data.sample ?? []).map((s) => s.name || s.asset_tag || s.serial).filter(Boolean)
        let msg = data.ok ? `${i.name}: signed in and read ${plural(data.count, 'record')}${names.length ? ` (${names.join(', ')})` : ''}.` : `${i.name}: ${data.error}`
        if (data.ok && i.kind === 'aws') {
          const found = data.regions ?? []
          const skipped = data.skipped ?? []
          msg += ` ${regionList(i.settings?.regions).length ? 'Regions read' : 'Regions found'}: ${found.length ? found.join(', ') : 'none with servers'}.`
          if (skipped.length) msg += ` Skipped: ${skipped.map((s) => (typeof s === 'string' ? s : s.region ?? s.name ?? JSON.stringify(s))).join(', ')}.`
          if (data.truncated) msg += ' This is a partial sample: Sync now reads everything.'
        }
        showToast(msg, data.ok ? 'success' : 'error')
      } else if (what === 'sync') {
        const { data } = await client.post(`/integrations/${i.integration_id}/sync`)
        const alerts = data.alerts && (data.alerts.opened || data.alerts.resolved)
          ? ` Alerts: ${data.alerts.opened} opened, ${data.alerts.resolved} resolved.` : ''
        const made = data.assets_created ? ` ${plural(data.assets_created, 'device')} added to the inventory.` : ''
        showToast(data.ok
          ? `${i.name} synced: ${plural(data.records, 'record')}, ${data.matched} matched to an asset, ${data.added} new, ${data.changed} changed, ${data.removed} removed.${made}${alerts}`
          : `${i.name}: ${data.error}`, data.ok ? 'success' : 'error')
        onChanged()
      } else if (what === 'inventory') {
        // D1: its devices become assets in My Assets ("listed, not seen yet"), at the next sync
        if (!i.create_assets && !confirm(`Add ${i.name}'s devices to the inventory?\n\nAt each sync, a device it lists that matches no asset is added to My Assets as "listed, not seen yet": no IP address, not scored until an agent or scan sees it. Retired and lost devices are not added. Turning this off later keeps the assets already added.`)) return
        await client.patch(`/integrations/${i.integration_id}`, { create_assets: !i.create_assets })
        showToast(i.create_assets ? `${i.name} no longer adds devices; the ones it added stay.` : `${i.name} adds its devices to the inventory from the next sync. Press Sync now to start.`, 'info')
        onChanged()
      } else if (what === 'toggle') {
        await client.patch(`/integrations/${i.integration_id}`, { enabled: !i.enabled })
        showToast(i.enabled ? `${i.name} paused: it is not synced until resumed.` : `${i.name} resumed.`, 'info')
        onChanged()
      }
    } catch (err) {
      showToast(errText(err, 'That did not work'), 'error')
    } finally { setBusy('') }
  }, [showToast, onChanged])
  return { busy, run }
}

function CopyField({ label, value }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500) } catch { /* no clipboard */ }
  }
  return (
    <div>
      <div className="text-xs text-dark-400">{label}</div>
      <div className="mt-0.5 flex items-center gap-2">
        <code className="min-w-0 flex-1 whitespace-pre-wrap break-all rounded border border-dark-700 bg-dark-950/40 px-2 py-1.5 text-xs text-dark-100">{value}</code>
        <button type="button" onClick={copy} className="btn-secondary px-2 py-1.5 text-xs" title="Copy" aria-label={`Copy ${label}`}>
          {copied ? <Check className="h-3.5 w-3.5 text-green-400" /> : <Copy className="h-3.5 w-3.5" />}
        </button>
      </div>
    </div>
  )
}

// Azure portal pages for the connect steps (the user signs in to their own Azure account there)
const AZURE_LINKS = {
  directories: 'https://portal.azure.com/#settings/directory',
  directory: 'https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/Overview',
  subscriptions: 'https://portal.azure.com/#view/Microsoft_Azure_Billing/SubscriptionsBladeV2',
  createIdentity: 'https://portal.azure.com/#create/Microsoft.ManagedIdentity',
  identities: 'https://portal.azure.com/#browse/Microsoft.ManagedIdentity%2FuserAssignedIdentities',
}

const ExtLink = ({ href, children }) => (
  <a href={href} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-0.5 text-accent-cyan hover:underline">
    {children}<ExternalLink className="h-3 w-3" aria-hidden="true" />
  </a>
)

// Snipe-IT runs at the customer's own address, so links to its pages are built from the URL typed in
// the form (same base as the server's snipeBase: no trailing slash or /api/v1); null until it is https
const SNIPE_DOCS = {
  hosted: 'https://snipeitapp.com/',
  docker: 'https://snipe-it.readme.io/docs/docker',
  tunnel: 'https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/',
  tokens: 'https://snipe-it.readme.io/reference/generating-api-tokens',
}
function snipeLink(raw, path) {
  try {
    const u = new URL((raw ?? '').trim())
    if (u.protocol !== 'https:') return null
    return `${u.origin}${u.pathname.replace(/\/+$/, '').replace(/\/api\/v1$/i, '')}${path}`
  } catch { return null }
}
const SnipePage = ({ url, path, children }) => {
  const href = snipeLink(url, path)
  return href ? <ExtLink href={href}>{children}</ExtLink> : <b>{children}</b>
}

function SnipeGuide({ url }) {
  return (
    <div className="space-y-3 rounded-lg border border-dark-700/60 p-4">
      <ol className="list-decimal space-y-1.5 pl-4 text-xs text-dark-300">
        <li>
          Snipe-IT must answer on <b>https://</b> with a host name, reachable from the internet: <ExtLink href={SNIPE_DOCS.hosted}>Snipe-IT hosting</ExtLink>,
          or your own server published with a domain name (for example a <ExtLink href={SNIPE_DOCS.tunnel}>Cloudflare Tunnel</ExtLink> in front
          of a <ExtLink href={SNIPE_DOCS.docker}>Docker install</ExtLink>). A server reachable only inside your network cannot be read yet.
        </li>
        <li>
          Recommended: a read-only account. <SnipePage url={url} path="/admin/groups/create">Create a group</SnipePage> that may only
          <b> view assets</b>, then <SnipePage url={url} path="/users/create">create a user</SnipePage> in it (for example <i>umeagleeye</i>).
        </li>
        <li>
          Sign in as that user → your name → <SnipePage url={url} path="/account/api">Manage API keys</SnipePage> → <b>Create new token</b>,
          and copy it at once: Snipe-IT shows it only once (<ExtLink href={SNIPE_DOCS.tokens}>help</ExtLink>).
        </li>
        <li>
          Optional: matching uses serial number and asset tag. To match by MAC address too, add a <SnipePage url={url} path="/fields">custom field</SnipePage> whose
          name contains <b>MAC</b> to your assets' fieldset.
        </li>
      </ol>
      {!snipeLink(url, '') && <p className="text-xs text-dark-500">Type your Snipe-IT address above to turn these steps into links to your own Snipe-IT pages.</p>}
    </div>
  )
}

function AzureTrust({ trust }) {
  if (!trust) return <p className="text-sm text-amber-400">Azure is not set up on this server yet (no token issuer).</p>
  return (
    <div className="space-y-3 rounded-lg border border-dark-700/60 p-4">
      <ol className="list-decimal space-y-1.5 pl-4 text-xs text-dark-300">
        <li>
          <ExtLink href={AZURE_LINKS.createIdentity}>Create a user-assigned managed identity</ExtLink>: pick the subscription,
          any resource group and region, name it (for example <i>umeagleeye-reader</i>), then <b>Review + create</b>.
        </li>
        <li>
          Open the <ExtLink href={AZURE_LINKS.subscriptions}>subscription</ExtLink> → <b>Access control (IAM)</b> → <b>Add role assignment</b> →
          role <b>Reader</b> → assign access to <b>Managed identity</b> → select the identity → <b>Review + assign</b>.
          Reader on the subscription covers every VM in it; to limit what is read, assign it on a resource group instead.
        </li>
        <li>
          Open the <ExtLink href={AZURE_LINKS.identities}>managed identity</ExtLink> → <b>Federated credentials</b> → <b>Add credential</b> →
          scenario <b>Other issuer</b>, and paste these three values exactly.
        </li>
      </ol>
      <p className="text-xs text-dark-400">No password or secret is created or stored.</p>
      <CopyField label="Issuer URL" value={trust.issuer} />
      <CopyField label="Subject identifier" value={trust.subject} />
      <CopyField label="Audience" value={trust.audience} />
    </div>
  )
}

const AWS_LINKS = {
  provider: 'https://console.aws.amazon.com/iam/home#/identity_providers/create',
  createRole: 'https://console.aws.amazon.com/iam/home#/roles/create',
  roles: 'https://console.aws.amazon.com/iam/home#/roles',
}

function AwsTrust({ trust, roleArn }) {
  if (!trust) return <p className="text-sm text-amber-400">Amazon EC2 is not set up on this server yet (no token issuer).</p>
  const account = accountFromArn(roleArn)
  return (
    <div className="space-y-3 rounded-lg border border-dark-700/60 p-4">
      <ol className="list-decimal space-y-1.5 pl-4 text-xs text-dark-300">
        <li>
          In IAM, <ExtLink href={AWS_LINKS.provider}>add an identity provider</ExtLink>: type <b>OpenID Connect</b>, paste the Provider URL and
          Audience below, then <b>Add provider</b>. Do this once per AWS account. Do not pick a provider template (such as
          Okta) and leave <b>Identity propagation</b> off: UMEagleEye does not use it, and AWS then refuses the sign-in.
        </li>
        <li>
          <ExtLink href={AWS_LINKS.createRole}>Create a role</ExtLink> → <b>Custom trust policy</b> and paste the trust policy below
          {account ? '' : ' (your account number fills in once you type the Role ARN in the field below the steps)'}. Choose <b>Next</b>.
        </li>
        <li>
          On the permissions page choose <b>Create policy</b>, open the <b>JSON</b> tab and paste the permissions policy below. It can only list
          regions and read servers. Attach it to the role, name the role (for example <i>umeagleeye-reader</i>) and create it.
        </li>
        <li>
          Open the <ExtLink href={AWS_LINKS.roles}>role</ExtLink> and copy its <b>ARN</b> into the Role ARN field below.
        </li>
      </ol>
      <p className="text-xs text-dark-400">No password or access key is created or stored.</p>
      <CopyField label="Provider URL (issuer)" value={trust.issuer} />
      <CopyField label="Audience" value={trust.audience} />
      <CopyField label="Subject (for reference; it is already in the trust policy)" value={trust.subject} />
      <CopyField label="Trust policy" value={trustPolicy({ providerHost: trust.provider_host, audience: trust.audience, subject: trust.subject, account })} />
      <p className="text-xs text-amber-400">The sub condition is required: without it, other UMEagleEye organisations could use this role.</p>
      <CopyField label="Permissions policy" value={PERMISSIONS_POLICY} />
    </div>
  )
}

const Section = ({ title, children, right }) => (
  <section>
    <div className="mb-2 flex items-center justify-between gap-2">
      <h3 className="text-xs font-semibold uppercase tracking-wider text-dark-400">{title}</h3>{right}
    </div>
    {children}
  </section>
)

// ── Connect / edit: the side panel's form (Esc, the backdrop and Cancel ask before discarding) ──
function IntegrationForm({ existing, trust, awsTrust, onSaved, onClose, showToast }) {
  // AWS: the regions are typed as comma separated text and sent as a list; found_regions is the server's
  const start = { kind: existing?.kind ?? 'azure', name: existing?.name ?? '', secret: '',
    settings: existing?.kind === 'aws' ? { role_arn: existing.settings?.role_arn ?? '', regions: regionList(existing.settings?.regions).join(', ') } : existing?.settings ?? {} }
  const [form, setForm] = useState(start)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const dirty = JSON.stringify(form) !== JSON.stringify(start)
  const meta = kindOf(form.kind)
  const field = (key) => ({ value: form.settings[key] ?? '', onChange: (e) => setForm({ ...form, settings: { ...form.settings, [key]: e.target.value } }) })

  const save = async () => {
    setSaving(true); setError('')
    try {
      const settings = form.kind === 'aws'
        ? { role_arn: (form.settings.role_arn ?? '').trim(), regions: regionList(form.settings.regions) }
        : form.settings
      const body = { name: form.name.trim() || meta.label, settings, ...(form.secret ? { secret: form.secret } : {}) }
      const { data } = existing
        ? await client.patch(`/integrations/${existing.integration_id}`, body)
        : await client.post('/integrations', { kind: form.kind, ...body })
      showToast(existing ? `${data.name} saved.` : `${data.name} connected. Test it, then Sync now.`, 'success')
      onSaved(data)
    } catch (err) {
      setError(errText(err, 'Could not save the integration'))
      setSaving(false)
    }
  }
  const ready = form.kind === 'azure'
    ? ['directory_id', 'client_id', 'subscription_id'].every((k) => (form.settings[k] ?? '').trim())
    : form.kind === 'aws'
      ? !!accountFromArn(form.settings.role_arn)
      : form.kind === 'custom'
        ? customReady(form, existing)
        : (form.settings.url ?? '').trim() && (existing || form.secret.trim())

  return (
    <SidePanel title={existing ? `Edit ${existing.name}` : 'Connect a tool'} subtitle={existing ? meta.label : 'UMEagleEye only reads: nothing is written back'}
      onClose={onClose} dirty={dirty && !saving} width="sm:w-[640px]"
      footer={(requestClose) => (
        <div className="flex justify-end gap-2">
          <button type="button" onClick={requestClose} className="btn-secondary text-sm">Cancel</button>
          <button type="button" onClick={save} disabled={saving || !ready} className="btn-primary text-sm disabled:opacity-50">
            {saving ? 'Saving…' : existing ? 'Save' : 'Connect'}
          </button>
        </div>
      )}>
      {!existing && (
        <Section title="Tool">
          <div className="grid gap-2 sm:grid-cols-2">
            {Object.entries(KINDS).filter(([, m]) => !m.uploaded).map(([k, m]) => (
              <button key={k} type="button" onClick={() => setForm({ ...form, kind: k, settings: k === 'custom' ? CUSTOM_START : {}, secret: '' })} aria-pressed={form.kind === k}
                className={`rounded-lg border p-3 text-left transition-colors ${form.kind === k ? 'border-eagle-500/50 bg-eagle-600/10' : 'border-dark-700 hover:border-dark-500'}`}>
                <span className="flex items-center gap-2 text-sm font-medium text-dark-100"><m.icon className="h-4 w-4 text-accent-cyan" />{m.label}</span>
                <span className="mt-0.5 block text-xs text-dark-400">{m.hint}</span>
              </button>
            ))}
          </div>
        </Section>
      )}
      <label className="block text-sm text-dark-300">Name
        <input className="input-field mt-1 w-full" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder={meta.label} maxLength={100} />
      </label>
      {form.kind === 'azure' && (
        <>
          <p className="text-xs text-dark-400">
            You need an Azure subscription and an account that can create a managed identity and assign roles on it
            (Owner, or Contributor with User Access Administrator). The setup costs nothing and UMEagleEye only reads.
          </p>
          <Section title="Let Azure trust UMEagleEye"><AzureTrust trust={trust} /></Section>
          <Section title="Then tell UMEagleEye where to read">
            <div className="space-y-3">
              <label className="block text-sm text-dark-300">Directory (tenant) ID
                <input className="input-field mt-1 w-full font-mono text-xs" {...field('directory_id')} placeholder="00000000-0000-0000-0000-000000000000" />
                <span className="mt-1 block text-xs text-dark-500">Portal <ExtLink href={AZURE_LINKS.directories}>Settings → Directories + subscriptions</ExtLink> → <b>Directory ID</b>, or <ExtLink href={AZURE_LINKS.directory}>Microsoft Entra ID</ExtLink> → Overview → <b>Tenant ID</b> if you can open it.</span>
              </label>
              <label className="block text-sm text-dark-300">Managed identity client ID
                <input className="input-field mt-1 w-full font-mono text-xs" {...field('client_id')} placeholder="00000000-0000-0000-0000-000000000000" />
                <span className="mt-1 block text-xs text-dark-500">The <ExtLink href={AZURE_LINKS.identities}>managed identity</ExtLink> from step 1 → Overview → <b>Client ID</b> (not the Object ID).</span>
              </label>
              <label className="block text-sm text-dark-300">Subscription ID
                <input className="input-field mt-1 w-full font-mono text-xs" {...field('subscription_id')} placeholder="00000000-0000-0000-0000-000000000000" />
                <span className="mt-1 block text-xs text-dark-500"><ExtLink href={AZURE_LINKS.subscriptions}>Subscriptions</ExtLink> → <b>Subscription ID</b> of the one the VMs are in (and where you gave the Reader role).</span>
              </label>
            </div>
          </Section>
        </>
      )}
      {form.kind === 'aws' && (
        <>
          <p className="text-xs text-dark-400">
            You need an AWS account and a user who can create an IAM identity provider and role in it. The setup costs nothing and UMEagleEye only reads.
          </p>
          <Section title="Let AWS trust UMEagleEye"><AwsTrust trust={awsTrust} roleArn={form.settings.role_arn} /></Section>
          <Section title="Then tell UMEagleEye where to read">
            <div className="space-y-3">
              <label className="block text-sm text-dark-300">Role ARN
                <input className="input-field mt-1 w-full font-mono text-xs" {...field('role_arn')} placeholder="arn:aws:iam::123456789012:role/umeagleeye-reader" />
                <span className="mt-1 block text-xs text-dark-500">The <ExtLink href={AWS_LINKS.roles}>role</ExtLink> from step 4 → <b>ARN</b>. Only standard AWS accounts are supported.</span>
              </label>
              <label className="block text-sm text-dark-300">Regions <span className="text-dark-500">(optional)</span>
                <input className="input-field mt-1 w-full font-mono text-xs" {...field('regions')} placeholder="eu-west-1, us-east-1" />
                <span className="mt-1 block text-xs text-dark-500">Comma separated. Leave empty to find them automatically: servers in a region that had none before appear after the weekly region check, or at once when you click Test.</span>
              </label>
            </div>
          </Section>
        </>
      )}
      {form.kind === 'snipeit' && (
        <>
          <label className="block text-sm text-dark-300">Snipe-IT address
            <input className="input-field mt-1 w-full" {...field('url')} placeholder="https://assets.example.com" />
            <span className="mt-1 block text-xs text-dark-500">The address you open Snipe-IT at, with https:// and a host name (not an IP address).</span>
          </label>
          <Section title="Set up Snipe-IT"><SnipeGuide url={form.settings.url} /></Section>
          <label className="block text-sm text-dark-300">API token {existing?.has_secret && <span className="text-dark-500">(stored, ends …{existing.secret_hint}; leave empty to keep it)</span>}
            <input className="input-field mt-1 w-full font-mono text-xs" type="password" autoComplete="off" value={form.secret}
              onChange={(e) => setForm({ ...form, secret: e.target.value })} placeholder="Personal access token" />
            <span className="mt-1 block text-xs text-dark-500">The token from step 3. Stored encrypted and never shown again.</span>
          </label>
        </>
      )}
      {form.kind === 'custom' && <CustomApiForm form={form} setForm={setForm} existing={existing} />}
      {error && <p className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">{error}</p>}
    </SidePanel>
  )
}

// ── A connection's details and records ──
const RECORD_STATES = [['matched', 'Matched to an asset'], ['unmatched', 'Listed only'], ['removed', 'Removed from the tool']]

function IntegrationDetail({ integration: i, trust, actions, onEdit, onRemove, onClose }) {
  const [state, setState] = useState('matched')
  const [page, setPage] = useState(1)
  const [records, setRecords] = useState(null)
  const meta = kindOf(i.kind)
  const c = i.last_counts ?? {}
  const st = STATUS[statusOf(i)]

  useEffect(() => { setPage(1) }, [state])
  useEffect(() => {
    client.get(`/integrations/${i.integration_id}/records`, { params: { state, page, page_size: 10 } })
      .then((r) => setRecords(r.data)).catch(() => setRecords({ records: [], total: 0, states: {} }))
  }, [i.integration_id, i.last_sync_at, state, page])
  const busy = (what) => actions.busy === `${what}:${i.integration_id}`

  return (
    <SidePanel title={i.name} subtitle={meta.label} onClose={onClose} width="sm:w-[760px]"
      footer={meta.uploaded ? (
        <div className="flex flex-wrap items-center gap-2">
          <Link to="/inventory?import=1" className="btn-primary inline-flex items-center gap-1.5 text-sm"><Upload className="h-3.5 w-3.5" />Upload a new version</Link>
          <button type="button" onClick={onRemove} className="ml-auto inline-flex items-center gap-1.5 text-sm text-red-400 hover:text-red-300"><Trash2 className="h-3.5 w-3.5" />Remove</button>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => actions.run('sync', i)} disabled={!!actions.busy} className="btn-primary inline-flex items-center gap-1.5 text-sm disabled:opacity-50">
            <RefreshCw className={`h-3.5 w-3.5 ${busy('sync') ? 'animate-spin' : ''}`} />Sync now
          </button>
          <button type="button" onClick={() => actions.run('test', i)} disabled={!!actions.busy} className="btn-secondary inline-flex items-center gap-1.5 text-sm disabled:opacity-50">
            <FlaskConical className="h-3.5 w-3.5" />{busy('test') ? 'Testing…' : 'Test'}
          </button>
          <button type="button" onClick={onEdit} className="btn-secondary inline-flex items-center gap-1.5 text-sm"><Pencil className="h-3.5 w-3.5" />Edit</button>
          <button type="button" onClick={() => actions.run('toggle', i)} disabled={!!actions.busy} className="btn-secondary inline-flex items-center gap-1.5 text-sm disabled:opacity-50">
            {i.enabled ? <><Pause className="h-3.5 w-3.5" />Pause</> : <><Play className="h-3.5 w-3.5" />Resume</>}
          </button>
          <button type="button" onClick={onRemove} className="ml-auto inline-flex items-center gap-1.5 text-sm text-red-400 hover:text-red-300"><Trash2 className="h-3.5 w-3.5" />Remove</button>
        </div>
      )}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge cls={st.cls}>{st.label}</Badge>
        {i.last_sync_at && <span className="text-xs text-dark-400" title={new Date(i.last_sync_at).toLocaleString()}>{ago(i.last_sync_at)}</span>}
      </div>
      {i.last_sync_ok === false && i.last_error && (
        <p className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">{i.last_error}</p>
      )}
      {(statusOf(i) === 'stale' || statusOf(i) === 'paused') && (
        <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-300">{statusTitle(i, statusOf(i))}</p>
      )}
      <dl className="grid grid-cols-[10rem_1fr] gap-x-3 gap-y-1.5 text-sm">
        {i.kind === 'spreadsheet' ? (
          <>
            <dt className="text-dark-400">File</dt><dd className="break-all text-dark-100">{i.settings?.file_name ?? 'Not uploaded yet'}</dd>
            <dt className="text-dark-400">Updated by</dt><dd className="text-dark-100">Uploading a new version on Inventory (Add asset, Import your asset list)</dd>
          </>
        ) : i.kind === 'custom' ? (
          <>
            <dt className="text-dark-400">Address</dt><dd className="break-all font-mono text-xs text-dark-100">{i.settings?.url}</dd>
            <dt className="text-dark-400">Sign-in</dt>
            <dd className="text-dark-100">{({ bearer: 'Bearer token', header: `Key in the ${i.settings?.header_name} header`, basic: `User ${i.settings?.username} and password` })[i.settings?.auth] ?? '—'}
              {i.has_secret && <span className="text-dark-500"> · stored, ends …{i.secret_hint}</span>}</dd>
            <dt className="text-dark-400">What it is</dt><dd className="text-dark-100">{i.category === 'source' ? 'Another source (a partial list)' : 'An asset register'}</dd>
            <dt className="text-dark-400">List at</dt><dd className="font-mono text-xs text-dark-100">{i.settings?.records_path || '(the answer itself)'}</dd>
            <dt className="text-dark-400">Device ID</dt><dd className="font-mono text-xs text-dark-100">{i.settings?.id_path}</dd>
            <dt className="text-dark-400">Fields</dt>
            <dd className="font-mono text-xs text-dark-100">{Object.entries(i.settings?.mapping ?? {}).map(([f, p]) => `${f} ← ${p}`).join(' · ') || '—'}</dd>
            <dt className="text-dark-400">Pages</dt>
            <dd className="text-dark-100">{({ none: 'One page', next: `Next link at ${i.settings?.paging?.path}`, link: 'Link header', page: `Page parameter ${i.settings?.paging?.param}`, offset: `Offset ${i.settings?.paging?.offset_param} / limit ${i.settings?.paging?.limit_param}` })[i.settings?.paging?.type] ?? '—'}</dd>
          </>
        ) : i.kind === 'azure' ? (
          <>
            <dt className="text-dark-400">Subscription</dt><dd className="break-all font-mono text-xs text-dark-100">{i.settings?.subscription_id}</dd>
            <dt className="text-dark-400">Directory (tenant)</dt><dd className="break-all font-mono text-xs text-dark-100">{i.settings?.directory_id}</dd>
            <dt className="text-dark-400">Managed identity</dt><dd className="break-all font-mono text-xs text-dark-100">{i.settings?.client_id}</dd>
            <dt className="text-dark-400">Sign-in</dt><dd className="text-dark-100">No stored secret (Azure trusts UMEagleEye's token issuer)</dd>
          </>
        ) : i.kind === 'aws' ? (
          <>
            <dt className="text-dark-400">Account</dt><dd className="break-all font-mono text-xs text-dark-100">{accountFromArn(i.settings?.role_arn) ?? '—'}</dd>
            <dt className="text-dark-400">Role</dt><dd className="break-all font-mono text-xs text-dark-100">{i.settings?.role_arn}</dd>
            <dt className="text-dark-400">Regions read</dt>
            <dd className="text-dark-100">{regionList(i.settings?.regions).length
              ? regionList(i.settings.regions).join(', ')
              : regionList(i.settings?.found_regions).length ? `${regionList(i.settings.found_regions).join(', ')} (found automatically)` : 'Not searched yet: click Test'}</dd>
            <dt className="text-dark-400">Last region check</dt>
            <dd className="text-dark-100">{i.settings?.regions_checked_at ? ago(i.settings.regions_checked_at) : 'Not checked yet'}</dd>
            <dt className="text-dark-400">Sign-in</dt><dd className="text-dark-100">No stored secret (AWS trusts UMEagleEye's token issuer)</dd>
          </>
        ) : (
          <>
            <dt className="text-dark-400">Address</dt><dd className="break-all text-dark-100">{i.settings?.url}</dd>
            <dt className="text-dark-400">API token</dt><dd className="text-dark-100">{i.has_secret ? `Stored encrypted, ends …${i.secret_hint}` : 'None'}</dd>
          </>
        )}
        <dt className="text-dark-400">Last sync</dt>
        <dd className="text-dark-100">{i.last_sync_at
          ? <>{plural(c.records, 'record')}, {c.matched ?? 0} matched<span className="block text-xs text-dark-400">{c.added ?? 0} new · {c.changed ?? 0} changed · {c.removed ?? 0} removed</span></>
          : 'Not synced yet'}</dd>
      </dl>
      {Array.isArray(c.warnings) && c.warnings.length > 0 && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-300">
          <div className="mb-1 font-medium">Last sync: some parts were skipped</div>
          <ul className="list-disc space-y-0.5 pl-4">{c.warnings.map((w, n) => <li key={n}>{w}</li>)}</ul>
        </div>
      )}
      {i.kind === 'aws' && (
        <details className="rounded-lg border border-dark-700/60 px-3 py-2">
          <summary className="cursor-pointer text-xs text-dark-400">The values AWS trusts</summary>
          <div className="mt-3"><AwsTrust trust={trust} roleArn={i.settings?.role_arn} /></div>
        </details>
      )}
      {i.kind === 'azure' && (
        <details className="rounded-lg border border-dark-700/60 px-3 py-2">
          <summary className="cursor-pointer text-xs text-dark-400">The values Azure trusts</summary>
          <div className="mt-3"><AzureTrust trust={trust} /></div>
        </details>
      )}
      <Section title="Records">
        <div className="space-y-2">
          <FilterBar>
            {RECORD_STATES.map(([k, label]) => (
              <FilterChip key={k} pressed={state === k} onClick={() => setState(k)} count={records?.states?.[k] ?? null}>{label}</FilterChip>
            ))}
          </FilterBar>
          {state === 'unmatched' && <p className="text-xs text-dark-400">Not matched to anything UMEagleEye sees (by hardware ID, serial number or MAC). Not counted in scores or totals.</p>}
          {!records ? <Spinner className="py-8" /> : (
            <PanelList rows={records.records} total={records.total} page={page} onPage={setPage} one="record"
              head={['Name', 'Serial / hardware ID', 'Status in the tool', 'UMEagleEye asset']}
              empty={state === 'matched' ? 'No record matches an asset yet.' : state === 'unmatched' ? 'Every record matches an asset.' : 'Nothing removed.'}
              row={(r) => {
                const d = r.data ?? {}
                return (
                  <tr key={r.record_id}>
                    <td className="text-sm text-dark-100">{d.url ? <a href={d.url} target="_blank" rel="noreferrer" className="hover:text-eagle-400">{d.name || d.asset_tag || r.external_id}</a> : (d.name || d.asset_tag || r.external_id)}
                      {d.asset_tag && d.name && <div className="text-[11px] text-dark-500">{d.asset_tag}</div>}</td>
                    <td className="max-w-[14rem] break-all font-mono text-xs text-dark-300">{d.serial || d.hardware_uuid || '—'}</td>
                    <td className={`text-xs ${RECORD_STATUS[d.status] ?? 'text-dark-400'}`}>{d.status_label || d.status || '—'}</td>
                    <td className="text-xs">{r.asset_id
                      ? <Link to={`/inventory/${r.asset_id}`} className="text-eagle-400 hover:underline">{r.asset_hostname || r.asset_ip}</Link>
                      : <span className="text-dark-500">{r.removed_at ? `removed ${ago(r.removed_at)}` : '—'}</span>}
                      {r.matched_by && <div className="text-[11px] text-dark-500">{matchedByText(r.matched_by)}</div>}</td>
                  </tr>
                )
              }} />
          )}
        </div>
      </Section>
    </SidePanel>
  )
}

export default function IntegrationsPage() {
  const navigate = useNavigate()
  const { toast, show: showToast } = useToast()
  const [data, setData] = useState(null)
  const [summary, setSummary] = useState(null)
  const [panel, setPanel] = useState(null)      // null | { form: integration | null } | { id }
  const [removing, setRemoving] = useState(null)

  const load = useCallback(async () => {
    try {
      const [r, s] = await Promise.all([client.get('/integrations'), client.get('/sources/summary')])
      setData(r.data); setSummary(s.data)
    } catch (err) { showToast(errText(err, 'Could not load the integrations'), 'error'); setData({ integrations: [] }) }
  }, [showToast])
  useEffect(() => { load() }, [load])
  const actions = useActions(showToast, load)

  const list = data?.integrations ?? []
  const records = list.reduce((n, i) => n + (i.last_counts?.records ?? 0), 0)
  const matched = list.reduce((n, i) => n + (i.last_counts?.matched ?? 0), 0)
  const byStatus = list.reduce((m, i) => { const s = statusOf(i); m[s] = (m[s] ?? 0) + 1; return m }, {})
  const failed = byStatus.failed ?? 0
  // "3 syncing · 1 paused · 1 out of date": what each connection is doing, never "all syncing" when one is not
  const toolsSub = [
    (byStatus.ok ?? 0) && `${byStatus.ok} syncing`, byStatus.uploaded && `${byStatus.uploaded} uploaded`,
    failed && `${failed} failed`, byStatus.stale && `${byStatus.stale} out of date`, byStatus.paused && `${byStatus.paused} paused`,
    byStatus.never && `${byStatus.never} not synced yet`,
  ].filter(Boolean).join(' · ')
  const open = panel?.id ? list.find((i) => i.integration_id === panel.id) : null

  const remove = async () => {
    const i = removing
    setRemoving(null)
    try {
      await client.delete(`/integrations/${i.integration_id}`)
      showToast(`${i.name} removed, with its records. Your assets are not touched.`, 'success')
      setPanel(null); load()
    } catch (err) { showToast(errText(err, 'Could not remove it'), 'error') }
  }

  return (
    <div className="space-y-6">
      <Toast toast={toast} />
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title">Integrations</h1>
          <p className="mt-1 max-w-2xl text-sm text-dark-400">
            The inventories your other tools keep, checked against what UMEagleEye's agents and scans see. UMEagleEye only reads:
            nothing is written back. Synced every night and with Sync now.
          </p>
        </div>
        <button type="button" onClick={() => setPanel({ form: null })} className="btn-primary inline-flex items-center gap-2 text-sm"><Plus className="h-4 w-4" />Connect a tool</button>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Connected tools" icon={Plug} tone={failed ? 'danger' : byStatus.stale ? 'warning' : 'default'}
          value={data ? list.length : '—'} sub={data ? (toolsSub || 'none yet') : ' '} />
        <StatTile label="Records read" icon={Database} value={data ? records.toLocaleString() : '—'}
          sub={data ? `from ${plural(list.length, 'tool')} at their last sync or upload` : ' '} />
        {/* Records, not devices: one device two tools list is two matched records but one asset (the
            dashboard's "confirmed" counts assets, summary.confirmed) */}
        <StatTile label="Records matched to an asset" icon={Link2} tone={matched ? 'good' : 'muted'} value={data ? matched.toLocaleString() : '—'}
          sub={data && records
            ? `${Math.floor((1000 * matched) / records) / 10}% of records${summary ? ` · on ${plural(summary.confirmed, 'asset')}` : ''}`
            : ' '} />
        <StatTile label="Listed only" icon={ListX} tone={summary?.listed_only?.total ? 'warning' : 'muted'}
          value={summary ? summary.listed_only.total.toLocaleString() : '—'}
          sub={summary?.listed_only?.in_inventory
            ? `not seen by UMEagleEye · ${summary.listed_only.in_inventory.toLocaleString()} already in My Assets`
            : 'not seen by UMEagleEye: open on Inventory'}
          onClick={() => navigate('/inventory?scope=listed')} />
      </div>

      <div className="space-y-3">
        <FilterBar><ListTotal><b>{list.length}</b> {list.length === 1 ? 'connection' : 'connections'}</ListTotal></FilterBar>
        <div className="glass-card overflow-hidden">
          {!data ? <Spinner className="py-20" /> : list.length === 0 ? (
            <EmptyState icon={Plug} title="No tools connected">
              Connect Azure or Amazon EC2 to bring in your cloud servers, Snipe-IT for your asset register, or any other tool with a REST API
              (Custom API); or import your own list from Excel on Inventory. Each one is checked against what UMEagleEye's agents and scans see.
            </EmptyState>
          ) : (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead><tr><th>Tool</th><th>Reads from</th><th>Status</th><th className="text-right">Records</th><th className="text-right">Matched</th><th className="actions-col">Actions</th></tr></thead>
                <tbody>
                  {list.map((i) => {
                    const meta = kindOf(i.kind)
                    const st = STATUS[statusOf(i)]
                    const c = i.last_counts ?? {}
                    return (
                      <tr key={i.integration_id} tabIndex={0} className="cursor-pointer hover:bg-dark-700/30"
                        onClick={() => setPanel({ id: i.integration_id })} onKeyDown={(e) => { if (e.key === 'Enter') setPanel({ id: i.integration_id }) }}>
                        <td><span className="inline-flex items-center gap-2 text-sm font-medium text-dark-100"><meta.icon className="h-4 w-4 text-accent-cyan" />{i.name}</span>
                          <div className="text-[11px] text-dark-500">{meta.short}</div></td>
                        <td className="max-w-[18rem] break-all text-xs text-dark-300">{where(i)}</td>
                        <td><Badge cls={st.cls} title={statusTitle(i, statusOf(i))}>{st.label}</Badge>
                          {i.last_sync_at && <div className="mt-0.5 text-[11px] text-dark-500">{ago(i.last_sync_at)}</div>}</td>
                        <td className="text-right text-sm tabular-nums text-dark-100">{i.last_sync_at ? (c.records ?? 0).toLocaleString() : '—'}</td>
                        <td className="text-right text-sm tabular-nums text-dark-100">{i.last_sync_at ? (c.matched ?? 0).toLocaleString() : '—'}
                          <div className="text-[11px] text-dark-500 font-normal">{i.create_assets ? 'adds its devices' : 'cross-checks only'}</div></td>
                        <td className="actions-col" onClick={(e) => e.stopPropagation()}>
                          {meta.uploaded ? (
                            // a spreadsheet changes when a new version of the file is uploaded
                            <div className="flex items-center justify-end gap-1">
                              <button type="button" onClick={() => navigate('/inventory?import=1')}
                                className="btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1 text-xs"><Upload className="h-3.5 w-3.5" />Upload a new version</button>
                              <RowMenu items={[{ label: 'Remove', icon: Trash2, danger: true, onClick: () => setRemoving(i) }]} />
                            </div>
                          ) : (
                          <div className="flex items-center justify-end gap-1">
                            {/* a paused connection's next step is to resume it, not to sync it once */}
                            {i.enabled ? (
                              <button type="button" onClick={() => actions.run('sync', i)} disabled={!!actions.busy}
                                className="btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1 text-xs disabled:opacity-50">
                                <RefreshCw className={`h-3.5 w-3.5 ${actions.busy === `sync:${i.integration_id}` ? 'animate-spin' : ''}`} />Sync now
                              </button>
                            ) : (
                              <button type="button" onClick={() => actions.run('toggle', i)} disabled={!!actions.busy}
                                className="btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1 text-xs disabled:opacity-50">
                                <Play className="h-3.5 w-3.5" />Resume
                              </button>
                            )}
                            <RowMenu items={[
                              { label: 'Test', icon: FlaskConical, onClick: () => actions.run('test', i), disabled: !!actions.busy },
                              { label: 'Edit', icon: Pencil, onClick: () => setPanel({ form: i }) },
                              { label: i.create_assets ? 'Stop adding its devices' : 'Add its devices to the inventory', icon: Plus, onClick: () => actions.run('inventory', i), disabled: !!actions.busy },
                              i.enabled
                                ? { label: 'Pause', icon: Pause, onClick: () => actions.run('toggle', i) }
                                : { label: 'Sync once now', icon: RefreshCw, onClick: () => actions.run('sync', i), disabled: !!actions.busy },
                              { label: 'Remove', icon: Trash2, danger: true, onClick: () => setRemoving(i) },
                            ]} />
                          </div>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {panel && 'form' in panel && (
        <IntegrationForm existing={panel.form} trust={data?.azure_trust} awsTrust={data?.aws_trust} showToast={showToast}
          onClose={() => setPanel(panel.form ? { id: panel.form.integration_id } : null)}
          onSaved={(saved) => { setPanel({ id: saved.integration_id }); load() }} />
      )}
      {open && (
        <IntegrationDetail integration={open} trust={open.kind === 'aws' ? data?.aws_trust : data?.azure_trust} actions={actions}
          onEdit={() => setPanel({ form: open })} onRemove={() => setRemoving(open)} onClose={() => setPanel(null)} />
      )}
      {removing && (
        <ConfirmDialog title={`Remove ${removing.name}?`} confirmLabel="Remove" danger onCancel={() => setRemoving(null)} onConfirm={remove}>
          Its records are deleted and alerts only it raised are resolved. Your assets are not touched, and you can connect it again later.
        </ConfirmDialog>
      )}
    </div>
  )
}
