// The PDPA breach notice on a possible-compromise alert (tier 1): if this is a personal data breach likely to
// cause significant harm, the Commissioner's guideline asks for notice within 72 hours of becoming aware
// (backend lib/breach.ts). Stronger on a system marked as holding personal data. A person decides; UMEagleEye
// never decides a breach happened. Links to the breach register (Frameworks › Breach register).
import { Link } from 'react-router-dom'
import { ShieldAlert } from 'lucide-react'
import { useAuth } from '../../context/AuthContext'

export default function BreachNotice({ event: e }) {
  const { can } = useAuth()
  const open = e.status === 'open' || e.status === 'in_progress'
  if (e.tier !== 1 || (!open && !e.breach_id)) return null
  const marked = e.asset?.personal_data === 'personal' || e.asset?.personal_data === 'sensitive'
  const hours = Math.floor((Date.now() - new Date(e.first_seen).getTime()) / 3600000)
  const tone = marked ? 'border-amber-500/40 bg-amber-500/5' : 'border-dark-600 bg-dark-800/60'
  return (
    <div className={`rounded-lg border p-3 text-sm ${tone}`}>
      <div className="mb-1 flex items-center gap-2 font-semibold text-dark-100">
        <ShieldAlert className={`h-4 w-4 ${marked ? 'text-amber-400' : 'text-dark-400'}`} />
        {marked ? `This system holds ${e.asset.personal_data === 'sensitive' ? 'sensitive ' : ''}personal data` : 'If this system holds personal data'}
      </div>
      <p className="text-dark-300">
        A possible compromise may be a personal data breach. If it is, and it may cause significant harm (for example sensitive data, or more
        than 1,000 people), the PDPA Commissioner’s guideline asks for notice within 72 hours of becoming aware, and every breach goes in the
        breach register. First seen {hours < 1 ? 'under an hour' : `${hours} h`} ago.
      </p>
      <div className="mt-2">
        {e.breach_id
          ? <Link to="/frameworks?framework=breaches" className="text-eagle-400 hover:underline">Assessed: open the breach register</Link>
          : can('breach.edit')
            ? <Link to={`/frameworks?framework=breaches&event=${e.event_id}`} className="btn-secondary inline-flex items-center px-2.5 py-1 text-xs">Record in breach register</Link>
            : <span className="text-xs text-dark-500">Recording it needs the Record breaches action.</span>}
      </div>
    </div>
  )
}
