/**
 * kg/rolesSection.ts — get_section "roles": what each role and preset may do, from the action catalogue in
 * lib/actions.ts. Code constants only: it reads no database and names no user, so it holds no personal data
 * (PDPA). "Who holds which role" is deliberately not answerable here.
 */
import { ACTIONS, ACTION_BY_KEY, GROUPS, PRESETS, isActionKey, type ActionDef, type ActionKey } from '../lib/actions'

const ROLES = [
  { role: 'Platform Superadmin', summary: 'Runs the UMEagleEye platform. May view every organisation but changes nothing inside one (every action that only views is allowed, every other action is refused). In the assistant: counts only, no advisory fixing.' },
  { role: 'Tenant Superadmin', summary: 'Holds every action in its own organisation, and is the only one who adds users, sets their access and connects integrations.' },
  { role: 'Tenant user', summary: `Holds the actions picked for the account, from ${ACTIONS.length} actions in ${GROUPS.length} groups. A preset fills the list (Viewer, Analyst, Operator); any other mix is a custom set. Picking an action also grants the actions it needs.` },
] as const

const NOTE = 'This is the access catalogue only. It does not say which person holds which role or action; the Tenant Superadmin sees that on the Users page.'

const label = (k: ActionKey) => ACTION_BY_KEY[k].label
const groupLabel = (g: ActionDef['group']) => GROUPS.find(x => x.key === g)?.label ?? g
const norm = (s: string) => s.trim().toLowerCase().replace(/[\s_-]+/g, ' ')

function actionDetail(a: ActionDef) {
  return {
    action: a.label, key: a.key, group: groupLabel(a.group), impact: a.impact, description: a.description,
    also_grants: a.requires.map(label),
    in_presets: PRESETS.filter(p => p.actions.includes(a.key)).map(p => p.label),
    platform_superadmin_may: a.readOnly,
  }
}

/** The actions a value names: an action key, its label, or words of its label. At most 5. */
function findActions(value: string): ActionDef[] {
  const v = norm(value)
  if (isActionKey(value.trim())) return [ACTION_BY_KEY[value.trim() as ActionKey]]
  const exact = ACTIONS.filter(a => norm(a.label) === v)
  if (exact.length) return exact
  const words = v.split(' ').filter(w => w.length > 2)
  if (!words.length) return []
  return ACTIONS.filter(a => words.every(w => norm(`${a.label} ${a.key}`).includes(w))).slice(0, 5)
}

/** PURE. The roles section; value narrows to a preset ("viewer"), a group ("alerts") or an action (key, label or words). */
export function rolesView(value?: string) {
  const v = value ? norm(value) : ''
  const preset = v ? PRESETS.find(p => norm(p.label) === v || p.key === v) : undefined
  if (preset) {
    return { preset: preset.label, description: preset.description, count: preset.actions.length, actions: preset.actions.map(label), note: NOTE }
  }
  const group = v ? GROUPS.find(g => norm(g.label) === v || g.key === v.replace(/ /g, '_')) : undefined
  if (group) return { group: group.label, actions: ACTIONS.filter(a => a.group === group.key).map(actionDetail), note: NOTE }
  if (v) {
    const found = findActions(value!)
    if (found.length) return { actions: found.map(actionDetail), note: NOTE }
  }
  const [viewer, analyst, operator] = PRESETS
  const inAny = new Set(PRESETS.flatMap(p => p.actions))
  return {
    roles: ROLES,
    presets: {
      Viewer: { description: viewer!.description, count: viewer!.actions.length, actions: viewer!.actions.map(label) },
      Analyst: { description: analyst!.description, count: analyst!.actions.length, adds_to_viewer: analyst!.actions.filter(k => !viewer!.actions.includes(k)).map(label) },
      Operator: { description: operator!.description, count: operator!.actions.length, adds_to_analyst: operator!.actions.filter(k => !analyst!.actions.includes(k)).map(label) },
    },
    in_no_preset: ACTIONS.filter(a => !inAny.has(a.key)).map(a => a.label),
    ...(v ? { not_found: 'No preset, group or action matched that value; here is the whole catalogue.' } : {}),
    note: NOTE,
  }
}
