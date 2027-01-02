// chatQuick.js - which chat quick buttons a person sees (docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md).
// A button that needs an action is shown only to a role holding it; "Fix first" is not shown to the Platform
// Superadmin, who gets no fix steps inside an organisation. The server refuses these anyway: this only hides them.

/** The buttons to show: drops one whose action the user lacks, and one marked noPlatformSuperadmin for the superadmin. */
export function visibleQuick(buttons, { can, isPlatformSuperadmin }) {
  return buttons.filter(b => !(b.action && !can(b.action)) && !(b.noPlatformSuperadmin && isPlatformSuperadmin))
}
