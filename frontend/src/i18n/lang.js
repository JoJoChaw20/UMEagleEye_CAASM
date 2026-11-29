// The signed-in user's language (users.language: 'en' | 'ms'), set by AuthContext when the profile loads. Build 4
// puts alert texts (labels, "Why this alert", the next step), AI advisories, the assistant and reports in
// Bahasa Melayu; the rest of the dashboard stays in English for now. Terms: docs/i18n/glossary-ms.md.
// A module value rather than a React context, so plain helpers (alertLabel, playbook) read it too; changing the
// language reloads the profile, which re-renders the app.

let current = 'en'

export const setLang = (lang) => { current = lang === 'ms' ? 'ms' : 'en' }
export const getLang = () => current

/** The English or the Bahasa Melayu text, by the current language. */
export const tr = (en, ms) => (current === 'ms' && ms != null ? ms : en)

/** A label map in both languages, read like a plain object (EVENT_TYPE_LABELS[type], Object.entries(...)). */
export function bilingualMap(en, ms) {
  const pick = () => (current === 'ms' ? ms : en)
  return new Proxy(en, {
    get: (_t, key) => pick()[key] ?? en[key],
    ownKeys: () => Reflect.ownKeys(en),
    getOwnPropertyDescriptor: (_t, key) => (key in en ? { enumerable: true, configurable: true, writable: false, value: pick()[key] ?? en[key] } : undefined),
    has: (_t, key) => key in en,
  })
}
