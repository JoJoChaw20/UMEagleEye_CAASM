// The Bahasa Melayu half of the emails UMEagleEye sends to organisations' users (services/mailer.ts puts it
// first, then the English). Short emails are translated in full; the ownership ones give the Malay summary
// and what to do, and leave the details (names, reasons) to the English below. Terms: docs/i18n/glossary-ms.md.
// "Tenant Superadmin" is kept as the role's name in the product. Tested by mailText.test.ts.

export interface MsMail { subject: string; text: string }

const DETAILS = 'Butiran penuh dalam bahasa Inggeris di bawah.'

export const MAIL_MS = {
  mfaReset: (by: string, date: string): MsMail => ({
    subject: 'MFA anda telah ditetapkan semula',
    text: `MFA akaun UMEagleEye anda telah ditetapkan semula oleh ${by} pada ${date}. Jika anda tidak memintanya, hubungi mereka dengan segera.`,
  }),
  recoveryCodeUsed: (date: string, left: number): MsMail => ({
    subject: 'Kod pemulihan telah digunakan',
    text: `Kod pemulihan telah digunakan untuk log masuk ke akaun UMEagleEye anda pada ${date}. Baki kod pemulihan anda: ${left}. Jika ini bukan anda, tukar kata laluan anda dan hubungi Tenant Superadmin anda.`,
  }),
  transferRequest: (): MsMail => ({
    subject: 'Permintaan pemindahan pemilikan',
    text: `Anda diminta mengambil alih peranan Tenant Superadmin bagi organisasi anda di UMEagleEye. Log masuk untuk menerima atau menolak dalam masa 72 jam. ${DETAILS}`,
  }),
  extensionApproved: (end: string): MsMail => ({
    subject: 'Permohonan lanjutan kontrak diluluskan',
    text: `Permohonan anda untuk melanjutkan kontrak organisasi anda di UMEagleEye telah diluluskan. Hari terakhir kontrak kini ${end}. ${DETAILS}`,
  }),
  extensionDeclined: (): MsMail => ({
    subject: 'Permohonan lanjutan kontrak ditolak',
    text: `Permohonan anda untuk melanjutkan kontrak organisasi anda di UMEagleEye telah ditolak. Sila hubungi pentadbir platform. ${DETAILS}`,
  }),
  ownershipChanged: (): MsMail => ({
    subject: 'Pemilikan organisasi telah berubah',
    text: `Peranan Tenant Superadmin bagi organisasi anda di UMEagleEye telah berpindah kepada pengguna lain. ${DETAILS}`,
  }),
  ownershipRestored: (): MsMail => ({
    subject: 'Pemilikan organisasi telah dipulihkan',
    text: `Pentadbir platform UMEagleEye telah memulihkan pemilikan organisasi anda. ${DETAILS}`,
  }),
  recoveryStarted: (): MsMail => ({
    subject: 'Pemulihan kecemasan bagi organisasi anda telah dimulakan',
    text: `Seorang pengguna telah memulakan pemulihan kecemasan peranan Tenant Superadmin bagi organisasi anda. Pemulihan ini memerlukan dua kelulusan. Jika ia tidak betul, log masuk dan batalkannya. ${DETAILS}`,
  }),
  recoveryApproval: (): MsMail => ({
    subject: 'Pemulihan pemilikan kecemasan memerlukan kelulusan anda',
    text: `Anda diminta meluluskan pemulihan kecemasan peranan Tenant Superadmin bagi organisasi anda. Luluskan dalam masa 72 jam hanya jika ia betul. ${DETAILS}`,
  }),
  recoveryHold: (): MsMail => ({
    subject: 'Pemilikan organisasi anda akan berpindah dalam masa 72 jam',
    text: `Kedua-dua pelulus telah mengesahkan pemulihan kecemasan. Pemilikan akan berpindah dalam masa 72 jam melainkan anda membatalkannya. Jika ini salah, log masuk dan batalkannya dengan kata laluan dan kod MFA anda. ${DETAILS}`,
  }),
  recoveryStopped: (): MsMail => ({
    subject: 'Pemulihan pemilikan kecemasan dihentikan',
    text: `Pemulihan kecemasan peranan Tenant Superadmin bagi organisasi anda telah dihentikan. ${DETAILS}`,
  }),
}

/** The bilingual email: Malay first, then English (both subjects in the subject line). */
export function bilingual(en: { subject: string; text: string }, ms: MsMail | undefined): { subject: string; text: string } {
  if (!ms) return en
  return { subject: `${ms.subject} | ${en.subject}`, text: `${ms.text}\n\n---------- English ----------\n\n${en.text}` }
}
