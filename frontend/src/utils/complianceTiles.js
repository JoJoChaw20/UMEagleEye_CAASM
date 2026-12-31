// The Compliance page's summary tiles (pages/FrameworksPage.jsx): what needs attention, named; partial evidence; no open
// issues; and how much of the framework UMEagleEye has evidence for (ISO 27001: its Annex A controls). The first three
// filter the table by status; the fourth does not.

/** The first two titles, then "and N more". */
function named(rows) {
  const titles = rows.map((r) => r.title)
  return titles.length <= 2 ? titles.join(', ') : `${titles.slice(0, 2).join(', ')} and ${titles.length - 2} more`
}

export function complianceTiles(data) {
  const counts = data.counts ?? {}
  const rows = data.rows ?? []
  const attention = rows.filter((r) => r.status === 'attention')
  const n = (s) => counts[s] ?? 0
  const coverage = data.coverage
    ? { label: 'Annex A controls with evidence', value: `${data.coverage.evidenced} of ${data.coverage.total}`,
        sub: data.coverage.partial_only ? `${data.coverage.partial_only} of them partial only` : 'Each with full evidence' }
    : { label: 'Requirements with evidence', value: `${rows.length} of ${rows.length + (data.outside?.length ?? 0)}`,
        sub: data.outside?.length ? `The other ${data.outside.length} are outside UMEagleEye` : 'Every requirement listed' }
  return [
    { status: 'attention', value: n('attention'), tone: n('attention') ? 'warning' : 'muted',
      sub: attention.length ? named(attention) : 'Nothing to fix in UMEagleEye' },
    { status: 'partial', value: n('partial'), tone: 'muted', sub: 'UMEagleEye covers part of them' },
    { status: 'ok', value: n('ok'), tone: 'good', sub: 'Nothing open in UMEagleEye' },
    { status: null, tone: 'default', ...coverage },
  ]
}
