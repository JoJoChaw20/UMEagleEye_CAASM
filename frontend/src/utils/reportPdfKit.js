// The drawing primitives the three report layouts share (reportExecutive.js, reportWeekly.js, reportMonthly.js): page
// frame, header band, situation box, tiles with a change line, section title with its lead-in, paragraphs, bullet points,
// tables, a line chart and paired bars, and the footer. jsPDF's standard fonts are Latin-1 only, so every string goes
// through safe(). Plain JS: the Worker builds the same PDF (workers/src/queues/consumer.ts).
import { firstMention } from './reportText.js'

export const C = {
  navy: [11, 22, 45], navySub: [148, 170, 205], eagle: [11, 111, 240], ink: [15, 23, 42], body: [51, 65, 85],
  muted: [100, 116, 139], line: [226, 232, 240], zebra: [247, 249, 252], white: [255, 255, 255],
  red: [200, 30, 45], redBg: [254, 236, 238], amber: [180, 100, 0], amberBg: [255, 246, 225],
  green: [4, 128, 84], greenBg: [228, 247, 238], blueBg: [234, 243, 255], violet: [109, 40, 217],
}
export const LEVEL = {
  critical: { fg: C.red, bg: C.redBg },
  elevated: { fg: C.amber, bg: C.amberBg },
  stable: { fg: C.green, bg: C.greenBg },
}
export const TIER_COLOR = { 1: C.red, 2: [200, 90, 10], 3: C.amber, 4: C.muted }

export const safe = (s) => String(s ?? '')
  .replace(/\s*[·|]\s*/g, '; ').replace(/[–—]/g, '-').replace(/[‘’]/g, "'").replace(/[“”]/g, '"').replace(/…/g, '...')
  .replace(/[^\x20-\x7E\xA0-\xFF]/g, ' ').replace(/\s+/g, ' ').trim()

/** The primitives for one report. runningText: the line on top of every page after the first. */
export function createKit(doc, t, lang, runningText) {
  const W = 210, H = 297, M = 14, CW = W - M * 2, BOTTOM = H - 16
  let y = 0
  const term = firstMention(t)

  const font = (size, style = 'normal', color = C.body) => { doc.setFont('helvetica', style); doc.setFontSize(size); doc.setTextColor(...color) }
  const fill = (c) => doc.setFillColor(...c)
  const stroke = (c) => doc.setDrawColor(...c)
  // jsPDF breaks lines at spaces, and cuts a word wider than the line anywhere ("DESKTOP-8RMHVM" then "R"). Such a word
  // breaks after a - . _ or / instead; a piece still too wide is left for jsPDF to cut. In the current font.
  const fits = (s, width) => doc.getTextWidth(s) <= width
  const breakWord = (word, width) => {
    const out = []
    let cur = ''
    for (const piece of word.match(/[^-._/]*[-._/]|[^-._/]+$/g) ?? [word]) {
      if (cur && !fits(cur + piece, width)) { out.push(cur); cur = piece } else cur += piece
    }
    return cur ? [...out, cur] : out
  }
  const wrap = (text, width) => {
    const words = String(text).split(' ')
    if (words.every((w) => fits(w, width))) return doc.splitTextToSize(text, width)
    const out = []
    let cur = ''
    const add = (piece, sep) => {
      const joined = cur ? cur + sep + piece : piece
      if (cur && !fits(joined, width)) { out.push(cur); cur = piece } else cur = joined
    }
    for (const w of words) {
      if (fits(w, width)) add(w, ' ')
      else breakWord(w, width).forEach((piece, i) => add(piece, i ? '' : ' '))
    }
    if (cur) out.push(cur)
    return out.flatMap((l) => (fits(l, width) ? [l] : doc.splitTextToSize(l, width)))
  }
  const lines = (text, width, size, style = 'normal') => { font(size, style); return wrap(safe(text), width) }

  const runningHeader = () => {
    fill(C.navy); doc.rect(0, 0, W, 10, 'F')
    font(7.5, 'bold', C.white); doc.text('UMEagleEye CAASM', M, 6.5)
    font(7.5, 'normal', C.navySub)
    const head = doc.splitTextToSize(safe(runningText), CW - 40)[0] ?? ''
    doc.text(head, W - M, 6.5, { align: 'right' })
    y = 18
  }
  const newPage = () => { doc.addPage(); runningHeader() }
  const ensure = (h) => { if (y + h > BOTTOM) newPage() }
  const space = (h) => { y += h }

  /** The first page's band: the title, what it covers, when it was made. */
  const band = (title, subtitle, generated) => {
    const tl = lines(title, CW, 15, 'bold')
    const sl = lines(subtitle, CW, 8.5)
    const h = 16 + tl.length * 6 + sl.length * 3.8
    fill(C.navy); doc.rect(0, 0, W, h, 'F')
    font(8.5, 'bold', C.navySub); doc.text('UMEagleEye CAASM', M, 9)
    font(8, 'normal', C.navySub); doc.text(safe(generated), W - M, 9, { align: 'right' })
    font(15, 'bold', C.white); doc.text(tl, M, 16.5)
    font(8.5, 'normal', C.navySub); doc.text(sl, M, 16.5 + tl.length * 6)
    y = h + 7
  }

  /** The situation box: its level and one sentence. */
  const situation = (levelKey, label, sentence) => {
    const level = LEVEL[levelKey] ?? LEVEL.stable
    const sl = lines(sentence, CW - 10, 10, 'bold')
    const h = 11 + sl.length * 4.5
    ensure(h + 4)
    fill(level.bg); doc.roundedRect(M, y, CW, h, 2, 2, 'F')
    font(8.5, 'bold', level.fg); doc.text(safe(label).toUpperCase(), M + 5, y + 6)
    font(10, 'bold', C.ink); doc.text(sl, M + 5, y + 11.5)
    y += h + 5
  }

  /** Number tiles, `perRow` to a row: value, label, why it matters, and the change (text and colour). */
  const tiles = (items, perRow = items.length) => {
    const gap = 3, w = (CW - gap * (perRow - 1)) / perRow
    for (let i = 0; i < items.length; i += perRow) {
      const row = items.slice(i, i + perRow)
      const laid = row.map((tile) => ({
        tile,
        label: lines(tile.label, w - 6, 7.2, 'bold'),
        why: tile.why ? lines(tile.why, w - 6, 6.8) : [],
        change: tile.change?.text ? lines(tile.change.text, w - 6, 6.8, 'bold') : [],
      }))
      const h = 11 + Math.max(...laid.map((l) => l.label.length * 3.1 + l.why.length * 2.9 + l.change.length * 2.9)) + 2
      ensure(h + 3)
      laid.forEach(({ tile, label, why, change }, j) => {
        const x = M + j * (w + gap)
        fill(tile.bg ?? C.zebra); stroke(C.line); doc.setLineWidth(0.2); doc.roundedRect(x, y, w, h, 1.5, 1.5, 'FD')
        font(16, 'bold', tile.color ?? C.ink); doc.text(safe(tile.value), x + 3, y + 8)
        let ty = y + 12.5
        font(7.2, 'bold', C.ink); doc.text(label, x + 3, ty); ty += label.length * 3.1
        if (why.length) { font(6.8, 'normal', C.muted); doc.text(why, x + 3, ty); ty += why.length * 2.9 }
        if (change.length) { font(6.8, 'bold', tile.change.color ?? C.muted); doc.text(change, x + 3, ty) }
      })
      y += h + 3
    }
    y += 2
  }

  /** A numbered section title and its one-line lead-in, after a blank line (none at the top of a page). keep: the mm
   *  its first block needs, so the title moves to the next page with it rather than sit alone at the bottom. */
  // the gaps, largest to smallest: between sections, between items inside one (the top risks, sub-headings), between points
  const SECTION_GAP = 5, ITEM_GAP = 3, POINT_GAP = 2.4
  let afterSection = null   // where the last section's title and lead-in ended: an item right under it needs no gap
  /** The gap before an item inside a section; none at the top of a page or right under the section's title. */
  const itemGap = () => { if (y > 18 && y !== afterSection) y += ITEM_GAP }
  const section = (num, [title, lead], keep = 0) => {
    ensure(SECTION_GAP + 18 + keep)
    if (y > 18) y += SECTION_GAP
    font(12, 'bold', C.ink); doc.text(safe(num ? `${num}. ${title}` : title), M, y)
    y += 2
    stroke(C.eagle); doc.setLineWidth(0.5); doc.line(M, y, M + 18, y)
    stroke(C.line); doc.setLineWidth(0.2); doc.line(M + 18, y, W - M, y)
    y += 4.5
    if (lead) paragraph(lead, 8.5, C.muted)
    y += 1
    afterSection = y
  }
  const subheading = (text) => { ensure(ITEM_GAP + 10); itemGap(); const l = lines(text, CW, 9, 'bold'); font(9, 'bold', C.ink); doc.text(l, M, y); y += l.length * 3.9 + 1.5 }

  const paragraph = (text, size = 9, color = C.body, width = CW, x = M) => {
    const l = lines(text, width, size)
    ensure(l.length * size * 0.42 + 1)
    font(size, 'normal', color); doc.text(l, x, y)
    y += l.length * size * 0.42 + 1.5
  }

  /** Bullet points; an item may be [text, colour] or { text, sub: [...] } for sub-points. */
  const bullets = (items, size = 9) => {
    for (const item of items) {
      const text = typeof item === 'string' ? item : item.text
      const color = (typeof item === 'object' && item.color) || C.body
      const l = lines(text, CW - 6, size)
      ensure(l.length * size * 0.42 + 1.5)
      fill(C.eagle); doc.circle(M + 1.3, y - 1.1, 0.8, 'F')
      font(size, 'normal', color); doc.text(l, M + 5, y)
      y += l.length * size * 0.42 + POINT_GAP
      for (const sub of (typeof item === 'object' && item.sub) || []) {
        const sl = lines(sub, CW - 12, size - 0.5)
        ensure(sl.length * (size - 0.5) * 0.42 + 1)
        font(size - 0.5, 'normal', C.muted); doc.text('-', M + 6, y); doc.text(sl, M + 9, y)
        y += sl.length * (size - 0.5) * 0.42 + 1.1
      }
    }
    y += 1.5
  }

  /** Numbered points in blue discs (the Executive's decisions). */
  const numbered = (items) => {
    items.forEach((d, i) => {
      const l = lines(d, CW - 9, 9)
      ensure(l.length * 3.9 + 2)
      fill(C.eagle); doc.circle(M + 2.2, y - 1.1, 2.2, 'F')
      font(7, 'bold', C.white); doc.text(String(i + 1), M + 2.2, y - 0.1, { align: 'center' })
      font(9, 'normal', C.body); doc.text(l, M + 7, y)
      y += l.length * 3.9 + POINT_GAP + 0.8
    })
    y += 1.5
  }

  /** A table with wrapped cells; repeats its header on a new page. A column's w may be a share of the width. */
  const table = (cols, rows, { empty = '-', size = 8 } = {}) => {
    const lh = size * 0.42
    const width = (col) => (col.w <= 1 ? col.w * CW : col.w)
    const head = () => {
      const heads = cols.map((col) => lines(safe(col.label).toUpperCase(), width(col) - 3, 6.8, 'bold'))
      const hh = Math.max(...heads.map((h) => h.length)) * 2.9 + 3
      fill(C.zebra); doc.rect(M, y - 3.6, CW, hh + 0.6, 'F')
      font(6.8, 'bold', C.muted)
      let x = M
      cols.forEach((col, i) => {
        doc.text(heads[i], col.align === 'right' ? x + width(col) - 2 : x + 2, y, { align: col.align === 'right' ? 'right' : 'left' })
        x += width(col)
      })
      y += hh + 1.2
    }
    ensure(16); head()
    if (rows.length === 0) { paragraph(empty, 8.5, C.muted); y += 2; return }
    for (const row of rows) {
      // a word with no - . _ or / to break at (a device name) is set smaller, down to 6, before it is cut
      const sizes = []
      const cells = cols.map((col, ci) => {
        const v = typeof col.get === 'function' ? col.get(row) : row[col.key]
        const text = (Array.isArray(v) ? v.map(safe).join(', ') : safe(v)) || '-'
        const style = col.bold ? 'bold' : 'normal', w = width(col) - 4
        let cs = size
        font(cs, style)
        while (cs > 6 && text.split(' ').some((word) => !/[-._/]/.test(word) && !fits(word, w))) { cs -= 0.5; font(cs, style) }
        sizes[ci] = cs
        return wrap(text, w)
      })
      const rowH = Math.max(...cells.map((c) => c.length)) * lh + 2.6
      if (y + rowH > BOTTOM) { newPage(); head() }
      let x = M
      cols.forEach((col, ci) => {
        font(sizes[ci], col.bold ? 'bold' : 'normal', col.color ? col.color(row) : C.body)
        doc.text(cells[ci], col.align === 'right' ? x + width(col) - 2 : x + 2, y + 0.6, { align: col.align === 'right' ? 'right' : 'left' })
        x += width(col)
      })
      y += rowH
      stroke(C.line); doc.setLineWidth(0.15); doc.line(M, y - 3, W - M, y - 3)
    }
    y += 2
  }

  /** A line chart of points [{ at, value }] (oldest first) with its first and last labels. */
  const lineChart = (points, { h = 30, min = 0, max = 100, first = '', last = '' } = {}) => {
    ensure(h + 10)
    const x0 = M + 8, w = CW - 10, top = y
    stroke(C.line); doc.setLineWidth(0.2); doc.rect(x0, top, w, h)
    font(6.5, 'normal', C.muted)
    doc.text(String(max), x0 - 1.5, top + 2, { align: 'right' }); doc.text(String(min), x0 - 1.5, top + h, { align: 'right' })
    const pts = points.filter((p) => p.value != null)
    if (pts.length) {
      const span = Math.max(1, max - min)
      const at = (i, v) => [x0 + (pts.length === 1 ? w / 2 : (i / (pts.length - 1)) * w), top + h - ((Math.min(max, Math.max(min, v)) - min) / span) * h]
      stroke(C.eagle); doc.setLineWidth(0.6)
      for (let i = 1; i < pts.length; i++) { const [ax, ay] = at(i - 1, pts[i - 1].value); const [bx, by] = at(i, pts[i].value); doc.line(ax, ay, bx, by) }
      const [lx, ly] = at(pts.length - 1, pts[pts.length - 1].value)
      fill(C.eagle); doc.circle(lx, ly, 0.9, 'F')
      font(7, 'bold', C.ink); doc.text(String(pts[pts.length - 1].value), Math.min(lx + 1.5, x0 + w - 4), ly - 1.5)
    }
    font(6.5, 'normal', C.muted)
    doc.text(safe(first), x0, top + h + 3.5); doc.text(safe(last), x0 + w, top + h + 3.5, { align: 'right' })
    y = top + h + 8
  }

  /** Paired bars per row [{ label, a, b }]: a in blue, b in green, with a legend. */
  const pairedBars = (rows, { aLabel, bLabel, h = 30 } = {}) => {
    ensure(h + 14)
    const x0 = M + 2, w = CW - 4, top = y
    const max = Math.max(1, ...rows.flatMap((r) => [r.a, r.b]))
    const slot = w / Math.max(1, rows.length), bw = Math.min(8, slot / 3)
    stroke(C.line); doc.setLineWidth(0.2); doc.line(x0, top + h, x0 + w, top + h)
    rows.forEach((r, i) => {
      const cx = x0 + i * slot + slot / 2
      const bar = (v, dx, c) => { const bh = (v / max) * (h - 4); fill(c); doc.rect(cx + dx, top + h - bh, bw, bh, 'F'); font(6.2, 'normal', C.muted); doc.text(String(v), cx + dx + bw / 2, top + h - bh - 1, { align: 'center' }) }
      bar(r.a, -bw - 0.5, C.eagle); bar(r.b, 0.5, C.green)
      font(6.2, 'normal', C.muted); doc.text(safe(r.label), cx, top + h + 3.5, { align: 'center' })
    })
    font(7, 'normal', C.body)
    fill(C.eagle); doc.rect(x0, top + h + 6, 3, 2.2, 'F'); doc.text(safe(aLabel), x0 + 4.5, top + h + 7.9)
    const bx = x0 + 6 + doc.getTextWidth(safe(aLabel)) + 4
    fill(C.green); doc.rect(bx, top + h + 6, 3, 2.2, 'F'); doc.text(safe(bLabel), bx + 4.5, top + h + 7.9)
    y = top + h + 13
  }

  /** One horizontal bar out of 100 with its label, value and a sentence (the posture parts). */
  const hbar = (label, value, sentence) => {
    const sl = lines(sentence, CW - 96, 8)
    const ll = lines(label, 44, 8.5, 'bold')
    const rows = Math.max(ll.length * 3.7, sl.length * 3.4)
    ensure(rows + 3)
    font(8.5, 'bold', C.ink); doc.text(ll, M, y)
    const bx = M + 46, bw = 40
    fill(C.line); doc.rect(bx, y - 2.8, bw, 3.2, 'F')
    if (value != null) {
      fill(value >= 80 ? C.green : value >= 50 ? C.amber : C.red); doc.rect(bx, y - 2.8, (Math.max(0, Math.min(100, value)) / 100) * bw, 3.2, 'F')
    }
    font(8.5, 'bold', C.ink); doc.text(value == null ? '-' : String(value), bx + bw + 2, y)
    font(8, 'normal', C.body); doc.text(sl, M + 96, y)
    y += Math.max(6.5, rows + 2.5)
  }

  /** The change on the period before, as words and a colour: better green, worse red. */
  const change = (now, then, better, unit = '') => {
    if (now == null || then == null) return { text: '', color: C.muted }
    const d = Math.round((now - then) * 10) / 10
    if (d === 0) return { text: t.change.same, color: C.muted }
    const good = (d > 0) === (better === 'up')
    return { text: d > 0 ? t.change.up(Math.abs(d), unit) : t.change.down(Math.abs(d), unit), color: good ? C.green : C.red }
  }

  const footer = () => {
    const pages = doc.getNumberOfPages()
    for (let p = 1; p <= pages; p++) {
      doc.setPage(p)
      stroke(C.line); doc.setLineWidth(0.2); doc.line(M, H - 10, W - M, H - 10)
      font(7, 'normal', C.muted)
      doc.text(safe(t.confidential), M, H - 6)
      doc.text(safe(t.page(p, pages)), W - M, H - 6, { align: 'right' })
    }
  }

  return {
    doc, t, lang, term, W, M, CW,
    get y() { return y }, set y(v) { y = v }, itemGap,
    font, fill, stroke, newPage, ensure, space, band, situation, tiles, section, subheading, paragraph, bullets, numbered, table,
    lineChart, pairedBars, hbar, change, footer,
  }
}
