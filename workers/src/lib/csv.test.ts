// lib/csv.ts: the CSV files the app hands out (breach register, portfolio summary), safe to open in Excel
import test from 'node:test'
import assert from 'node:assert/strict'
import { csvCell, csvFile } from './csv'

test('a cell with a comma, quote or line break is quoted, quotes doubled', () => {
  assert.equal(csvCell('plain'), 'plain')
  assert.equal(csvCell('a,"b"'), '"a,""b"""')
  assert.equal(csvCell('two\nlines'), '"two\nlines"')
  assert.equal(csvCell(null), '')
  assert.equal(csvCell(undefined), '')
  assert.equal(csvCell(42), '42')
  assert.equal(csvCell(new Date('2026-12-01T09:00:00Z')), '2026-12-01T09:00:00.000Z')
})

// OWASP CSV injection: a cell a person typed that starts with = + - @ (or tab, carriage return) would run as a formula
test('typed text that would start a formula gets a leading apostrophe; numbers stay numbers', () => {
  assert.equal(csvCell('=HYPERLINK("http://x","y")'), '"\'=HYPERLINK(""http://x"",""y"")"')
  assert.equal(csvCell('+1 org'), "'+1 org")
  assert.equal(csvCell('-org'), "'-org")
  assert.equal(csvCell('@SUM(A1)'), "'@SUM(A1)")
  assert.equal(csvCell('\tx'), "'\tx")
  assert.equal(csvCell(-5), '-5')
  assert.equal(csvCell(0), '0')
})

test('a file has a byte order mark for Excel, a header row and CRLF line ends', () => {
  const f = csvFile(['A', 'B'], [[1, 'x,y'], [null, '=1']])
  assert.equal(f, '\uFEFFA,B\r\n1,"x,y"\r\n,\'=1\r\n')
})
