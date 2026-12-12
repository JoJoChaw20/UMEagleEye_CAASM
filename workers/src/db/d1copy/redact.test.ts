import test from 'node:test'
import assert from 'node:assert/strict'
import { redactSql } from './redact'

test('redactSql hides every literal', () => {
  const r = redactSql(`INSERT INTO "integrations" VALUES ('s3cr''et',1,X'ABCD'); -- near "'tok'": syntax error`)
  assert.ok(!/s3cr|et'|ABCD|tok/.test(r))
  assert.equal(r, `INSERT INTO "integrations" VALUES ('?`)
})

test('redactSql hides a literal cut off by truncated output', () => {
  const r = redactSql(`D1_ERROR: VALUES ('abc','secret-tail`)
  assert.ok(!/abc|secret/.test(r))
})

test('redactSql hides the token SQLite quotes in a syntax error', () => {
  const r = redactSql('near "hunter2": syntax error at offset 10')
  assert.ok(!r.includes('hunter2'))
  assert.match(r, /near "\?"/)
})

test('redactSql keeps text without literals', () =>
  assert.equal(redactSql('UNIQUE constraint failed: assets.id'), 'UNIQUE constraint failed: assets.id'))

test('redactSql is not fooled by a literal ending in x', () => {
  const r = redactSql(`VALUES ('x','secret1'),('box','secret2')`)
  assert.ok(!/secret|box/.test(r))
})

test('redactSql is not fooled by an apostrophe outside SQL', () => {
  const r = redactSql(`Couldn't apply file\nVALUES ('secret3','multi\nline secret4')`)
  assert.ok(!/secret/.test(r))
})
