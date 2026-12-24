import test from 'node:test'
import assert from 'node:assert/strict'
import { licenceClass, licenceNames } from './licenceClass'

test('licenceNames: strings kept, CycloneDX objects read, anything else dropped', () => {
  assert.deepEqual(licenceNames(['MIT', ' Apache-2.0 ']), ['MIT', 'Apache-2.0'])
  assert.deepEqual(licenceNames([{ license: { id: 'LGPL-2.1-only' } }, { license: { name: 'Custom' } }, { expression: 'MIT OR GPL-2.0' }, 7, null]), ['LGPL-2.1-only', 'Custom', 'MIT OR GPL-2.0'])
  assert.deepEqual(licenceNames(null), [])
  assert.deepEqual(licenceNames('GPL-3.0'), [])
})

test('licenceClass: strong copyleft, weak copyleft, unknown, other; the strongest wins', () => {
  assert.equal(licenceClass(['GPL-3.0-only']), 'copyleft_strong')
  assert.equal(licenceClass(['AGPL-3.0-or-later']), 'copyleft_strong')
  assert.equal(licenceClass(['GNU General Public License v3']), 'copyleft_strong')
  assert.equal(licenceClass(licenceNames([{ license: { id: 'LGPL-2.1-only' } }])), 'copyleft_weak')
  assert.equal(licenceClass(['GNU Lesser General Public License']), 'copyleft_weak')
  for (const l of ['MPL-2.0', 'EPL-2.0', 'CDDL-1.0']) assert.equal(licenceClass([l]), 'copyleft_weak', l)
  assert.equal(licenceClass(['MIT OR GPL-2.0']), 'copyleft_strong')
  assert.equal(licenceClass(['LGPL-2.1', 'GPL-2.0']), 'copyleft_strong')
  assert.equal(licenceClass([]), 'unknown')
  assert.equal(licenceClass(['NOASSERTION']), 'unknown')
  assert.equal(licenceClass(['NONE']), 'unknown')
  assert.equal(licenceClass(['MIT', 'Apache-2.0']), 'other')
  assert.equal(licenceClass(['NOASSERTION', 'MIT']), 'other')
})
