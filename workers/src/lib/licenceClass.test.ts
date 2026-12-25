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

test('licenceClass: the RPM and Fedora names Syft copies verbatim (version straight after the name)', () => {
  for (const l of ['GPLv2+', 'GPLv3+', 'GPLv2', 'AGPLv3', 'AGPLv3+', 'GPLv2+ and LGPLv2+', 'GPL+ or Artistic']) assert.equal(licenceClass([l]), 'copyleft_strong', l)
  for (const l of ['LGPLv2+', 'LGPLv3', 'MPLv2.0', 'MPLv1.1', 'EPLv1', 'EPLv2.0']) assert.equal(licenceClass([l]), 'copyleft_weak', l)
  for (const l of ['MIT', 'BSD', 'ASL 2.0', 'Apache-2.0', 'GPLOT']) assert.equal(licenceClass([l]), 'other', l)
})
