// i18n catalog and interpolation engine smoke tests. Node strips the TypeScript
// types natively, so the production catalog is exercised directly.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  en,
  interpolate,
  translate,
  SUPPORTED_LOCALES,
} from '../src/i18n/en.ts'

test('English catalog is non-empty and covers the core screens', () => {
  const keys = Object.keys(en)
  assert.ok(keys.length >= 60, `expected a full catalog, got ${keys.length} keys`)
  for (const prefix of ['nav.', 'serial.', 'bulk.', 'vaultSecurity.', 'unlock.', 'settings.', 'connection.']) {
    assert.ok(
      keys.some(key => key.startsWith(prefix)),
      `catalog should include keys for ${prefix}`,
    )
  }
  for (const [key, value] of Object.entries(en)) {
    assert.equal(typeof value, 'string', `${key} should be a string`)
    assert.ok(value.trim().length > 0, `${key} should not be blank`)
  }
  assert.deepEqual(
    SUPPORTED_LOCALES.map(row => row.code),
    ['en'],
  )
})

test('interpolation replaces {param} placeholders and preserves unknown ones', () => {
  assert.equal(translate('en', 'bulk.selected', { count: 3 }), '3 selected')
  assert.equal(
    translate('en', 'vaultSecurity.removeTitle', { id: 'alice@example.com' }),
    'Remove recipient ‘alice@example.com’?',
  )
  assert.equal(interpolate('Hello {name} ({missing})', { name: 'Alice' }), 'Hello Alice ({missing})')
  assert.equal(interpolate('No params here'), 'No params here')
})

test('missing keys and unsupported locales fall back to English or the key', () => {
  assert.equal(translate('fr', 'nav.serialPorts'), en['nav.serialPorts'])
  assert.equal(translate('fr', 'bulk.selected', { count: 2 }), '2 selected')
  assert.equal(translate('en', 'completely.missing.key'), 'completely.missing.key')
  assert.equal(translate('fr', 'completely.missing.key'), 'completely.missing.key')
})
