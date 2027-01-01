// First-party primitives policy: the UI must not depend on @radix-ui/*
// packages, and the shared primitives module must expose all seven accessible
// namespaces with their expected ARIA roles.

import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const srcRoot = path.join(uiRoot, 'src')

function collectSourceFiles(dir) {
  const files = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) files.push(...collectSourceFiles(full))
    else if (/\.(?:ts|tsx)$/.test(entry.name)) files.push(full)
  }
  return files
}

test('no @radix-ui imports remain in src/ or package.json', () => {
  const packageJson = readFileSync(path.join(uiRoot, 'package.json'), 'utf8')
  assert.equal(packageJson.includes('@radix-ui'), false, 'package.json still references @radix-ui')

  const packageLock = readFileSync(path.join(uiRoot, 'package-lock.json'), 'utf8')
  assert.equal(packageLock.includes('@radix-ui'), false, 'package-lock.json still references @radix-ui')

  for (const file of collectSourceFiles(srcRoot)) {
    const source = readFileSync(file, 'utf8')
    assert.equal(
      source.includes('@radix-ui'),
      false,
      `${path.relative(uiRoot, file)} still references @radix-ui`,
    )
  }
})

test('primitives.tsx exports all seven accessible namespaces and ARIA roles', () => {
  const source = readFileSync(path.join(srcRoot, 'components', 'primitives.tsx'), 'utf8')

  for (const name of ['Dialog', 'Select', 'Tooltip', 'Tabs', 'Popover', 'DropdownMenu', 'ContextMenu']) {
    assert.match(
      source,
      new RegExp(`export const ${name}\\b`),
      `primitives.tsx should export ${name}`,
    )
  }

  for (const snippet of [
    'role="dialog"',
    'aria-modal="true"',
    'role="listbox"',
    'role="option"',
    'role="tooltip"',
    'role="tablist"',
    'role="tab"',
    'role="menu"',
    'role="menuitem"',
  ]) {
    assert.ok(source.includes(snippet), `primitives.tsx should include ${snippet}`)
  }
})
