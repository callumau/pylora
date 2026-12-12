// IPC parity: every Tauri command registered in Rust must be callable from
// the web UI (`api.ts`) and handled by the browser mock (`mockApi.ts`), and
// every method exported on `api` must actually be used somewhere in `src/`
// (an unused wrapper is a command the UI can never reach).
//
// Zero dependencies: Node's built-in test runner plus `node:fs`/`node:path`
// text extraction — no parser packages, so this runs anywhere `npm test`
// does, including CI before Vite ever builds.

import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const srcRoot = path.join(uiRoot, 'src')

const mainRs = readFileSync(path.join(uiRoot, '..', 'src', 'main.rs'), 'utf8')
const apiTs = readFileSync(path.join(srcRoot, 'lib', 'api.ts'), 'utf8')
const mockApiTs = readFileSync(path.join(srcRoot, 'lib', 'mockApi.ts'), 'utf8')

/** Index just past the string/template literal starting at `start`. */
function skipString(source, start) {
  const quote = source[start]
  let i = start + 1
  while (i < source.length) {
    if (source[i] === '\\') {
      i += 2
      continue
    }
    if (source[i] === quote) return i + 1
    i++
  }
  return source.length
}

/**
 * Remove `//` line comments and `/* ... *\/` block comments, preserving
 * string/template literals verbatim (so `https://…` inside a string is not
 * mistaken for a comment).
 */
function stripComments(source) {
  let out = ''
  let i = 0
  while (i < source.length) {
    if (source.startsWith('//', i)) {
      const end = source.indexOf('\n', i)
      out += ' '
      i = end === -1 ? source.length : end
      continue
    }
    if (source.startsWith('/*', i)) {
      const end = source.indexOf('*/', i + 2)
      const stop = end === -1 ? source.length : end + 2
      out += ' ' + '\n'.repeat(source.slice(i, stop).split('\n').length - 1)
      i = stop
      continue
    }
    const ch = source[i]
    if (ch === "'" || ch === '"' || ch === '`') {
      const end = skipString(source, i)
      out += source.slice(i, end)
      i = end
      continue
    }
    out += ch
    i++
  }
  return out
}

const strippedApiTs = stripComments(apiTs)

/** Inner text of the balanced `{ ... }` block whose `{` is at `openIndex`. */
function extractBlock(source, openIndex, label) {
  assert.equal(source[openIndex], '{', `${label}: expected '{' at ${openIndex}`)
  let depth = 0
  let i = openIndex
  while (i < source.length) {
    if (source.startsWith('//', i)) {
      const end = source.indexOf('\n', i)
      i = end === -1 ? source.length : end
      continue
    }
    if (source.startsWith('/*', i)) {
      const end = source.indexOf('*/', i + 2)
      i = end === -1 ? source.length : end + 2
      continue
    }
    const ch = source[i]
    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipString(source, i)
      continue
    }
    if (ch === '{') depth++
    else if (ch === '}') {
      depth--
      if (depth === 0) return source.slice(openIndex + 1, i)
    }
    i++
  }
  assert.fail(`${label}: unbalanced braces`)
}

/** Every command name listed in `tauri::generate_handler![...]` in `main.rs`. */
function rustCommands() {
  const handler = mainRs.match(/generate_handler!\[([\s\S]*?)\]/)
  assert.ok(handler, 'main.rs must register commands via tauri::generate_handler![...]')
  const commands = [...handler[1].matchAll(/ipc::(\w+)/g)].map(match => match[1])
  assert.ok(commands.length > 0, 'generate_handler![...] registered no commands')
  return [...new Set(commands)]
}

/** Every command literal sent from `api.ts` via send/mutation/invoke. */
function sentCommands() {
  const sent = [...strippedApiTs.matchAll(/(?:send|mutation|invoke)(?:<[^<>]*>)?\s*\(\s*'([^']+)'/g)].map(
    match => match[1],
  )
  assert.ok(sent.length > 0, 'api.ts sends no commands')
  return new Set(sent)
}

/** Inner text of the `switch (command) { ... }` block inside `mockInvoke`. */
function mockSwitchBlock() {
  const mockInvokeStart = mockApiTs.indexOf('function mockInvoke')
  assert.ok(mockInvokeStart >= 0, 'mockApi.ts must define mockInvoke')
  const switchStart = mockApiTs.indexOf('switch (command)', mockInvokeStart)
  assert.ok(switchStart >= 0, 'mockInvoke must switch on `command`')
  const openBrace = mockApiTs.indexOf('{', switchStart)
  assert.ok(openBrace >= 0, 'mockInvoke switch must have a block')
  return extractBlock(mockApiTs, openBrace, 'mockInvoke switch')
}

/**
 * Every `case 'cmd':` handler in the mock's command switch ONLY — unrelated
 * `case 'password':` / `case 'ssh-key':` labels in other functions of
 * `mockApi.ts` are never matched.
 */
function mockedCommands() {
  const cases = [...mockSwitchBlock().matchAll(/\bcase\s+'([^']+)':/g)].map(match => match[1])
  assert.ok(cases.length > 0, 'mockApi.ts handles no commands')
  return new Set(cases)
}

/** Top-level keys of a `{ ... }` object-literal body, at any indentation. */
function topLevelKeys(block) {
  const keys = []
  let braceDepth = 0
  let parenDepth = 0
  let bracketDepth = 0
  let prevSignificant = ''
  let i = 0
  while (i < block.length) {
    const ch = block[i]
    if (/\s/.test(ch)) {
      i++
      continue
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipString(block, i)
      if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) prevSignificant = 's'
      continue
    }
    if (ch === '{') braceDepth++
    else if (ch === '}') braceDepth--
    else if (ch === '(') parenDepth++
    else if (ch === ')') parenDepth--
    else if (ch === '[') bracketDepth++
    else if (ch === ']') bracketDepth--
    else if (
      braceDepth === 0 &&
      parenDepth === 0 &&
      bracketDepth === 0 &&
      (prevSignificant === '' || prevSignificant === ',') &&
      /[A-Za-z_$]/.test(ch)
    ) {
      const identifier = /^[A-Za-z_$][\w$]*/.exec(block.slice(i))?.[0]
      if (identifier) {
        let j = i + identifier.length
        while (j < block.length && /\s/.test(block[j])) j++
        if (block[j] === ':') keys.push(identifier)
        prevSignificant = 'ident'
        i = j
        continue
      }
    }
    if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) prevSignificant = ch
    i++
  }
  return keys
}

/** Every method key of `export const api = { ... }` in `api.ts`. */
function apiMethods() {
  const start = strippedApiTs.indexOf('export const api')
  assert.ok(start >= 0, 'api.ts must export `export const api = { ... }`')
  const openBrace = strippedApiTs.indexOf('{', start)
  assert.ok(openBrace >= 0, 'exported api object must have a block')
  const methods = topLevelKeys(extractBlock(strippedApiTs, openBrace, 'export const api'))
  assert.ok(methods.length > 0, 'exported api object has no methods')
  return [...new Set(methods)]
}

/** All `src/` TypeScript sources except `api.ts` itself, comment-stripped. */
function uiSourcesExcludingApi() {
  const files = readdirSync(srcRoot, { recursive: true })
    .map(entry => path.join(srcRoot, entry.toString()))
    .filter(file => /\.(ts|tsx)$/.test(file))
    .filter(file => path.resolve(file) !== path.join(srcRoot, 'lib', 'api.ts'))
  assert.ok(files.length > 0, 'no UI sources found under src/')
  return files.map(file => stripComments(readFileSync(file, 'utf8'))).join('\n')
}

function assertExactSetEquality(actual, expected, label) {
  const actualSet = new Set(actual)
  const expectedSet = new Set(expected)
  const missing = [...expectedSet].filter(command => !actualSet.has(command))
  const extra = [...actualSet].filter(command => !expectedSet.has(command))
  assert.deepEqual(
    [...actualSet].sort(),
    [...expectedSet].sort(),
    `${label}: missing=[${missing.join(', ')}] extra=[${extra.join(', ')}]`,
  )
}

test('api.ts sends exactly the Rust-registered commands', () => {
  assertExactSetEquality(sentCommands(), rustCommands(), 'sent commands != Rust commands')
})

test('mockApi.ts handles exactly the Rust-registered commands', () => {
  assertExactSetEquality(mockedCommands(), rustCommands(), 'mocked commands != Rust commands')
})

test('every exported api method is called in src/', () => {
  const sources = uiSourcesExcludingApi()
  const unused = apiMethods().filter(
    // `api\s*\.\s*` also spans the line-broken `api\n .method()` call style;
    // comments were stripped above, so a commented-out call cannot count.
    method => !new RegExp(`api\\s*\\.\\s*${method}\\b\\s*\\(`).test(sources),
  )
  assert.deepEqual(unused, [], `api methods never called outside api.ts: ${unused.join(', ')}`)
})

test('approve_secret_host argument keys match between api.ts and mockApi.ts', () => {
  // api.ts side: the object literal sent with `approve_secret_host`.
  const sent = strippedApiTs.match(
    /approveSecretHost\s*:\s*\([^)]*\)\s*=>\s*(?:send|mutation)\(\s*'approve_secret_host'\s*,\s*\{([^}]*)\}/s,
  )
  assert.ok(sent, 'api.ts approveSecretHost must send approve_secret_host with an object literal')
  const apiKeys = sent[1]
    .split(',')
    .map(part => part.trim())
    .filter(Boolean)
    .map(part => {
      const key = /^([A-Za-z][\w]*)\s*(?::|$)/.exec(part)?.[1]
      assert.ok(key, `unparseable approve_secret_host api.ts key in '${part}'`)
      return key
    })

  // mockApi.ts side: the `stringArg(args, '…')` keys read by the
  // `approve_secret_host` case inside mockInvoke's switch.
  const switchBlock = mockSwitchBlock()
  const caseStart = switchBlock.indexOf(`case 'approve_secret_host':`)
  assert.ok(caseStart >= 0, "mockApi.ts switch must handle 'approve_secret_host'")
  const nextCase = switchBlock.indexOf(`case '`, caseStart + 1)
  const caseSegment = switchBlock.slice(caseStart, nextCase === -1 ? undefined : nextCase)
  const mockKeys = [...caseSegment.matchAll(/stringArg\(\s*args\s*,\s*'([^']+)'\s*\)/g)].map(
    match => match[1],
  )

  const expected = ['connectionId', 'secretRef', 'host']
  assert.deepEqual([...apiKeys].sort(), [...expected].sort(), 'api.ts approve_secret_host keys')
  assert.deepEqual([...mockKeys].sort(), [...expected].sort(), 'mockApi.ts approve_secret_host keys')
  assert.deepEqual([...mockKeys].sort(), [...apiKeys].sort(), 'approve_secret_host key parity')
})
