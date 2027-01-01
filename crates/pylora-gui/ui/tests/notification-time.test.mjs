import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  formatNotificationFullTime,
  formatNotificationTime,
} from '../src/lib/utils.ts'

test('invalid timestamps return an empty string', () => {
  assert.equal(formatNotificationTime(Number.NaN), '')
  assert.equal(formatNotificationFullTime(Number.NaN), '')
})

test('same-day notifications show only the time', () => {
  const now = new Date(2025, 5, 15, 14, 30)
  const date = new Date(2025, 5, 15, 9, 5)
  const formatted = formatNotificationTime(date.getTime(), now)
  const expected = date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
  assert.equal(formatted, expected)
  assert.ok(!formatted.includes('Yesterday'))
  assert.ok(!formatted.includes(String(now.getFullYear())))
})

test('yesterday notifications are prefixed including across a year boundary', () => {
  const now = new Date(2025, 0, 1, 8, 0)
  const date = new Date(2024, 11, 31, 23, 45)
  const formatted = formatNotificationTime(date.getTime(), now)
  assert.ok(formatted.startsWith('Yesterday, '), `expected Yesterday prefix, got ${formatted}`)
})

test('earlier in the same year includes month and day but omits year', () => {
  const now = new Date(2025, 5, 15, 14, 30)
  const date = new Date(2025, 2, 3, 10, 15)
  const formatted = formatNotificationTime(date.getTime(), now)
  assert.match(formatted, /[A-Za-z]/)
  assert.ok(formatted.includes('03'), `expected day, got ${formatted}`)
  assert.ok(!formatted.includes('2025'), `expected no year, got ${formatted}`)
  assert.ok(!formatted.startsWith('Yesterday, '))
})

test('previous-year notifications include month, day, and year', () => {
  const now = new Date(2025, 5, 15, 14, 30)
  const date = new Date(2024, 10, 20, 16, 0)
  const formatted = formatNotificationTime(date.getTime(), now)
  assert.ok(formatted.includes('2024'), `expected year, got ${formatted}`)
  assert.match(formatted, /[A-Za-z]/)
})

test('full timestamp always includes the year and handles NaN', () => {
  const date = new Date(2025, 5, 15, 9, 5)
  const formatted = formatNotificationFullTime(date.getTime())
  assert.ok(formatted.includes('2025'), `expected year, got ${formatted}`)
  assert.match(formatted, /[A-Za-z]/)
  assert.equal(formatNotificationFullTime(Number.NaN), '')
})
