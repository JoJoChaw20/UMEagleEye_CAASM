import test from 'node:test'
import assert from 'node:assert/strict'
import { inputBoxSize } from './chatInput.js'

// 9 Dec 2026: the chat box was one line high and scrolled, so a long question was hidden while typing.
test('the box grows to fit everything the user typed', () => {
  assert.deepEqual(inputBoxSize(120, 800), { height: 120, scroll: false })
})

test('an empty or one-line box keeps its minimum height', () => {
  assert.deepEqual(inputBoxSize(10, 800), { height: 32, scroll: false })
})

test('a very long paste stops at 40% of the window and scrolls from there', () => {
  assert.deepEqual(inputBoxSize(2000, 800), { height: 320, scroll: true })
})
