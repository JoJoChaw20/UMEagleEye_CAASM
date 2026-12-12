// Route tests of an area whose code calls into another area that is not ported yet: that code logs a
// console.error (best effort callers) and the test must not print it. `catchErrors()` captures every
// console.error; `unexpected()` returns the ones that are not listed as a known pending dependency.
import { mock } from 'node:test'

export function catchErrors(): { messages: string[]; unexpected(known: RegExp[]): string[]; restore(): void } {
  const messages: string[] = []
  const m = mock.method(console, 'error', (...args: unknown[]) => { messages.push(args.map(String).join(' ')) })
  return {
    messages,
    unexpected: (known) => messages.filter((x) => !known.some((k) => k.test(x))),
    restore: () => m.mock.restore(),
  }
}
