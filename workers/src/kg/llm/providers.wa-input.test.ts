import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import type { ChatMessage } from '../guard'
import { pickModel } from './catalog'
import { callModel } from './providers'

// Workers AI checks its input against the model's schema (models/gpt-oss-20b/sync-input.json): message content
// is text or text parts (never null), and each tool parameter has a type string and a description.
const env = (run: (model: string, input: any) => Promise<unknown>) => ({ AI: { run } }) as unknown as Env
const wa = pickModel({ AI: {} } as unknown as Env, 'wa:gpt-oss-20b')!
const OK = { choices: [{ message: { content: 'Done [S1].' }, finish_reason: 'stop' }], usage: {} }

const TURN: ChatMessage[] = [
  { role: 'system', content: 'Answer from tool results.' },
  { role: 'user', content: 'How many assets?' },
  { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'count_nodes', arguments: '{}' } }] },
  { role: 'tool', tool_call_id: 'c1', content: '{"count":1}' },
]
const TOOLS = [{
  type: 'function',
  function: {
    name: 'count_nodes', description: 'Count assets',
    parameters: {
      type: 'object', additionalProperties: false, required: ['type'],
      properties: {
        type: { type: 'string', enum: ['asset', 'event'] },
        severity: { type: ['string', 'null'], description: 'Alert severity' },
        tenant_id: { type: 'string', description: 'Company' },
      },
    },
  },
}]

test('Workers AI input: an assistant tool-call turn has text content, not null', async () => {
  let sent: any
  const out = await callModel(wa, env(async (_m, input) => { sent = input; return OK }), TURN, TOOLS, {})
  assert.equal(out.kind, 'ok')
  assert.equal(sent.messages[2].content, '')
  assert.deepEqual(sent.messages[2].tool_calls, TURN[2]!.role === 'assistant' ? TURN[2]!.tool_calls : undefined)
  assert.equal(sent.messages[3].tool_call_id, 'c1')
})

test('Workers AI input: every tool parameter has a description and a single type', async () => {
  let sent: any
  await callModel(wa, env(async (_m, input) => { sent = input; return OK }), TURN, TOOLS, {})
  const props = sent.tools[0].function.parameters.properties
  assert.equal(props.type.description, 'type')
  assert.deepEqual(props.type.enum, ['asset', 'event'])
  assert.equal(props.severity.type, 'string')
  assert.equal(props.tenant_id.description, 'Company')
})

test('Workers AI input: the caller\'s messages and tools are not changed', async () => {
  const messages = structuredClone(TURN)
  const tools = structuredClone(TOOLS)
  await callModel(wa, env(async () => OK), messages, tools, {})
  assert.deepEqual(messages, TURN)
  assert.deepEqual(tools, TOOLS)
})
