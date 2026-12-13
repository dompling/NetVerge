'use strict'
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { PassThrough } = require('node:stream')
const { createScriptBridge, PREFIX, MAX_FRAME } = require('./script-bridge.cjs')
const session = 'a'.repeat(32)
function fixture(t, timeoutMs = 1000) {
  const input = new PassThrough(),
    output = new PassThrough()
  const bridge = createScriptBridge({ session, input, output, timeoutMs })
  let sent
  output.on('data', (bytes) => {
    sent = JSON.parse(bytes.toString().slice(PREFIX.length))
  })
  t.after(() => {
    bridge.close()
    input.destroy()
    output.destroy()
  })
  return {
    bridge,
    input,
    get sent() {
      return sent
    },
    reply(value) {
      input.write(PREFIX + JSON.stringify(value) + '\n')
    },
  }
}
test('private pipe handshake, fragmented reply and policy denial', async (t) => {
  const f = fixture(t)
  const ping = f.bridge.call({ op: 'ping' })
  assert.equal(f.sent.session, session)
  assert.equal(f.sent.id, 1)
  await assert.rejects(f.bridge.call({ op: 'ping' }), /unavailable/)
  const raw =
    PREFIX +
    JSON.stringify({ session, id: 1, ok: true, result: { protocol: 1 } }) +
    '\n'
  f.input.write(raw.slice(0, 17))
  f.input.write(raw.slice(17))
  assert.deepEqual(await ping, { protocol: 1 })
  const denied = f.bridge.call({ op: 'prepare' })
  f.reply({ session, id: 2, ok: false })
  await assert.rejects(denied, /denied/)
})
test('wrong identity or response ID closes pipe RPC', async (t) => {
  for (const bad of [
    { session: 'other', id: 1 },
    { session, id: 2 },
  ]) {
    const f = fixture(t)
    const call = f.bridge.call({ op: 'ping' })
    f.reply({ ...bad, ok: true, result: {} })
    await assert.rejects(call, /unavailable/)
    await assert.rejects(f.bridge.call({ op: 'ping' }), /unavailable/)
  }
})
test('oversized outbound/inbound frames and disconnect', async (t) => {
  const f = fixture(t)
  await assert.rejects(
    f.bridge.call({ body: 'x'.repeat(MAX_FRAME) }),
    /Invalid/,
  )
  const call = f.bridge.call({ op: 'ping' })
  f.input.write(Buffer.alloc(MAX_FRAME + PREFIX.length + 2))
  await assert.rejects(call, /unavailable/)
  const disconnected = fixture(t)
  const waiting = disconnected.bridge.call({ op: 'ping' })
  disconnected.input.end()
  await assert.rejects(waiting, /unavailable/)
})
test('timeout closes pending RPC without retry', async (t) => {
  const f = fixture(t, 20)
  await assert.rejects(f.bridge.call({ op: 'ping' }), /unavailable/)
  assert.equal(f.sent.id, 1)
  await assert.rejects(f.bridge.call({ op: 'ping' }), /unavailable/)
})
