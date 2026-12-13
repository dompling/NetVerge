'use strict'

// Existing child stdin/stdout, never an HTTP listener or guest API.
const PREFIX = 'NETVERGE_SCRIPT_BRIDGE '
const MAX_FRAME = 512 * 1024
const marker = Buffer.from(PREFIX)
function createScriptBridge({ session, input, output, timeoutMs = 10000 }) {
  if (typeof session !== 'string' || !/^[A-Za-z0-9_-]{32}$/.test(session))
    throw new Error('Invalid script bridge session')
  let id = 0,
    pending,
    closed = false,
    buffer = Buffer.alloc(0)
  const fail = () => {
    if (closed) return
    closed = true
    buffer = Buffer.alloc(0)
    if (pending) {
      clearTimeout(pending.timer)
      pending.reject(new Error('Script bridge unavailable'))
      pending = undefined
    }
  }
  input.on('end', fail)
  input.on('error', fail)
  output.on('error', fail)
  input.on('data', (chunk) => {
    if (closed) return
    if (buffer.length + chunk.length > MAX_FRAME + marker.length + 1)
      return fail()
    buffer = Buffer.concat([buffer, chunk])
    const end = buffer.indexOf(10)
    if (end < 0) return
    // One outstanding RPC, exactly one complete response. No pipelining.
    if (
      end !== buffer.length - 1 ||
      !buffer.subarray(0, marker.length).equals(marker)
    )
      return fail()
    try {
      const reply = JSON.parse(
        buffer.subarray(marker.length, end).toString('utf8'),
      )
      buffer = Buffer.alloc(0)
      if (
        !pending ||
        reply.session !== session ||
        reply.id !== pending.id ||
        typeof reply.ok !== 'boolean' ||
        Object.keys(reply).sort().join(',') !==
          (reply.ok ? 'id,ok,result,session' : 'id,ok,session')
      )
        return fail()
      const current = pending
      pending = undefined
      clearTimeout(current.timer)
      if (reply.ok) current.resolve(reply.result)
      else current.reject(new Error('Script bridge denied'))
    } catch {
      fail()
    }
  })
  input.resume()
  function call(message) {
    if (closed || pending || id >= 0xffffffff)
      return Promise.reject(new Error('Script bridge unavailable'))
    let frame
    try {
      frame = JSON.stringify({ session, id: ++id, message })
      if (Buffer.byteLength(frame) > MAX_FRAME) throw new Error()
    } catch {
      return Promise.reject(new Error('Invalid script bridge frame'))
    }
    return new Promise((resolve, reject) => {
      pending = { id, resolve, reject, timer: setTimeout(fail, timeoutMs) }
      try {
        output.write(PREFIX + frame + '\n', (err) => {
          if (err) fail()
        })
      } catch {
        fail()
      }
    })
  }
  return { call, close: fail }
}
module.exports = { createScriptBridge, PREFIX, MAX_FRAME }
