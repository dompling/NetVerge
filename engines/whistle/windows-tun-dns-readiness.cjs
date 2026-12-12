'use strict'

const { setTimeout: sleep } = require('node:timers/promises')
const { performance } = require('node:perf_hooks')
const net = require('node:net')
const dgram = require('node:dgram')

// Mihomo serves DNS over both UDP and TCP. A TCP-only ephemeral port
// reservation can select a port already in use by an unrelated UDP socket.
// Keep both sockets reserved until the fixture is ready to launch the core.
async function reserveDnsPort({ candidates = Array(16).fill(0) } = {}) {
  let last
  for (const candidate of candidates) {
    const udp = dgram.createSocket({ type: 'udp4', reuseAddr: false })
    const tcp = net.createServer()
    let udpBound = false
    const release = async () => {
      const closers = []
      if (udpBound) {
        udpBound = false
        closers.push(new Promise((resolve) => udp.close(resolve)))
      } else {
        try {
          udp.close()
        } catch {}
      }
      if (tcp.listening)
        closers.push(
          new Promise((resolve, reject) =>
            tcp.close((err) => (err ? reject(err) : resolve())),
          ),
        )
      await Promise.all(closers)
    }
    try {
      await new Promise((resolve, reject) => {
        udp.once('error', reject)
        udp.bind(
          { address: '127.0.0.1', port: candidate, exclusive: true },
          () => {
            udp.removeListener('error', reject)
            udpBound = true
            resolve()
          },
        )
      })
      const port = udp.address().port
      await new Promise((resolve, reject) => {
        tcp.once('error', reject)
        tcp.listen({ host: '127.0.0.1', port, exclusive: true }, () => {
          tcp.removeListener('error', reject)
          resolve()
        })
      })
      return { port, release }
    } catch (err) {
      last = err
      await release()
      if (!['EADDRINUSE', 'EACCES'].includes(err.code)) throw err
    }
  }
  throw new Error('No free dual-protocol loopback DNS port', { cause: last })
}

// Only a local DNS listener's transient startup errors are retryable.
// Never retry invalid answers, certificate failures, routing assertions or
// application requests: those remain hard failures in the TUN acceptance.
async function resolveReady(
  resolve,
  host,
  {
    timeoutMs = 15000,
    wait = sleep,
    now = () => performance.now(),
    onRetry = () => {},
  } = {},
) {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0)
    throw new Error('Invalid DNS readiness timeout')
  const started = now()
  const deadline = started + timeoutMs
  let attempt = 0
  let lastError
  while (now() < deadline || attempt === 0) {
    attempt++
    try {
      return await resolve(host)
    } catch (error) {
      if (!['ECONNREFUSED', 'ETIMEOUT'].includes(error.code)) throw error
      lastError = error
      const remaining = deadline - now()
      if (remaining <= 0) break
      onRetry(error.code, attempt)
      await wait(Math.min(250, remaining))
    }
  }
  throw new Error(
    'Local DNS listener not ready for ' +
      host +
      ' after ' +
      attempt +
      ' attempts in ' +
      Math.round(now() - started) +
      'ms: ' +
      lastError.code,
    { cause: lastError },
  )
}

module.exports = { resolveReady, reserveDnsPort }
