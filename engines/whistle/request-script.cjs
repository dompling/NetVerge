'use strict'

const { getCompiledRegex } = require('./url-regex.cjs')
const { randomUUID } = require('node:crypto')
// Per admitted IncomingMessage, not a user header or global identifier.
// The weak key shares the opaque ID across both phases without retaining requests.
const requestIds = new WeakMap()
function scriptRequestId(req) {
  let id = requestIds.get(req)
  if (!id) {
    id = randomUUID()
    requestIds.set(req, id)
  }
  return id
}
const MAX_BODY = 256 * 1024
const METHODS = new Set(['POST', 'PUT', 'PATCH'])

// Deliberately narrow initial support. Never decompress, reinterpret a
// signed body, buffer chunked/streaming requests or access unrelated headers.
function bodyLength(req) {
  if (!METHODS.has(req.method)) return 0
  const h = req.headers
  if (
    [
      'transfer-encoding',
      'trailer',
      'expect',
      'upgrade',
      'content-md5',
      'digest',
      'content-digest',
      'repr-digest',
      'signature',
      'signature-input',
      'x-amz-content-sha256',
    ].some((name) => h[name] !== undefined)
  )
    return 0
  if (
    h['content-encoding'] != null &&
    String(h['content-encoding']).toLowerCase() !== 'identity'
  )
    return 0
  if (
    !/^(?:application\/(?:json|[a-z0-9.+-]+\+json)|text\/plain)(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i.test(
      h['content-type'] || '',
    )
  )
    return 0
  const raw = h['content-length']
  if (typeof raw !== 'string' || !/^[1-9]\d{0,5}$/.test(raw)) return 0
  const length = Number(raw)
  if (length > MAX_BODY) return 0
  if (
    !Array.isArray(req.rawHeaders) ||
    req.rawHeaders.filter(
      (v, i) => i % 2 === 0 && v.toLowerCase() === 'content-length',
    ).length !== 1
  )
    return 0
  return length
}

// Only requests with unambiguous empty framing enter the metadata-only
// lane. Never consume a stream or infer an empty body from its MIME.
function metadataOnly(req) {
  if (!['GET', 'HEAD', 'OPTIONS', 'DELETE'].includes(req.method)) return false
  const h = req.headers
  if (
    [
      'transfer-encoding',
      'trailer',
      'expect',
      'upgrade',
      'content-md5',
      'digest',
      'content-digest',
      'repr-digest',
      'signature',
      'signature-input',
      'x-amz-content-sha256',
    ].some((name) => h[name] !== undefined)
  )
    return false
  if (!Array.isArray(req.rawHeaders)) return false
  const count = req.rawHeaders.filter(
    (v, i) => i % 2 === 0 && v.toLowerCase() === 'content-length',
  ).length
  return (
    ((h['content-length'] === undefined && count === 0) ||
      (h['content-length'] === '0' && count === 1)) &&
    req.readableLength === 0
  )
}

function requestScriptEligible(req) {
  return Boolean(bodyLength(req) || metadataOnly(req))
}

// Read exactly the known length, immediately put it back in the SAME
// IncomingMessage before any async work. read(n) raises the high-water mark
// for bounded bodies. No data/end listener, no replacement request object.
// If incomplete or too slow, leave every byte for the original consumer.
function peekBody(req, length, signal, timeoutMs = 2000) {
  return new Promise((resolve, reject) => {
    let settled = false
    const timer = setTimeout(() => finish(null), timeoutMs)
    function finish(value, error) {
      if (settled) return
      settled = true
      clearTimeout(timer)
      req.off('readable', attempt)
      req.off('end', ended)
      req.off('error', failed)
      signal.removeEventListener('abort', ended)
      if (error) reject(error)
      else resolve(value)
    }
    const ended = () => finish(null)
    const failed = () => finish(null)
    function attempt() {
      if (signal.aborted || req.destroyed || req.readableEnded)
        return finish(null)
      try {
        const bytes = req.read(length)
        if (bytes === null) return
        // unshift must occur synchronously, before end emission.
        req.unshift(bytes)
        finish(bytes.length === length ? Buffer.from(bytes) : null)
      } catch (err) {
        // A corrupted stream must not forward truncated content.
        req.destroy()
        finish(null, err)
      }
    }
    req.on('readable', attempt)
    req.once('end', ended)
    req.once('error', failed)
    signal.addEventListener('abort', ended, { once: true })
    attempt()
  })
}

function replaceBufferedBody(req, original, replacement, strip) {
  if (
    req.destroyed ||
    req.readableEnded ||
    req.readableLength !== original.length
  )
    return false
  const bytes = req.read(original.length)
  if (!Buffer.isBuffer(bytes)) return false
  if (!bytes.equals(original)) {
    req.unshift(bytes)
    return false
  }
  // Still synchronous; Whistle receives the original IncomingMessage and
  // all original route bindings. Only the unread body and length change.
  if (replacement.length) req.unshift(replacement)
  strip(req, 'content-length')
  req.headers['content-length'] = String(replacement.length)
  req.rawHeaders.push('Content-Length', String(replacement.length))
  return true
}

// Same original URL representation as declarative rewrite planning; never
// expose the raw query to the guest. Capture before request rewrites.
function scriptMatchUrl(authority, rawTarget, pathname) {
  try {
    const origin = 'https://' + authority.slice(0, -4)
    const target = new URL(rawTarget, origin)
    if (
      target.origin !== origin ||
      target.username ||
      target.password ||
      target.hash ||
      target.pathname !== pathname
    )
      return null
    const query = rawTarget.indexOf('?')
    return origin + pathname + (query < 0 ? '' : rawTarget.slice(query))
  } catch {
    return null
  }
}

async function prepareForUrl(bridge, message, url, live) {
  if (!url || !live()) return null
  const answer = await bridge.call(message)
  if (!Array.isArray(answer?.candidates)) return answer
  const ticket = answer.ticket
  if (!Number.isInteger(ticket)) return null
  let consumed = false
  try {
    if (!live() || !answer.candidates.length || answer.candidates.length > 128)
      return null
    const index = answer.candidates.findIndex(
      (pattern) =>
        pattern === null ||
        (typeof pattern === 'string' && getCompiledRegex(pattern)?.(url)),
    )
    if (index < 0) return null
    const selected = await bridge.call({ op: 'select_matched', ticket, index })
    consumed = true
    return selected
  } finally {
    if (!consumed) {
      try {
        await bridge.call({ op: 'cancel', ticket })
      } catch {}
    }
  }
}

// Revalidate the contained process result before asking native consent to
// commit. Header names nominated by Connection are hop-by-hop, not patches.
function checkedResult(result, maxBodyBytes, connection) {
  if (!result?.ok || !result.result || typeof result.result !== 'object')
    return null
  const value = result.result
  if (Object.keys(value).some((key) => key !== 'body' && key !== 'headers'))
    return null
  const body = Object.hasOwn(value, 'body') ? value.body : null
  if (Object.hasOwn(value, 'body') && typeof body !== 'string') return null
  const bytes = body === null ? null : Buffer.from(body, 'utf8')
  if (bytes && (bytes.toString('utf8') !== body || bytes.length > maxBodyBytes))
    return null
  const headers = Object.hasOwn(value, 'headers')
    ? require('../script-runner/runner.cjs').normalizeHeaderPatch(value.headers)
    : []
  if (!headers) return null
  const hop = new Set(
    String(connection || '')
      .toLowerCase()
      .split(',')
      .map((v) => v.trim()),
  )
  if (headers.some(([name]) => hop.has(name))) return null
  if (body === null && !headers.length) return null
  return { body, bytes, headers }
}

async function acceptResult(bridge, ticket, result) {
  const accepted = await bridge.call({
    op: 'accept',
    ticket,
    body: result.body,
    ...(result.headers.length ? { headers: result.headers } : {}),
  })
  return (
    accepted?.body === result.body &&
    JSON.stringify(accepted?.headers ?? []) === JSON.stringify(result.headers)
  )
}

function createRequestScripts({
  bridge,
  run,
  strip,
  execution = { busy: false },
}) {
  return async function apply(
    req,
    res,
    authority,
    pathname,
    isLive,
    routeSocket,
    matchUrl = scriptMatchUrl(authority, req.url, pathname),
  ) {
    const length = bodyLength(req)
    const metadata = !length && metadataOnly(req)
    if (!bridge || execution.busy || (!length && !metadata) || !isLive())
      return false
    execution.busy = true
    let ticket
    const controller = new AbortController()
    const signal = controller.signal
    const abort = () => controller.abort()
    req.once('aborted', abort)
    req.once('error', abort)
    res.once('close', abort)
    routeSocket?.once('close', abort)
    const live = () =>
      !signal.aborted && !req.destroyed && !res.destroyed && isLive()
    try {
      const original = metadata ? null : await peekBody(req, length, signal)
      if ((!metadata && !original) || !live()) return false
      const body = original?.toString('utf8')
      if (original && !Buffer.from(body, 'utf8').equals(original)) return false
      const prepared = await prepareForUrl(
        bridge,
        {
          op: 'prepare_matched',
          scope: {
            host: authority.slice(0, -4),
            path: pathname,
            method: req.method,
            bodyLen: original?.length ?? null,
          },
        },
        matchUrl,
        live,
      )
      if (prepared == null) return false
      ticket = prepared.ticket
      if (
        !live() ||
        !Number.isInteger(ticket) ||
        prepared.requiresBody !== !metadata ||
        (original && original.length > prepared.maxBodyBytes) ||
        typeof prepared.source !== 'string' ||
        typeof prepared.scriptName !== 'string'
      )
        return false
      // No cookies, credentials, internal route headers or query strings
      // enter the live script API. Only bounded custom output header patches
      // are permitted; arbitrary header reads and URL writes remain unavailable.
      const request = {
        id: scriptRequestId(req),
        url: 'https://' + authority.slice(0, -4) + pathname,
        method: req.method,
        headers: metadata
          ? {}
          : {
              'Content-Type': req.headers['content-type'],
              'Content-Length': String(length),
            },
        ...(metadata ? {} : { body }),
      }
      const result = await run(
        {
          source: prepared.source,
          scriptName: prepared.scriptName,
          phase: 'http-request',
          request,
          timeoutMs: prepared.timeoutMs,
          ...(prepared.argument == null ? {} : { argument: prepared.argument }),
        },
        { signal },
      )
      const checked = checkedResult(
        result,
        prepared.maxBodyBytes,
        req.headers.connection,
      )
      if (!live() || !checked || (metadata && checked.body !== null))
        return false
      const accepted = await acceptResult(bridge, ticket, checked)
      ticket = undefined
      if (
        !live() ||
        !accepted ||
        (metadata
          ? !metadataOnly(req)
          : req.readableEnded || req.readableLength !== original.length)
      )
        return false
      try {
        if (
          checked.bytes &&
          !replaceBufferedBody(req, original, checked.bytes, strip)
        )
          return false
        for (const [name, value] of checked.headers) {
          strip(req, name)
          req.headers[name] = value
          req.rawHeaders.push(name, value)
        }
        return true
      } catch {
        req.destroy()
        return false
      }
    } catch {
      // Policy refusal, invalid data, runner error and bridge timeout all
      // preserve the buffered original; no retry or alternate route.
      return false
    } finally {
      if (ticket !== undefined) {
        try {
          await bridge.call({ op: 'cancel', ticket })
        } catch {}
      }
      req.off('aborted', abort)
      req.off('error', abort)
      res.off('close', abort)
      routeSocket?.off('close', abort)
      execution.busy = false
    }
  }
}
// Shares the single worker execution slot with request scripts; never
// overlap native prepare/accept ticket sequences or start a second runner.
function createResponseScripts({ bridge, run, execution }) {
  return async function apply(
    req,
    res,
    authority,
    pathname,
    isLive,
    routeSocket,
    response,
    matchUrl = scriptMatchUrl(authority, req.url, pathname),
  ) {
    if (!bridge || execution.busy || !isLive() || res.destroyed) return null
    const metadata = !Object.hasOwn(response, 'body')
    const size = metadata ? null : Buffer.byteLength(response.body)
    if (!metadata && (!size || size > MAX_BODY)) return null
    execution.busy = true
    let ticket
    const controller = new AbortController()
    const { signal } = controller
    const abort = () => controller.abort()
    res.once('close', abort)
    routeSocket?.once('close', abort)
    const live = () =>
      !signal.aborted && !res.destroyed && !res.writableEnded && isLive()
    try {
      const prepared = await prepareForUrl(
        bridge,
        {
          op: 'prepare_response',
          status: response.status,
          scope: {
            host: authority.slice(0, -4),
            path: pathname,
            method: req.method,
            bodyLen: size,
          },
        },
        matchUrl,
        live,
      )
      if (prepared == null) return null
      ticket = prepared.ticket
      if (
        !live() ||
        !Number.isInteger(ticket) ||
        prepared.phase !== 'http-response' ||
        prepared.requiresBody !== !metadata ||
        (!metadata && size > prepared.maxBodyBytes) ||
        typeof prepared.source !== 'string' ||
        typeof prepared.scriptName !== 'string'
      )
        return null
      const input = {
        source: prepared.source,
        scriptName: prepared.scriptName,
        phase: 'http-response',
        timeoutMs: prepared.timeoutMs,
        request: {
          id: scriptRequestId(req),
          url: 'https://' + authority.slice(0, -4) + pathname,
          method: req.method,
          headers: {},
        },
        response: metadata
          ? { status: response.status, headers: {} }
          : {
              status: response.status,
              headers: {
                'Content-Type': response.contentType,
                'Content-Length': String(size),
              },
              body: response.body,
            },
        ...(prepared.argument == null ? {} : { argument: prepared.argument }),
      }
      const result = await run(input, { signal })
      const checked = checkedResult(
        result,
        prepared.maxBodyBytes,
        response.connection,
      )
      if (!live() || !checked || (metadata && checked.body !== null))
        return null
      const accepted = await acceptResult(bridge, ticket, checked)
      ticket = undefined
      return live() && accepted
        ? { body: checked.body, headers: checked.headers }
        : null
    } catch {
      return null
    } finally {
      if (ticket !== undefined) {
        try {
          await bridge.call({ op: 'cancel', ticket })
        } catch {}
      }
      res.off('close', abort)
      routeSocket?.off('close', abort)
      execution.busy = false
    }
  }
}
module.exports = {
  createRequestScripts,
  createResponseScripts,
  bodyLength,
  requestScriptEligible,
  scriptMatchUrl,
  prepareForUrl,
}
