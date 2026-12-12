'use strict'

const zlib = require('node:zlib')

const MAX_BODY_BYTES = 262144

const TEXT_TYPES =
  /^(?:text\/[a-z0-9][a-z0-9!#$&^_.+\-]*|application\/(?:json|javascript|ecmascript|xml|xhtml\+xml|x-www-form-urlencoded|graphql|ld\+json|problem\+json|vnd\.[^;]+\+(?:json|xml)))(?:$|;|\s)/i
const STREAM_TYPES =
  /^(?:text\/event-stream|multipart\/x-mixed-replace|application\/grpc)(?:$|;|\s)/i

function readHeader(headers, target) {
  if (Array.isArray(headers)) {
    for (let i = headers.length - 2; i >= 0; i -= 2) {
      if (String(headers[i]).toLowerCase() === target) return headers[i + 1]
    }
    return undefined
  }
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === target) return v
    }
  }
  return undefined
}

function getHeader(res, explicit, name) {
  const fromExplicit = readHeader(explicit, name)
  if (fromExplicit !== undefined)
    return Array.isArray(fromExplicit)
      ? fromExplicit.join(', ')
      : String(fromExplicit)
  const fromRes = res.getHeader(name)
  return fromRes === undefined
    ? ''
    : Array.isArray(fromRes)
      ? fromRes.join(', ')
      : String(fromRes)
}

function parseCharset(contentType) {
  const match = /;\s*charset\s*=\s*"?([^";\s]+)"?/i.exec(contentType)
  if (!match) return 'utf-8'
  const raw = match[1].toLowerCase()
  if (
    raw === 'utf-8' ||
    raw === 'utf8' ||
    raw === 'us-ascii' ||
    raw === 'ascii'
  )
    return 'utf-8'
  if (raw === 'iso-8859-1' || raw === 'latin1') return 'latin1'
  return null
}

function supportedEncoding(encoding) {
  const normalized = encoding.trim().toLowerCase()
  if (
    !normalized ||
    normalized === 'identity' ||
    normalized === 'gzip' ||
    normalized === 'x-gzip' ||
    normalized === 'deflate' ||
    normalized === 'br'
  )
    return normalized || 'identity'
  if (normalized === 'zstd' && typeof zlib.zstdDecompressSync === 'function')
    return 'zstd'
  return null
}

// Mutation uses the existing identity output path. Do not introduce an
// unencoded response to a client that explicitly forbids identity.
function permitsIdentity(req) {
  const value = req.headers?.['accept-encoding']
  if (value == null) return true
  const entries = String(value)
    .split(',')
    .map((item) => item.trim().split(';'))
  let identity, wildcard
  for (const [name, ...params] of entries) {
    const token = name.trim().toLowerCase()
    if (token !== 'identity' && token !== '*') continue
    let quality = 1
    if (params.length) {
      const match =
        params.length === 1 &&
        /^\s*q\s*=\s*(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)\s*$/i.exec(params[0])
      if (!match) return false
      quality = Number(match[1])
    }
    if (token === 'identity') identity = Math.min(identity ?? 1, quality)
    else wildcard = Math.min(wildcard ?? 1, quality)
  }
  return (identity ?? wildcard ?? 1) > 0
}

function decompressBody(buffer, encoding) {
  if (!buffer.length || encoding === 'identity') return buffer
  const opts = { maxOutputLength: MAX_BODY_BYTES + 1 }
  if (encoding === 'gzip' || encoding === 'x-gzip')
    return zlib.gunzipSync(buffer, opts)
  if (encoding === 'br') return zlib.brotliDecompressSync(buffer, opts)
  if (encoding === 'zstd') return zlib.zstdDecompressSync(buffer, opts)
  try {
    return zlib.inflateSync(buffer, opts)
  } catch {
    return zlib.inflateRawSync(buffer, opts)
  }
}

function decodeText(buffer, charset) {
  if (charset === 'latin1') return buffer.toString('latin1')
  return new TextDecoder('utf-8', { fatal: true }).decode(buffer)
}

// Apply a validated script patch to the held response headers, preserving
// unrelated fields, including duplicate Set-Cookie values.
function patchHeaders(res, explicit, patch) {
  if (!patch?.length) return explicit
  const names = new Set(patch.map(([name]) => name))
  for (const name of names) res.removeHeader(name)
  if (Array.isArray(explicit)) {
    const out = []
    for (let i = 0; i + 1 < explicit.length; i += 2) {
      if (!names.has(String(explicit[i]).toLowerCase()))
        out.push(explicit[i], explicit[i + 1])
    }
    for (const [name, value] of patch) out.push(name, value)
    return out
  }
  const out = { ...explicit }
  for (const key of Object.keys(out))
    if (names.has(key.toLowerCase())) delete out[key]
  for (const [name, value] of patch) out[name] = value
  return out
}

function rewriteHeadersForBody(res, explicit, byteLength, charsetChanged) {
  const drop = new Set([
    'content-encoding',
    'transfer-encoding',
    'content-length',
    'etag',
    'content-md5',
  ])
  for (const name of res.getHeaderNames()) {
    if (drop.has(name.toLowerCase())) res.removeHeader(name)
  }
  const normalizeCt = (value) =>
    charsetChanged
      ? String(value).replace(
          /;\s*charset\s*=\s*"?[^";\s]+"?/i,
          '; charset=utf-8',
        )
      : value
  if (Array.isArray(explicit)) {
    const pairs = []
    for (let i = 0; i + 1 < explicit.length; i += 2) {
      const lower = String(explicit[i]).toLowerCase()
      if (drop.has(lower)) continue
      pairs.push(
        explicit[i],
        lower === 'content-type'
          ? normalizeCt(explicit[i + 1])
          : explicit[i + 1],
      )
    }
    pairs.push('content-length', String(byteLength))
    return pairs
  }
  const updated = {
    ...(explicit && typeof explicit === 'object' ? explicit : {}),
  }
  for (const key of Object.keys(updated)) {
    const lower = key.toLowerCase()
    if (drop.has(lower)) delete updated[key]
    else if (lower === 'content-type') updated[key] = normalizeCt(updated[key])
  }
  updated['content-length'] = String(byteLength)
  return updated
}

function validateBodyRule(rule, validHost, allowWholeMatch = false) {
  if (
    !rule ||
    typeof rule !== 'object' ||
    Array.isArray(rule) ||
    typeof rule.enabled !== 'boolean' ||
    typeof rule.host !== 'string' ||
    typeof rule.path !== 'string' ||
    typeof rule.search !== 'string' ||
    typeof rule.value !== 'string'
  )
    throw new Error()
  const keys = Object.keys(rule).sort().join(',')
  if (
    keys !== 'enabled,host,path,search,value' &&
    !(
      allowWholeMatch &&
      keys === 'enabled,host,match_whole,path,search,value' &&
      rule.match_whole === true
    )
  )
    throw new Error()
  if (!rule.enabled) return null
  if (
    !validHost(rule.host) ||
    !/^\/[^?#\s]*$/.test(rule.path) ||
    !rule.search.length ||
    Buffer.byteLength(rule.search, 'utf8') > 1024 ||
    Buffer.byteLength(rule.value, 'utf8') > 4096
  )
    throw new Error()
  return rule
}

// Metadata-only lane: status/method guarantee no payload. Do not interpret
// representation length on HEAD/304 as bytes to buffer or decode.
function emptyResponseEligible(req, res, explicit, status) {
  if (
    !['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].includes(
      req.method,
    )
  )
    return false
  if (
    !(
      status === 204 ||
      status === 205 ||
      status === 304 ||
      (req.method === 'HEAD' &&
        status >= 200 &&
        status <= 299 &&
        status !== 206)
    )
  )
    return false
  if (
    [
      'transfer-encoding',
      'trailer',
      'content-range',
      'content-md5',
      'digest',
      'content-digest',
      'repr-digest',
      'signature',
      'signature-input',
    ].some(
      (name) => readHeader(explicit, name) !== undefined || res.hasHeader(name),
    )
  )
    return false
  const length = getHeader(res, explicit, 'content-length').trim()
  if (status === 204 || status === 205) return length === '' || length === '0'
  return length === '' || /^(?:0|[1-9]\d*)$/.test(length)
}

function installBodyRewrite(req, res, matched, onHit, script = null) {
  if ((!matched.length && !script) || (req.method === 'HEAD' && !script)) return
  const rawWriteHead = res.writeHead
  const rawFlushHeaders = res.flushHeaders
  const rawWrite = res.write
  const rawEnd = res.end
  let buffering = false
  let passthrough = false
  let savedStatus = 200
  let savedReason
  let savedExplicit
  let encoding = 'identity'
  let charset = 'utf-8'
  let total = 0
  const chunks = []
  let scriptEligible = false
  let metadataEligible = false
  let ending = false
  let bufferTimer
  res.once('close', () => {
    clearTimeout(bufferTimer)
    chunks.length = 0
  })

  function finishEnd(buf, cb) {
    return typeof cb === 'function'
      ? rawEnd.call(res, buf, cb)
      : rawEnd.call(res, buf)
  }

  function flushHead(explicitFields) {
    return typeof savedReason === 'string'
      ? rawWriteHead.call(res, savedStatus, savedReason, explicitFields)
      : explicitFields !== undefined
        ? rawWriteHead.call(res, savedStatus, explicitFields)
        : rawWriteHead.call(res, savedStatus)
  }

  function abandonToStream() {
    buffering = false
    passthrough = true
    clearTimeout(bufferTimer)
    flushHead(savedExplicit)
    for (const part of chunks.splice(0)) rawWrite.call(res, part)
  }

  res.writeHead = function (status, reason, fields) {
    if (passthrough || buffering) return rawWriteHead.apply(this, arguments)
    const code = Number(status) || 200
    const explicit = typeof reason === 'string' ? fields : (reason ?? fields)
    const ct = getHeader(this, explicit, 'content-type')
    const ce = supportedEncoding(getHeader(this, explicit, 'content-encoding'))
    const clRaw = getHeader(this, explicit, 'content-length').trim()
    const cl = clRaw ? Number(clRaw) : NaN
    const parsedCharset = parseCharset(ct)
    metadataEligible =
      Boolean(script) && emptyResponseEligible(req, this, explicit, code)
    // Fixed-length unsigned UTF-8 JSON/plain text 2xx, using the same
    // bounded single-encoding decoder as the existing literal rewrites.
    // Stacked/unknown encodings and identity-forbidden clients bypass scripts.
    scriptEligible =
      Boolean(script) &&
      req.method !== 'HEAD' &&
      code >= 200 &&
      code <= 299 &&
      ![204, 205, 206].includes(code) &&
      Boolean(ce) &&
      permitsIdentity(req) &&
      /^(?:application\/(?:json|[a-z0-9.+-]+\+json)|text\/plain)(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i.test(
        ct,
      ) &&
      /^[1-9]\d{0,5}$/.test(clRaw) &&
      cl <= MAX_BODY_BYTES &&
      ![
        'transfer-encoding',
        'trailer',
        'content-range',
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
        'signature',
        'signature-input',
      ].some((name) => getHeader(this, explicit, name))
    if (
      !metadataEligible &&
      ((!matched.length && !scriptEligible) ||
        req.method === 'HEAD' ||
        (code >= 100 && code < 200) ||
        code === 204 ||
        code === 205 ||
        code === 206 ||
        code === 304 ||
        STREAM_TYPES.test(ct) ||
        (ct && !TEXT_TYPES.test(ct)) ||
        !ce ||
        !parsedCharset ||
        (Number.isFinite(cl) && cl > MAX_BODY_BYTES))
    ) {
      passthrough = true
      return rawWriteHead.apply(this, arguments)
    }
    buffering = true
    savedStatus = code
    savedReason = typeof reason === 'string' ? reason : undefined
    savedExplicit = explicit
    encoding = ce
    charset = parsedCharset
    // Bound extra latency for script-only buffering. Existing body rules
    // retain their established timeout/stream behavior.
    if (metadataEligible || (scriptEligible && !matched.length))
      bufferTimer = setTimeout(() => {
        if (buffering && !this.destroyed) abandonToStream()
      }, 2000)
    return this
  }

  if (typeof rawFlushHeaders === 'function') {
    res.flushHeaders = function () {
      if (!buffering) return rawFlushHeaders.apply(this, arguments)
    }
  }

  res.write = function (chunk, enc, cb) {
    if (ending) return false
    if (!buffering) return rawWrite.apply(this, arguments)
    if (chunk == null) return true
    const buf = Buffer.isBuffer(chunk)
      ? chunk
      : Buffer.from(chunk, typeof enc === 'string' ? enc : 'utf8')
    if (
      (metadataEligible && buf.length) ||
      total + buf.length > MAX_BODY_BYTES
    ) {
      abandonToStream()
      return typeof enc === 'function'
        ? rawWrite.call(this, buf, enc)
        : rawWrite.call(this, buf, cb)
    }
    chunks.push(buf)
    total += buf.length
    if (typeof enc === 'function') enc()
    else if (typeof cb === 'function') cb()
    return true
  }

  res.end = function (chunk, enc, cb) {
    if (ending) return this
    if (typeof chunk === 'function') {
      cb = chunk
      chunk = null
      enc = undefined
    } else if (typeof enc === 'function') {
      cb = enc
      enc = undefined
    }
    if (!buffering) {
      if (passthrough) return rawEnd.apply(this, arguments)
      // Implicit 200 head when res.end() was called without res.writeHead().
      this.writeHead(this.statusCode || 200)
      if (!buffering) return rawEnd.apply(this, arguments)
    }
    if (chunk != null) {
      const buf = Buffer.isBuffer(chunk)
        ? chunk
        : Buffer.from(chunk, typeof enc === 'string' ? enc : 'utf8')
      if (
        (metadataEligible && buf.length) ||
        total + buf.length > MAX_BODY_BYTES
      ) {
        abandonToStream()
        return rawEnd.call(this, buf, cb)
      }
      chunks.push(buf)
      total += buf.length
    }
    buffering = false
    clearTimeout(bufferTimer)
    const rawBody = Buffer.concat(chunks.splice(0), total)
    if (metadataEligible) {
      // No payload is presented to the guest, nor can a guest create one.
      // Do not run literal body rules or normalize representation headers.
      ending = true
      const finishMetadata = (result) => {
        if (this.destroyed || this.writableEnded) return this
        if (!this.headersSent) {
          const patch = result?.body == null ? result?.headers : undefined
          flushHead(patchHeaders(this, savedExplicit, patch))
        }
        return typeof cb === 'function'
          ? rawEnd.call(this, cb)
          : rawEnd.call(this)
      }
      if (this.headersSent) return finishMetadata(null)
      Promise.resolve()
        .then(() =>
          script({
            status: savedStatus,
            connection: getHeader(this, savedExplicit, 'connection'),
          }),
        )
        .then(finishMetadata, () => finishMetadata(null))
        .catch(() => this.destroy())
      return this
    }
    let originalText, decodedBody
    try {
      const decompressed = decompressBody(rawBody, encoding)
      if (decompressed.length > MAX_BODY_BYTES)
        throw new Error('Body exceeds decoded limit')
      originalText = decodeText(decompressed, charset)
      decodedBody = decompressed
    } catch {
      flushHead(savedExplicit)
      return finishEnd(rawBody, cb)
    }
    const finish = (scriptResult) => {
      if (this.destroyed || this.writableEnded) return this
      const scriptText =
        typeof scriptResult === 'string' ? scriptResult : scriptResult?.body
      const patch = scriptResult?.headers
      let text = typeof scriptText === 'string' ? scriptText : originalText
      let hit = false
      const scriptHit =
        typeof scriptText === 'string' && scriptText !== originalText
      for (const { search, value, match_whole: matchWhole } of matched) {
        if (matchWhole) {
          if (text === search) {
            text = value
            hit = true
          }
          continue
        }
        let index = text.indexOf(search)
        if (index === -1) continue
        const growth = Buffer.byteLength(value) - Buffer.byteLength(search)
        let size = Buffer.byteLength(text)
        if (growth > 0) {
          while (index !== -1 && size <= MAX_BODY_BYTES) {
            size += growth
            index = text.indexOf(search, index + search.length)
          }
          if (size > MAX_BODY_BYTES) {
            flushHead(savedExplicit)
            return finishEnd(rawBody, cb)
          }
        }
        // The editor stores literal text, including dollar signs.
        text = text.replaceAll(search, () => value)
        hit = true
      }
      if (Buffer.byteLength(text) > MAX_BODY_BYTES) {
        flushHead(savedExplicit)
        return finishEnd(rawBody, cb)
      }
      if (!hit && !scriptHit) {
        flushHead(patchHeaders(this, savedExplicit, patch))
        return finishEnd(rawBody, cb)
      }
      const out = Buffer.from(text, 'utf8')
      const updated = rewriteHeadersForBody(
        this,
        savedExplicit,
        out.length,
        charset !== 'utf-8',
      )
      if (hit) onHit()
      flushHead(patchHeaders(this, updated, patch))
      return finishEnd(out, cb)
    }
    if (
      scriptEligible &&
      rawBody.length ===
        Number(getHeader(this, savedExplicit, 'content-length')) &&
      Buffer.from(originalText, 'utf8').equals(decodedBody)
    ) {
      ending = true
      // The same bounded buffer powers both scripts and existing rewrites.
      // Apply the script first, then existing module/local literal rules.
      Promise.resolve()
        .then(() =>
          script({
            status: savedStatus,
            body: originalText,
            contentType: getHeader(this, savedExplicit, 'content-type'),
            connection: getHeader(this, savedExplicit, 'connection'),
          }),
        )
        .then(finish, () => finish(null))
        .catch(() => this.destroy())
      return this
    }
    return finish(null)
  }
}

// Inspector-only, one-shot capture. Observe final response bytes without
// delaying writes, changing framing, buffering streams or decompressing data.
function createResponsePreview(isSensitiveKey) {
  const limit = 2048
  let capture
  function cancel() {
    if (!capture) return
    clearTimeout(capture.timer)
    capture.chunks.length = 0
    capture = undefined
  }
  function arm() {
    cancel()
    const token = { claimed: false, chunks: [], size: 0 }
    capture = token
    token.timer = setTimeout(() => {
      if (capture === token) cancel()
    }, 30000)
    token.timer.unref()
  }
  function attach(req, res, entry) {
    const token = capture
    if (!token || token.claimed) return
    token.claimed = true
    const current = () => capture === token
    let eligible
    const check = (status, explicit) => {
      const ct = getHeader(res, explicit, 'content-type')
      const ce = getHeader(res, explicit, 'content-encoding')
        .trim()
        .toLowerCase()
      const len = getHeader(res, explicit, 'content-length').trim()
      eligible =
        req.method !== 'HEAD' &&
        status >= 200 &&
        ![204, 205, 206, 304].includes(status) &&
        /^application\/(?:json|[a-z0-9!#$&^_.+-]+\+json)(?:\s*;|$)/i.test(ct) &&
        parseCharset(ct) === 'utf-8' &&
        (!ce || ce === 'identity') &&
        (!len || (/^\d+$/.test(len) && Number(len) <= limit))
      if (!eligible) {
        token.chunks.length = 0
        token.size = 0
      }
    }
    const observe = (chunk, enc) => {
      if (!current() || chunk == null || typeof chunk === 'function') return
      try {
        if (eligible === undefined) check(res.statusCode, undefined)
        if (!eligible) return
        const encoding = typeof enc === 'string' ? enc : 'utf8'
        const size =
          typeof chunk === 'string'
            ? Buffer.byteLength(chunk, encoding)
            : chunk.byteLength
        if (!Number.isSafeInteger(size) || token.size + size > limit) {
          cancel()
          return
        }
        const bytes = Buffer.from(chunk, encoding)
        if (token.size + bytes.length > limit) {
          cancel()
          return
        }
        token.chunks.push(bytes)
        token.size += bytes.length
      } catch {
        if (current()) cancel()
      }
    }
    const rawHead = res.writeHead,
      rawWrite = res.write,
      rawEnd = res.end
    res.writeHead = function (status, reason, fields) {
      if (current()) {
        try {
          check(
            Number(status),
            typeof reason === 'string' ? fields : (reason ?? fields),
          )
        } catch {
          cancel()
        }
      }
      return rawHead.apply(this, arguments)
    }
    res.write = function (chunk, enc) {
      observe(chunk, enc)
      return rawWrite.apply(this, arguments)
    }
    res.end = function (chunk, enc) {
      observe(chunk, enc)
      return rawEnd.apply(this, arguments)
    }
    res.once('finish', () => {
      if (!current()) return
      try {
        if (eligible && token.size) {
          const value = JSON.parse(
            decodeText(Buffer.concat(token.chunks, token.size), 'utf-8'),
          )
          if (value && typeof value === 'object') {
            const preview = JSON.stringify(value, (key, v) =>
              key && isSensitiveKey(key.replace(/([a-z0-9])([A-Z])/g, '$1-$2'))
                ? '[redacted]'
                : v,
            )
            if (Buffer.byteLength(preview) <= limit)
              entry.responsePreview = preview
          }
        }
      } catch {
        /* invalid JSON or UTF-8: omit the preview */
      } finally {
        cancel()
      }
    })
    res.once('close', () => {
      if (current()) cancel()
    })
  }
  return { arm, cancel, attach }
}

module.exports = { installBodyRewrite, validateBodyRule, createResponsePreview }
