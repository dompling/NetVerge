'use strict'
const { test } = require('node:test')
const assert = require('node:assert/strict')
const http = require('node:http')
const zlib = require('node:zlib')
const { once } = require('node:events')
const { installBodyRewrite } = require('./body-rewrite.cjs')
const { createResponseScripts } = require('./request-script.cjs')

async function exercise(t, opts = {}) {
  const calls = [],
    sizes = []
  const bridge = {
    async call(message) {
      calls.push(message.op)
      if (message.op === 'prepare_response') {
        sizes.push(message.scope.bodyLen)
        return opts.denied || message.scope.bodyLen > 1024
          ? null
          : {
              ticket: 1,
              phase: 'http-response',
              scriptName: 'example:response',
              requiresBody: true,
              maxBodyBytes: 1024,
              timeoutMs: 1000,
              source: '$done()',
            }
      }
      if (message.op === 'accept') {
        if (opts.revoke) throw Error('revoked')
        return { body: message.body, headers: message.headers }
      }
      return {}
    },
  }
  const run = async (input) => {
    assert.equal(input.phase, 'http-response')
    assert.equal(input.scriptName, 'example:response')
    assert.match(input.request.id, /^[a-f0-9-]{36}$/)
    assert.equal(input.request.url, 'https://api.example.test/demo')
    assert.deepEqual(input.request.headers, {})
    assert.equal(input.response.status, 200)
    assert.equal(
      input.response.headers['Content-Length'],
      String(Buffer.byteLength(input.response.body)),
    )
    assert.equal(input.response.headers['Content-Encoding'], undefined)
    return opts.fail
      ? { ok: false, error: 'timeout' }
      : {
          ok: true,
          result: opts.result ?? {
            body: input.response.body + (opts.noop ? '' : '!'),
          },
        }
  }
  const execution = { busy: false }
  const apply = createResponseScripts({ bridge, run, execution })
  const original = opts.body || Buffer.from('hello 世界')
  const wire = opts.wire || (opts.compress ? opts.compress(original) : original)
  const server = http.createServer((req, res) => {
    installBodyRewrite(
      req,
      res,
      opts.rules || [],
      () => {},
      (response) =>
        apply(
          req,
          res,
          'api.example.test:443',
          '/demo',
          () => true,
          null,
          response,
        ),
    )
    res.writeHead(200, {
      'Content-Type': opts.type || 'text/plain; charset=utf-8',
      'Content-Length': wire.length,
      ETag: '"old"',
      'X-Custom-Demo': 'old',
      ...(opts.encoding ? { 'Content-Encoding': opts.encoding } : {}),
      ...opts.headers,
    })
    res.write(wire.subarray(0, 2))
    res.end(wire.subarray(2))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const observed = await new Promise((resolve, reject) => {
    const req = http.get(
      {
        host: '127.0.0.1',
        port: server.address().port,
        path: '/demo?secret=x',
        headers: opts.requestHeaders,
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () =>
          resolve({ headers: res.headers, body: Buffer.concat(chunks) }),
        )
        res.on('error', reject)
      },
    )
    req.on('error', reject)
  })
  return { calls, sizes, observed, original, wire }
}
test('response script mutates once and clears stale ETag after native accept', async (t) => {
  const { calls, observed, original } = await exercise(t)
  assert.deepEqual(calls, ['prepare_response', 'accept'])
  assert.equal(observed.body.toString(), original.toString() + '!')
  assert.equal(observed.headers['content-length'], String(original.length + 1))
  assert.equal(observed.headers.etag, undefined)
})
test('response denial, timeout, revoked commit and binary preserve original bytes', async (t) => {
  for (const opts of [
    { denied: true },
    { fail: true },
    { revoke: true },
    { type: 'application/octet-stream' },
    { body: Buffer.from([255, 254]) },
  ]) {
    const { observed, original } = await exercise(t, opts)
    assert.deepEqual(observed.body, original)
    assert.equal(observed.headers.etag, '"old"')
    assert.equal(observed.headers['content-length'], String(original.length))
  }
})
test('existing literal rewrite runs after script', async (t) => {
  const { observed } = await exercise(t, {
    rules: [{ search: '!', value: '?' }],
  })
  assert.equal(observed.body.toString(), 'hello 世界?')
})

const encodings = [
  ['gzip', zlib.gzipSync],
  ['x-gzip', zlib.gzipSync],
  ['deflate', zlib.deflateSync],
  ['deflate', zlib.deflateRawSync],
  ['br', zlib.brotliCompressSync],
]
if (typeof zlib.zstdCompressSync === 'function')
  encodings.push(['zstd', zlib.zstdCompressSync])

test('supported compressed responses use decoded bytes and produce identity output', async (t) => {
  for (const [encoding, compress] of encodings) {
    const { calls, sizes, observed, original } = await exercise(t, {
      encoding,
      compress,
    })
    assert.deepEqual(calls, ['prepare_response', 'accept'], encoding)
    assert.deepEqual(sizes, [original.length], encoding)
    assert.equal(observed.body.toString(), original.toString() + '!', encoding)
    assert.equal(
      observed.headers['content-length'],
      String(original.length + 1),
    )
    assert.equal(observed.headers['content-encoding'], undefined)
    assert.equal(observed.headers.etag, undefined)
  }
})
test('compressed no-op, denial, timeout and revoked commit preserve exact encoded bytes and headers', async (t) => {
  for (const [encoding, compress] of encodings) {
    for (const options of [
      { noop: true },
      { denied: true },
      { fail: true },
      { revoke: true },
    ]) {
      const { observed, wire } = await exercise(t, {
        encoding,
        compress,
        ...options,
      })
      assert.deepEqual(observed.body, wire, encoding)
      assert.equal(observed.headers['content-encoding'], encoding)
      assert.equal(observed.headers['content-length'], String(wire.length))
      assert.equal(observed.headers.etag, '"old"')
    }
  }
})
test('invalid, stacked and oversized compressed bodies never reach the guest', async (t) => {
  for (const options of [
    { encoding: 'gzip', wire: Buffer.from('corrupt gzip') },
    { encoding: 'gzip, br', compress: zlib.gzipSync },
    {
      encoding: 'gzip',
      compress: zlib.gzipSync,
      body: Buffer.alloc(262145, 120),
    },
    {
      encoding: 'gzip',
      compress: zlib.gzipSync,
      body: Buffer.from([255, 254]),
    },
    {
      encoding: 'gzip',
      compress: zlib.gzipSync,
      headers: { Digest: 'sha-256=fixture' },
    },
    {
      encoding: 'gzip',
      compress: zlib.gzipSync,
      requestHeaders: { 'Accept-Encoding': 'gzip, identity;q=0' },
    },
    {
      encoding: 'gzip',
      compress: zlib.gzipSync,
      requestHeaders: { 'Accept-Encoding': 'gzip, *;q=0' },
    },
  ]) {
    const { calls, observed, wire } = await exercise(t, options)
    assert.deepEqual(calls, [])
    assert.deepEqual(observed.body, wire)
    assert.equal(observed.headers['content-encoding'], options.encoding)
    assert.equal(observed.headers.etag, '"old"')
  }
  // Module max-size is checked against the decoded size, not wire size.
  const { calls, sizes, observed, wire } = await exercise(t, {
    encoding: 'gzip',
    compress: zlib.gzipSync,
    body: Buffer.alloc(1025, 120),
  })
  assert.deepEqual(calls, ['prepare_response'])
  assert.deepEqual(sizes, [1025])
  assert.deepEqual(observed.body, wire)
})

test('response header-only patch keeps gzip bytes and validators; invalid patch is atomic', async (t) => {
  const base = { encoding: 'gzip', compress: zlib.gzipSync }
  const { observed, wire } = await exercise(t, {
    ...base,
    result: { headers: { 'X-Custom-Demo': 'new' } },
  })
  assert.deepEqual(observed.body, wire)
  assert.equal(observed.headers['content-encoding'], 'gzip')
  assert.equal(observed.headers.etag, '"old"')
  assert.equal(observed.headers['x-custom-demo'], 'new')
  for (const options of [
    { result: { body: 'bad', headers: { 'Set-Cookie': 'bad' } } },
    {
      result: { body: 'bad', headers: { 'X-Custom-Demo': 'new' } },
      headers: { Connection: 'x-custom-demo' },
    },
    {
      result: { body: 'bad', headers: { 'X-Custom-Demo': 'new' } },
      revoke: true,
    },
  ]) {
    const { observed, wire } = await exercise(t, { ...base, ...options })
    assert.deepEqual(observed.body, wire)
    assert.equal(observed.headers['x-custom-demo'], 'old')
    assert.equal(observed.headers.etag, '"old"')
  }
})

test('HEAD and empty status metadata scripts preserve framing and never expose or create body', async (t) => {
  const calls = []
  let mode = 'ok'
  const bridge = {
    async call(message) {
      calls.push(message)
      if (message.op === 'prepare_response') {
        assert.equal(message.scope.bodyLen, null)
        return mode === 'denied'
          ? null
          : {
              ticket: 1,
              phase: 'http-response',
              scriptName: 'example:metadata',
              requiresBody: mode === 'wrong-scope',
              maxBodyBytes: 1024,
              timeoutMs: 1000,
              source: '$done()',
            }
      }
      if (message.op === 'accept') {
        if (mode === 'revoked') throw Error('revoked')
        return { body: message.body, headers: message.headers }
      }
      return {}
    },
  }
  const apply = createResponseScripts({
    bridge,
    execution: { busy: false },
    run: async (input) => {
      assert.ok(!Object.hasOwn(input.response, 'body'))
      assert.deepEqual(input.response.headers, {})
      assert.deepEqual(input.request.headers, {})
      if (mode === 'timeout') return { ok: false, error: 'timeout' }
      return {
        ok: true,
        result: {
          headers: { 'X-Custom-Demo': 'new' },
          ...(mode === 'body' ? { body: 'bad' } : {}),
        },
      }
    },
  })
  let status = 200,
    extra = {}
  const server = http.createServer((req, res) => {
    installBodyRewrite(
      req,
      res,
      [{ search: 'x', value: 'y' }],
      () => {
        throw Error('literal rule on empty response')
      },
      (response) =>
        apply(
          req,
          res,
          'api.example.test:443',
          '/demo',
          () => true,
          null,
          response,
        ),
    )
    const length = req.method === 'HEAD' || status === 304 ? 17 : 0
    res.writeHead(status, {
      'Content-Length': String(length),
      ETag: '"old"',
      'X-Custom-Demo': 'old',
      ...extra,
    })
    res.end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const call = (method) =>
    new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: '127.0.0.1',
          port: server.address().port,
          path: '/demo',
          method,
        },
        (res) => {
          const chunks = []
          res.on('data', (c) => chunks.push(c))
          res.on('end', () =>
            resolve({
              status: res.statusCode,
              headers: res.headers,
              body: Buffer.concat(chunks),
            }),
          )
          res.on('error', reject)
        },
      )
      req.on('error', reject)
      req.end()
    })
  for (const [method, code] of [
    ['HEAD', 200],
    ['GET', 204],
    ['GET', 205],
    ['GET', 304],
  ]) {
    status = code
    calls.length = 0
    const observed = await call(method)
    assert.equal(observed.status, code)
    assert.equal(observed.body.length, 0)
    assert.equal(observed.headers['x-custom-demo'], 'new')
    assert.equal(observed.headers.etag, '"old"')
    assert.equal(
      observed.headers['content-length'],
      method === 'HEAD' || code === 304 ? '17' : '0',
    )
    assert.deepEqual(
      calls.map((m) => m.op),
      ['prepare_response', 'accept'],
    )
  }
  status = 204
  for (mode of ['denied', 'revoked', 'timeout', 'wrong-scope', 'body']) {
    calls.length = 0
    const observed = await call('GET')
    assert.equal(observed.headers['x-custom-demo'], 'old', mode)
    assert.equal(observed.body.length, 0)
    if (mode === 'body' || mode === 'wrong-scope')
      assert.ok(!calls.some((m) => m.op === 'accept'))
  }
  mode = 'ok'
  extra = { Signature: 'fixture' }
  calls.length = 0
  assert.equal((await call('GET')).headers['x-custom-demo'], 'old')
  assert.equal(calls.length, 0)
})
