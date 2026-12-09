'use strict'
const { test } = require('node:test')
const assert = require('node:assert/strict')
const http = require('node:http')
const { once } = require('node:events')
const { createRequestScripts } = require('./request-script.cjs')

async function exercise(t, options = {}) {
  const calls = []
  const bridge = {
    async call(message) {
      calls.push(message.op)
      if (message.op === 'prepare_matched')
        return options.denied
          ? null
          : {
              ticket: 1,
              source: '$done()',
              scriptName: 'example:request',
              requiresBody: true,
              maxBodyBytes: 1024,
              timeoutMs: 1000,
            }
      if (message.op === 'accept') {
        if (options.revoke) throw new Error('denied')
        return { body: message.body, headers: message.headers }
      }
      return {}
    },
  }
  const strip = (req, name) => {
    delete req.headers[name]
    for (let i = req.rawHeaders.length - 2; i >= 0; i -= 2)
      if (req.rawHeaders[i].toLowerCase() === name) req.rawHeaders.splice(i, 2)
  }
  const run = async (input) => {
    assert.equal(input.request.headers.Authorization, undefined)
    assert.equal(input.scriptName, 'example:request')
    assert.match(input.request.id, /^[a-f0-9-]{36}$/)
    assert.equal(input.request.url, 'https://api.example.test/demo')
    if (options.fail) return { ok: false, error: 'timeout' }
    return {
      ok: true,
      result: options.result ?? { body: input.request.body + '!' },
    }
  }
  const apply = createRequestScripts({ bridge, run, strip })
  const server = http.createServer(async (req, res) => {
    await apply(req, res, 'api.example.test:443', '/demo', () => true)
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    res.end(
      JSON.stringify({
        body: Buffer.concat(chunks).toString('base64'),
        length: req.headers['content-length'],
        custom: req.headers['x-custom-demo'],
      }),
    )
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const body = options.body || Buffer.from('hello 世界')
  const value = await new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: server.address().port,
        path: '/demo',
        method: 'POST',
        headers: {
          'Content-Type': options.type || 'text/plain; charset=utf-8',
          'Content-Length': String(body.length),
          Authorization: 'secret',
          'X-Custom-Demo': 'old',
          ...(options.headers || {}),
        },
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks))))
      },
    )
    req.on('error', reject)
    req.end(body)
  })
  return { calls, value, body }
}
test('preserves IncomingMessage and rewrites UTF-8 byte length after native accept', async (t) => {
  const { calls, value, body } = await exercise(t)
  assert.deepEqual(calls, ['prepare_matched', 'accept'])
  assert.equal(
    Buffer.from(value.body, 'base64').toString(),
    body.toString() + '!',
  )
  assert.equal(value.length, String(body.length + 1))
})
test('denial, timeout and revoked commit forward byte-identical original', async (t) => {
  for (const options of [{ denied: true }, { fail: true }, { revoke: true }]) {
    const { calls, value, body } = await exercise(t, options)
    assert.deepEqual(Buffer.from(value.body, 'base64'), body)
    assert.equal(value.length, String(body.length))
    assert.equal(calls.includes('cancel'), !options.denied)
  }
})
test('binary and invalid UTF-8 never enter bridge', async (t) => {
  for (const options of [
    { type: 'application/octet-stream' },
    { body: Buffer.from([255, 254]) },
  ]) {
    const { calls, value, body } = await exercise(t, options)
    assert.deepEqual(calls, [])
    assert.deepEqual(Buffer.from(value.body, 'base64'), body)
  }
})

test('regex candidates use existing NFA in declaration order and cancel unmatched selection', async () => {
  const { prepareForUrl, scriptMatchUrl } = require('./request-script.cjs')
  const calls = []
  const bridge = {
    async call(message) {
      calls.push(message)
      if (message.op === 'prepare_matched')
        return {
          ticket: 1,
          candidates: [
            '^https://api\\.example\\.test/demo\\?go=1$',
            '/demo\\?go=2$',
            null,
          ],
        }
      if (message.op === 'select_matched')
        return { ticket: 2, source: '$done()' }
      return {}
    },
  }
  const original = scriptMatchUrl('api.example.test:443', '/demo?go=2', '/demo')
  assert.equal(original, 'https://api.example.test/demo?go=2')
  assert.equal(
    scriptMatchUrl('api.example.test:443', 'https://other.test/demo', '/demo'),
    null,
  )
  assert.equal(
    (
      await prepareForUrl(
        bridge,
        { op: 'prepare_matched' },
        original,
        () => true,
      )
    ).ticket,
    2,
  )
  assert.equal(calls[1].index, 1)
  calls.length = 0
  await prepareForUrl(
    bridge,
    { op: 'prepare_matched' },
    'https://api.example.test/demo?skip=1',
    () => true,
  )
  assert.equal(calls[1].index, 2)
  const denied = {
    async call(message) {
      calls.push(message)
      return message.op === 'prepare_matched'
        ? { ticket: 3, candidates: ['^/never$'] }
        : {}
    },
  }
  calls.length = 0
  assert.equal(
    await prepareForUrl(
      denied,
      { op: 'prepare_matched' },
      original,
      () => true,
    ),
    null,
  )
  assert.deepEqual(
    calls.map((x) => x.op),
    ['prepare_matched', 'cancel'],
  )
  assert.equal(calls[1].ticket, 3)
})

test('request header-only patch preserves body; protected or nominated headers reject the whole result', async (t) => {
  const { value, body, calls } = await exercise(t, {
    result: { headers: { 'X-Custom-Demo': 'new' } },
  })
  assert.deepEqual(calls, ['prepare_matched', 'accept'])
  assert.deepEqual(Buffer.from(value.body, 'base64'), body)
  assert.equal(value.custom, 'new')
  for (const options of [
    { result: { body: 'bad', headers: { Host: 'other.test' } } },
    {
      result: { body: 'bad', headers: { 'X-Custom-Demo': 'new' } },
      headers: { Connection: 'x-custom-demo' },
    },
    {
      result: { body: 'bad', headers: { 'X-Custom-Demo': 'new' } },
      revoke: true,
    },
  ]) {
    const { value, body } = await exercise(t, options)
    assert.deepEqual(Buffer.from(value.body, 'base64'), body)
    assert.equal(value.custom, 'old')
  }
})

test('body-less GET HEAD OPTIONS DELETE header scripts never read or create body', async (t) => {
  const calls = []
  let mode = 'ok'
  const bridge = {
    async call(message) {
      calls.push(message)
      if (message.op === 'prepare_matched') {
        assert.equal(message.scope.bodyLen, null)
        return mode === 'denied'
          ? null
          : {
              ticket: 1,
              source: '$done()',
              scriptName: 'example:metadata',
              requiresBody: mode === 'wrong-scope',
              maxBodyBytes: 1024,
              timeoutMs: 1000,
            }
      }
      if (message.op === 'accept') {
        if (mode === 'revoked') throw Error('revoked')
        return { body: message.body, headers: message.headers }
      }
      return {}
    },
  }
  const apply = createRequestScripts({
    bridge,
    strip: (req, name) => {
      delete req.headers[name]
      for (let i = req.rawHeaders.length - 2; i >= 0; i -= 2)
        if (req.rawHeaders[i].toLowerCase() === name)
          req.rawHeaders.splice(i, 2)
    },
    run: async (input) => {
      assert.equal(Object.hasOwn(input.request, 'body'), false)
      assert.deepEqual(input.request.headers, {})
      assert.equal(input.request.url, 'https://api.example.test/demo')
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
  const server = http.createServer(async (req, res) => {
    const read = req.read
    req.read = () => {
      throw Error('metadata path read body')
    }
    await apply(req, res, 'api.example.test:443', '/demo', () => true)
    req.read = read
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    res.writeHead(200, {
      'Content-Length': 0,
      'X-Observed': req.headers['x-custom-demo'] || 'missing',
      'X-Body-Length': String(Buffer.concat(chunks).length),
    })
    res.end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const call = (method, headers = {}, body) =>
    new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: '127.0.0.1',
          port: server.address().port,
          path: '/demo?secret=x',
          method,
          headers: {
            'X-Custom-Demo': 'old',
            Authorization: 'hidden',
            ...headers,
          },
        },
        (res) => {
          res.resume()
          res.on('end', () => resolve(res.headers))
        },
      )
      req.on('error', reject)
      req.end(body)
    })
  for (const method of ['GET', 'HEAD', 'OPTIONS', 'DELETE']) {
    calls.length = 0
    const h = await call(method)
    assert.equal(h['x-observed'], 'new', method)
    assert.equal(h['x-body-length'], '0')
    assert.deepEqual(
      calls.map((m) => m.op),
      ['prepare_matched', 'accept'],
    )
  }
  for (mode of ['denied', 'revoked', 'timeout', 'wrong-scope', 'body']) {
    calls.length = 0
    const h = await call('GET')
    assert.equal(h['x-observed'], 'old', mode)
    if (mode === 'body' || mode === 'wrong-scope')
      assert.ok(!calls.some((m) => m.op === 'accept'))
  }
  mode = 'ok'
  calls.length = 0
  const h = await call('DELETE', { 'Content-Length': '3' }, 'abc')
  assert.equal(h['x-observed'], 'old')
  assert.equal(h['x-body-length'], '3')
  assert.equal(calls.length, 0)
})
