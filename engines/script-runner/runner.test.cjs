'use strict'
const { test } = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
// CI only: exercise the actual extracted artifact with the same assertions.
const runnerDir = process.env.NETVERGE_TEST_RUNNER_DIR || __dirname
const { runScript } = require(path.join(path.resolve(runnerDir), 'runner.cjs'))

function fixture(source, overrides = {}) {
  return {
    source,
    phase: 'http-response',
    timeoutMs: 1000,
    argument: 'approved',
    request: {
      method: 'GET',
      url: 'https://api.example.test/demo',
      headers: { 'X-Custom-Input': 'yes' },
    },
    response: {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
      body: '{"ok":false}',
    },
    ...overrides,
  }
}

test('unchanged and phase-specific response body mutations', async () => {
  assert.deepEqual(await runScript(fixture('$done()')), {
    ok: true,
    result: {},
  })
  assert.deepEqual(
    await runScript(
      fixture(
        'const value = JSON.parse($response.body); value.ok = $argument === "approved" && $request.method === "GET"; $done({body: JSON.stringify(value)});',
      ),
    ),
    { ok: true, result: { body: '{"ok":true}' } },
  )
  const request = {
    method: 'POST',
    url: 'https://api.example.test/demo',
    headers: {},
    body: 'old',
  }
  const input = {
    source: '$done({body: $request.body + "!"})',
    phase: 'http-request',
    timeoutMs: 1000,
    request,
  }
  assert.deepEqual(await runScript(input), {
    ok: true,
    result: { body: 'old!' },
  })
})

test('guest globals are immutable snapshots, no host bindings or cross-call state', async () => {
  assert.deepEqual(
    await runScript(
      fixture(
        '"use strict"; if ([typeof process, typeof require, typeof fetch, typeof WebSocket, typeof $httpClient, typeof $persistentStore, typeof setTimeout].some(x => x !== "undefined")) throw 1; try {$request.headers["X-Custom-Input"] = "bad"} catch {} if ($request.headers["X-Custom-Input"] !== "yes") throw 1; globalThis.marker = 1; console.log($response.body); $done();',
      ),
    ),
    { ok: true, result: {} },
  )
  assert.deepEqual(
    await runScript(
      fixture('if (typeof marker !== "undefined") throw 1; $done()'),
    ),
    { ok: true, result: {} },
  )
})

test('completion is synchronous, exactly once, and cannot change after $done', async () => {
  for (const source of [
    '0',
    '$done(); $done();',
    '$done({url:"https://other.test/"})',
    '$done({body:"ok", status:undefined})',
    '$done({body:123})',
    '$done({get body(){return "bad"}})',
    '$done(null)',
    'Object.prototype.toJSON = () => ({body:"forged"});',
  ]) {
    assert.deepEqual(
      await runScript(fixture(source)),
      { ok: false, error: 'invalid-completion' },
      source,
    )
  }
  assert.deepEqual(
    await runScript(
      fixture('const r={body:"first"}; $done(r); r.body="second"'),
    ),
    { ok: true, result: { body: 'first' } },
  )
  assert.equal(
    (await runScript(fixture('$done(); throw new Error("private body")')))
      .error,
    'script-error',
  )
  assert.equal(
    (await runScript(fixture('Promise.resolve().then(() => $done())'))).error,
    'async-unsupported',
  )
})

test('reject invalid input and oversize body/source; body-less scripts cannot create bodies', async () => {
  assert.equal(
    (await runScript(fixture('$done()', { timeoutMs: 5001 }))).error,
    'invalid-input',
  )
  assert.equal(
    (await runScript(fixture('x'.repeat(65537)))).error,
    'invalid-input',
  )
  assert.equal(
    (await runScript(fixture('$done({body:"é".repeat(200000)})'))).error,
    'invalid-completion',
  )
  const response = { status: 200, headers: {} }
  assert.equal(
    (await runScript(fixture('$done({body:"new"})', { response }))).error,
    'invalid-completion',
  )
})

test('infinite loop times out; failure discards even a prior completion; next invocation survives', async () => {
  const begin = Date.now()
  assert.deepEqual(
    await runScript(
      fixture('$done({body:"partial"}); while(true){}', { timeoutMs: 100 }),
    ),
    { ok: false, error: 'timeout' },
  )
  assert.ok(Date.now() - begin < 5000)
  assert.deepEqual(await runScript(fixture('$done()')), {
    ok: true,
    result: {},
  })
})

test('memory pressure fails closed without disabling the next process', async () => {
  const response = await runScript(
    fixture('const a=[]; while(true) a.push(new Array(100000).fill(1));'),
  )
  assert.equal(response.ok, false)
  assert.ok(
    ['script-error', 'timeout', 'runner-failure'].includes(response.error),
  )
  assert.deepEqual(await runScript(fixture('$done()')), {
    ok: true,
    result: {},
  })
})

test('limit concurrent invocations to four', async () => {
  const jobs = Array.from({ length: 4 }, () =>
    runScript(fixture('$done()', { timeoutMs: 5000 })),
  )
  assert.deepEqual(await runScript(fixture('$done()')), {
    ok: false,
    error: 'busy',
  })
  for (const job of await Promise.all(jobs))
    assert.deepEqual(job, { ok: true, result: {} })
})

test('cancellation terminates contained execution and releases concurrency', async () => {
  const controller = new AbortController()
  const pending = runScript(fixture('while(true){}', { timeoutMs: 5000 }), {
    signal: controller.signal,
  })
  controller.abort()
  assert.deepEqual(await pending, { ok: false, error: 'cancelled' })
  assert.deepEqual(
    await runScript(fixture('$done()'), { signal: controller.signal }),
    { ok: false, error: 'cancelled' },
  )
  assert.deepEqual(await runScript(fixture('$done()')), {
    ok: true,
    result: {},
  })
})

test('Surge metadata is immutable, truthful and invocation-local', async () => {
  const id = 'd12a1c09-8ab2-4e04-9f47-123456789abc'
  const request = { ...fixture('').request, id }
  const source = [
    '"use strict";',
    'if (!Object.isFrozen($script) || !Object.isFrozen($environment) || !Object.isFrozen($request)) throw 1;',
    'if ($script.name !== "com.example.module:hook" || $script.type !== "http-response" || $script.binaryBodyMode !== false) throw 2;',
    'if (typeof $script.startTime !== "number" || Math.abs(Date.now()/1000-$script.startTime)>10) throw 3;',
    'if (Object.keys($environment).join() !== "system" || typeof $network !== "undefined") throw 4;',
    'try {$script.name="tampered"} catch {}',
    '$done({body: JSON.stringify({name:$script.name, id:$request.id, session:$script.sessionID, os:$environment.system})});',
  ].join('\n')
  const input = fixture(source, {
    request,
    scriptName: 'com.example.module:hook',
  })
  const first = await runScript(input),
    second = await runScript(input)
  assert.equal(first.ok, true)
  assert.equal(second.ok, true)
  const a = JSON.parse(first.result.body),
    b = JSON.parse(second.result.body)
  assert.equal(a.name, 'com.example.module:hook')
  assert.equal(a.id, id)
  assert.equal(b.id, id)
  assert.match(a.session, /^[a-f0-9-]{36}$/)
  assert.notEqual(a.session, b.session)
  assert.equal(
    a.os,
    { win32: 'Windows', darwin: 'macOS', linux: 'Linux' }[process.platform] ??
      'Unknown',
  )
  assert.equal(
    (await runScript(fixture('$done()', { scriptName: 'bad name' }))).error,
    'invalid-input',
  )
  assert.equal(
    (
      await runScript(
        fixture('$done()', { request: { ...request, id: 'invalid' } }),
      )
    ).error,
    'invalid-input',
  )
})

test('custom header patches are bounded data, support header-only and reject unsafe names', async () => {
  for (const source of [
    '$done({headers:{Host:"other.test"}})',
    '$done({headers:{"Content-Length":"1"}})',
    '$done({headers:{"X-Custom-Token":"value"}})',
    '$done({headers:{"X-Custom-A":"a","x-custom-a":"b"}})',
    '$done({headers:{"X-Custom-A":"a\\r\\nb"}})',
    '$done({headers:{"X-Custom-A":null}})',
    '$done({headers:{"X-Custom-A":"x".repeat(1025)}})',
    '$done({headers:{get "X-Custom-A"(){return "a"}}})',
    '$done({body:"partial",headers:{"Authorization":"bad"}})',
  ])
    assert.equal(
      (await runScript(fixture(source))).error,
      'invalid-completion',
      source,
    )
  const accepted = await runScript(
    fixture(
      'const h={"X-Custom-Demo":"before"};$done({headers:h});h["X-Custom-Demo"]="after";',
    ),
  )
  assert.deepEqual(accepted, {
    ok: true,
    result: { headers: { 'X-Custom-Demo': 'before' } },
  })
  assert.deepEqual(
    await runScript(
      fixture('$done({body:"new",headers:{"X-Custom-Demo":"ok"}})'),
    ),
    { ok: true, result: { body: 'new', headers: { 'X-Custom-Demo': 'ok' } } },
  )
})

test('body-less invocation accepts custom headers but cannot create a body', async () => {
  const request = {
    method: 'GET',
    url: 'https://api.example.test/demo',
    headers: {},
  }
  const input = {
    phase: 'http-request',
    timeoutMs: 1000,
    request,
    source:
      'if ("body" in $request) throw 1; $done({headers:{"X-Custom-Demo":"new"}})',
  }
  assert.deepEqual(await runScript(input), {
    ok: true,
    result: { headers: { 'X-Custom-Demo': 'new' } },
  })
  assert.equal(
    (
      await runScript({
        ...input,
        source: '$done({headers:{"X-Custom-Demo":"new"},body:"forbidden"})',
      })
    ).error,
    'invalid-completion',
  )
})
