'use strict'

const assert = require('node:assert/strict')
const fs = require('node:fs')
const http = require('node:http')
const https = require('node:https')
const net = require('node:net')
const path = require('node:path')
const zlib = require('node:zlib')
const { X509Certificate } = require('node:crypto')
const { Resolver } = require('node:dns/promises')
const { resolveReady } = require('./windows-tun-dns-readiness.cjs')
const { execFileSync } = require('node:child_process')
const {
  makeCertificates,
  startLabDns,
  listen,
  dialTun,
} = require('./mitm-lab.cjs')

const selected = 'api.example.test'
const bypass = 'bypass.example.test'
const hosts = [selected, bypass]
const body = 'netverge-windows-tun-origin'

// One deterministic fixture encoder for the origin and exact wire assertions.
function scriptResponseFixture(rawQuery) {
  const raw = ['oversize=1', 'gzip-limit=1'].includes(rawQuery)
    ? Buffer.alloc(1025, 120)
    : rawQuery === 'gzip-bomb=1'
      ? Buffer.alloc(262145, 120)
      : rawQuery === 'invalid=1'
        ? Buffer.from([255, 254])
        : Buffer.from('hello 世界')
  let encoding,
    payload = raw
  if (rawQuery === 'gzip-invalid=1') {
    encoding = 'gzip'
    payload = Buffer.from('corrupt gzip')
  } else if (['gzip=1', 'gzip-limit=1', 'gzip-bomb=1'].includes(rawQuery)) {
    encoding = 'gzip'
    payload = zlib.gzipSync(raw)
  } else if (rawQuery === 'deflate=1') {
    encoding = 'deflate'
    payload = zlib.deflateSync(raw)
  } else if (rawQuery === 'br=1') {
    encoding = 'br'
    payload = zlib.brotliCompressSync(raw)
  } else if (rawQuery === 'zstd=1') {
    encoding = 'zstd'
    payload = zlib.zstdCompressSync(raw)
  }
  return { raw, payload, encoding }
}

async function serve(dir) {
  const certs = makeCertificates(hosts)
  fs.writeFileSync(path.join(dir, 'origin-ca.pem'), certs.ca)
  fs.writeFileSync(path.join(dir, 'origin-leaf.pem'), certs.cert)
  fs.writeFileSync(path.join(dir, 'exit-observations'), '')
  fs.writeFileSync(path.join(dir, 'origin-requests'), '')
  const dns = await startLabDns(hosts)
  dns.on('error', (err) => {
    throw err
  })
  const origin = https.createServer(
    { key: certs.key, cert: certs.cert },
    (req, res) => {
      fs.appendFileSync(
        path.join(dir, 'origin-requests'),
        req.method + ' ' + (req.headers.host || '') + req.url + '\n',
      )
      const [pathname, rawQuery = ''] = req.url.split('?')
      if (
        ![
          '/netverge-proof',
          '/demo',
          '/demo/other',
          '/changed',
          '/script-body',
          '/script-other',
          '/script-response',
          '/script-response-other',
          '/script-header',
          '/script-empty-response',
        ].includes(pathname) ||
        req.headers['proxy-authorization'] ||
        req.headers['x-whistle-tunnel-data']
      ) {
        res.writeHead(400).end()
        return
      }
      if (pathname === '/script-empty-response') {
        const status =
          rawQuery === '204'
            ? 204
            : rawQuery === '205'
              ? 205
              : rawQuery === '304'
                ? 304
                : 200
        const headers = {
          'Content-Length': req.method === 'HEAD' ? '17' : '0',
          ETag: '"empty-response"',
          'X-Custom-Script': 'origin',
        }
        res.writeHead(status, headers)
        res.end()
        return
      }
      if (pathname === '/script-header') {
        let size = 0
        req.on('data', (chunk) => {
          size += chunk.length
        })
        req.on('end', () => {
          res.writeHead(200, {
            'Content-Length': '0',
            'X-Observed-Script': req.headers['x-custom-script'] ?? 'missing',
            'X-Observed-Body-Length': String(size),
          })
          res.end()
        })
        return
      }
      if (
        pathname === '/script-response' ||
        pathname === '/script-response-other'
      ) {
        const { payload, encoding } = scriptResponseFixture(rawQuery)
        const headers = {
          'Content-Type':
            rawQuery === 'binary=1'
              ? 'application/octet-stream'
              : 'text/plain; charset=utf-8',
          'Content-Length': String(payload.length),
          ETag: '"original-script-response"',
          'X-Custom-Script': 'origin',
        }
        if (encoding) headers['Content-Encoding'] = encoding
        res.writeHead(200, headers)
        res.end(payload)
        return
      }
      if (pathname === '/script-body' || pathname === '/script-other') {
        const chunks = []
        let size = 0
        req.on('data', (chunk) => {
          size += chunk.length
          if (size > 262144) req.destroy()
          else chunks.push(chunk)
        })
        req.on('end', () => {
          if (pathname === '/script-body' && rawQuery === 'pair=1') {
            const payload = Buffer.concat(chunks)
            res.writeHead(200, {
              'Content-Type': 'text/plain; charset=utf-8',
              'Content-Length': String(payload.length),
            })
            res.end(payload)
            return
          }
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(
            JSON.stringify({
              body: Buffer.concat(chunks).toString('base64'),
              length: req.headers['content-length'],
              custom: req.headers['x-custom-script'] ?? 'missing',
            }),
          )
        })
        return
      }
      res.setHeader('X-Observed-Path', req.url)
      res.setHeader('X-NetVerge-Test', 'origin')
      res.setHeader(
        'X-NetVerge-Observed-Request',
        req.headers['x-custom-netverge-test'] ?? 'missing',
      )
      res.setHeader(
        'Set-Cookie',
        'nv_session=origin-sensitive-secret; HttpOnly',
      )
      if (rawQuery === 'oversize=1') {
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' })
        res.write(body + ':')
        const block = Buffer.alloc(60000, 'x')
        for (let i = 0; i < 5; i++) res.write(block)
        res.end(block)
        return
      }
      if (rawQuery === 'binary=1') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' })
        res.end(Buffer.from(body, 'utf8'))
        return
      }
      if (req.headers['x-netverge-body-probe'] === 'gzip') {
        const text = JSON.stringify({ marker: body, path: pathname })
        const gz = zlib.gzipSync(rawQuery === 'variant=1' ? text + '\n' : text)
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Encoding': 'gzip',
          ETag: '"origin-etag"',
          'Content-Length': String(gz.length),
        })
        res.end(gz)
        return
      }
      res.end(body)
    },
  )
  const originPort = await listen(origin)
  const exit = http.createServer((_, res) => res.writeHead(403).end())
  exit.on('connect', (req, socket, head) => {
    if (!hosts.some((host) => req.url === host + ':443')) {
      socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
      return
    }
    fs.appendFileSync(path.join(dir, 'exit-observations'), req.url + '\n')
    const source = net.connect(originPort, '127.0.0.1')
    source.once('connect', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length) source.write(head)
      socket.pipe(source).pipe(socket)
    })
    source.on('error', () => socket.destroy())
    socket.on('error', () => source.destroy())
    socket.once('close', () => source.destroy())
    source.once('close', () => socket.destroy())
  })
  const exitPort = await listen(exit)
  console.log(JSON.stringify({ exitPort, upstreamDnsPort: dns.address().port }))
}

async function fakeAddress(port, host) {
  // Local link health can be published before the new DNS listener binds.
  // Allow retries for 15 seconds of elapsed time, plus at most the final
  // resolver attempt (configured below); immediate refusals cannot exhaust it early.
  // Each attempt uses a fresh resolver rather than a previous core's socket.
  const [ip] = await resolveReady(
    (name) => {
      const resolver = new Resolver({ timeout: 900, tries: 1 })
      resolver.setServers(['127.0.0.1:' + port])
      return resolver.resolve4(name)
    },
    host,
    {
      onRetry: (code, attempt) =>
        console.log(
          'Waiting for local DNS listener: ' +
            host +
            ' (' +
            code +
            ', attempt ' +
            attempt +
            ')',
        ),
    },
  )
  assert.match(ip, /^198\.18\.17\.(?:[4-9]|[1-9][0-9]{1,2})$/)
  const route = execFileSync(
    'pwsh',
    [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `$ErrorActionPreference='Stop'
     $deadline = [Diagnostics.Stopwatch]::StartNew()
     do {
       $route = Find-NetRoute -RemoteIPAddress '${ip}' | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' } | ForEach-Object { $_.InterfaceAlias + ' ' + $_.DestinationPrefix }
       if ($route -eq 'NV-MITM-CI 198.18.17.0/24') { break }
       Start-Sleep -Milliseconds 250
     } while ($deadline.Elapsed.TotalSeconds -lt 10)
     $route`,
    ],
    { encoding: 'utf8', timeout: 15000, windowsHide: true },
  ).trim()
  assert.equal(
    route,
    'NV-MITM-CI 198.18.17.0/24',
    'Windows must route the resolved fake IP through the CI TUN',
  )
  return ip
}

function decodeHttpResponse(raw) {
  const sep = raw.indexOf('\r\n\r\n')
  assert.ok(sep > 0, 'missing HTTP header delimiter')
  const head = raw.subarray(0, sep).toString('utf8')
  let payload = raw.subarray(sep + 4)
  if (/^transfer-encoding:\s*chunked\b/im.test(head)) {
    const out = []
    let offset = 0
    while (offset < payload.length) {
      const lineEnd = payload.indexOf('\r\n', offset)
      assert.ok(lineEnd > offset, 'invalid chunk header')
      const size = Number.parseInt(
        payload.subarray(offset, lineEnd).toString('ascii').split(';')[0],
        16,
      )
      offset = lineEnd + 2
      if (size === 0) break
      out.push(payload.subarray(offset, offset + size))
      offset += size + 2
    }
    return { head, body: Buffer.concat(out), chunked: true }
  }
  const clMatch = head.match(/^content-length:\s*(\d+)\s*$/im)
  if (clMatch)
    assert.equal(
      payload.length,
      Number(clMatch[1]),
      'Content-Length mismatch on wire',
    )
  return { head, body: payload, chunked: false }
}

async function probeScript(dir, port, enabled) {
  const exitLog = path.join(dir, 'exit-observations')
  const originLog = path.join(dir, 'origin-requests')
  const originCA = fs.readFileSync(path.join(dir, 'origin-ca.pem'))
  const workerCA = new X509Certificate(
    fs.readFileSync(path.join(dir, 'whistle.der')),
  ).toString()
  const originLeaf = new X509Certificate(
    fs.readFileSync(path.join(dir, 'origin-leaf.pem')),
  )
  const text = Buffer.from('hello 世界')
  const cases = [
    [selected, '/script-body', text, 'text/plain; charset=utf-8', enabled],
    [selected, '/script-body?go=1', text, 'text/plain', enabled],
    [selected, '/script-body?skip=1', text, 'text/plain', false],
    [selected, '/script-other', text, 'text/plain', false],
    [bypass, '/script-body', text, 'text/plain', false],
    [
      selected,
      '/script-body',
      Buffer.from([0xff, 0x00, 0xfe]),
      'application/octet-stream',
      false,
    ],
    [selected, '/script-body', Buffer.from([0xff, 0xfe]), 'text/plain', false],
    [selected, '/script-body', Buffer.alloc(1025, 120), 'text/plain', false],
  ]
  for (const [host, target, body, type, change] of cases) {
    const ip = await fakeAddress(port, host)
    const beforeExit = fs.readFileSync(exitLog, 'utf8')
    const beforeOrigin = fs.readFileSync(originLog, 'utf8')
    const headers =
      'Content-Type: ' + type + '\r\nContent-Length: ' + body.length + '\r\n'
    const response = await dialTun(
      ip,
      host,
      443,
      host === selected ? workerCA : originCA,
      20000,
      target,
      false,
      headers,
      { method: 'POST', body },
    )
    assert.match(response.response, /^HTTP\/1\.[01] 200 /)
    const observed = JSON.parse(
      decodeHttpResponse(response.raw).body.toString('utf8'),
    )
    const expected = change ? Buffer.concat([body, Buffer.from('!')]) : body
    assert.deepEqual(
      Buffer.from(observed.body, 'base64'),
      expected,
      'upstream script body',
    )
    assert.equal(
      observed.length,
      String(expected.length),
      'upstream Content-Length',
    )
    assert.equal(
      observed.custom,
      change ? 'request' : 'missing',
      'upstream custom script header',
    )
    assert.equal(
      fs.readFileSync(exitLog, 'utf8'),
      beforeExit + host + ':443\n',
      'one original exit',
    )
    assert.ok(
      [host, host + ':443'].some(
        (authority) =>
          fs.readFileSync(originLog, 'utf8') ===
          beforeOrigin + 'POST ' + authority + target + '\n',
      ),
      'one origin POST',
    )
    if (host === selected)
      assert.notEqual(response.fingerprint, originLeaf.fingerprint256)
    else assert.equal(response.fingerprint, originLeaf.fingerprint256)
  }
  // Metadata-only scripts must reach the original origin without a body.
  for (const [host, method, target, body, change] of [
    [selected, 'GET', '/script-header', null, enabled],
    [selected, 'HEAD', '/script-header', null, enabled],
    [selected, 'OPTIONS', '/script-header', null, enabled],
    [selected, 'DELETE', '/script-header', null, enabled],
    [selected, 'GET', '/script-header?skip=1', null, false],
    [bypass, 'GET', '/script-header', null, false],
    [selected, 'DELETE', '/script-header', Buffer.from('abc'), false],
  ]) {
    const ip = await fakeAddress(port, host)
    const beforeExit = fs.readFileSync(exitLog, 'utf8'),
      beforeOrigin = fs.readFileSync(originLog, 'utf8')
    const response = await dialTun(
      ip,
      host,
      443,
      host === selected ? workerCA : originCA,
      20000,
      target,
      false,
      body ? 'Content-Length: ' + body.length + '\r\n' : '',
      { method, body },
    )
    assert.match(response.response, /^HTTP\/1\.[01] 200 /)
    const head = decodeHttpResponse(response.raw).head
    assert.equal(
      head.match(/^x-observed-script:[ \t]*([^\r\n]+)/im)?.[1].trim(),
      change ? 'metadata' : 'missing',
    )
    assert.equal(
      head.match(/^x-observed-body-length:[ \t]*([^\r\n]+)/im)?.[1].trim(),
      String(body?.length ?? 0),
    )
    assert.equal(
      fs.readFileSync(exitLog, 'utf8'),
      beforeExit + host + ':443\n',
      'one original exit for metadata',
    )
    assert.ok(
      [host, host + ':443'].some(
        (authority) =>
          fs.readFileSync(originLog, 'utf8') ===
          beforeOrigin + method + ' ' + authority + target + '\n',
      ),
      'one origin request for metadata',
    )
    if (host === selected)
      assert.notEqual(response.fingerprint, originLeaf.fingerprint256)
    else assert.equal(response.fingerprint, originLeaf.fingerprint256)
  }
  console.log(
    'PASS: body-less request header scripts ' +
      (enabled ? 'authorized mutation' : 'unchanged fallback') +
      ' with original exit and TLS',
  )
  // The paired request/response scripts correlate via the same opaque ID;
  // different invocation session IDs must not be reused between phases.
  {
    const host = selected,
      target = '/script-body?pair=1',
      body = Buffer.from('pair-check')
    const ip = await fakeAddress(port, host)
    const beforeExit = fs.readFileSync(exitLog, 'utf8')
    const beforeOrigin = fs.readFileSync(originLog, 'utf8')
    const response = await dialTun(
      ip,
      host,
      443,
      workerCA,
      20000,
      target,
      false,
      'Content-Type: text/plain\r\nContent-Length: ' + body.length + '\r\n',
      { method: 'POST', body },
    )
    const expected = enabled ? 'pair-ok' : 'pair-check'
    assert.match(response.response, /^HTTP\/1\.[01] 200 /)
    assert.equal(
      decodeHttpResponse(response.raw).body.toString('utf8'),
      expected,
      'paired script metadata',
    )
    assert.notEqual(response.fingerprint, originLeaf.fingerprint256)
    assert.equal(
      fs.readFileSync(exitLog, 'utf8'),
      beforeExit + host + ':443\n',
      'one original exit for pair',
    )
    assert.ok(
      [host, host + ':443'].some(
        (authority) =>
          fs.readFileSync(originLog, 'utf8') ===
          beforeOrigin + 'POST ' + authority + target + '\n',
      ),
      'one origin POST for pair',
    )
    console.log(
      'PASS: paired script metadata ' +
        (enabled
          ? 'shared request ID and distinct script session IDs'
          : 'unchanged fallback'),
    )
  }
  console.log(
    'PASS: request script ' +
      (enabled ? 'authorized mutation' : 'unchanged fallback') +
      ' with original exit, TLS, scope and exact body length',
  )
}

async function probeResponseScript(dir, port, enabled) {
  const exitLog = path.join(dir, 'exit-observations')
  const originLog = path.join(dir, 'origin-requests')
  const originCA = fs.readFileSync(path.join(dir, 'origin-ca.pem'))
  const workerCA = new X509Certificate(
    fs.readFileSync(path.join(dir, 'whistle.der')),
  ).toString()
  const originLeaf = new X509Certificate(
    fs.readFileSync(path.join(dir, 'origin-leaf.pem')),
  )
  const text = Buffer.from('hello 世界')
  const cases = [
    [selected, '/script-response', text, enabled],
    [selected, '/script-response?skip=1', text, false],
    [selected, '/script-response-other', text, false],
    [bypass, '/script-response', text, false],
    [selected, '/script-response?binary=1', text, false],
    [selected, '/script-response?invalid=1', Buffer.from([255, 254]), false],
    [selected, '/script-response?oversize=1', Buffer.alloc(1025, 120), false],
    [selected, '/script-response?gzip=1', text, enabled],
    [selected, '/script-response?deflate=1', text, enabled],
    [selected, '/script-response?br=1', text, enabled],
    [selected, '/script-response?zstd=1', text, enabled],
    [selected, '/script-response?gzip-limit=1', Buffer.alloc(1025, 120), false],
    [
      selected,
      '/script-response?gzip-bomb=1',
      Buffer.alloc(262145, 120),
      false,
    ],
    [selected, '/script-response?gzip-invalid=1', text, false],
  ]
  for (const [host, target, body, change] of cases) {
    const ip = await fakeAddress(port, host)
    const beforeExit = fs.readFileSync(exitLog, 'utf8')
    const beforeOrigin = fs.readFileSync(originLog, 'utf8')
    const response = await dialTun(
      ip,
      host,
      443,
      host === selected ? workerCA : originCA,
      20000,
      target,
    )
    assert.match(response.response, /^HTTP\/1\.[01] 200 /)
    const observed = decodeHttpResponse(response.raw)
    const { payload, encoding } = scriptResponseFixture(
      target.split('?')[1] || '',
    )
    const expected = change ? Buffer.concat([body, Buffer.from('!')]) : payload
    assert.deepEqual(
      observed.body,
      expected,
      'client response script wire bytes: ' + target,
    )
    assert.equal(
      /^etag:/im.test(observed.head),
      !change,
      'ETag retained only on unchanged response',
    )
    const actualEncoding = observed.head
      .match(/^content-encoding:\s*([^\r\n]+)/im)?.[1]
      .trim()
    assert.equal(
      actualEncoding,
      change ? undefined : encoding,
      'Content-Encoding: ' + target,
    )
    const actualLength = observed.head.match(
      /^content-length:[ \t]*(\d+)[ \t]*\r?$/im,
    )?.[1]
    assert.equal(
      actualLength,
      String(expected.length),
      'Content-Length: ' + target,
    )
    const custom = observed.head
      .match(/^x-custom-script:[ \t]*([^\r\n]+)/im)?.[1]
      .trim()
    assert.equal(
      custom,
      change ? 'response' : 'origin',
      'response custom script header',
    )
    assert.equal(
      fs.readFileSync(exitLog, 'utf8'),
      beforeExit + host + ':443\n',
      'one original exit',
    )
    assert.ok(
      [host, host + ':443'].some(
        (authority) =>
          fs.readFileSync(originLog, 'utf8') ===
          beforeOrigin + 'GET ' + authority + target + '\n',
      ),
      'one origin GET',
    )
    if (host === selected)
      assert.notEqual(response.fingerprint, originLeaf.fingerprint256)
    else assert.equal(response.fingerprint, originLeaf.fingerprint256)
  }
  for (const [host, method, target, status, change] of [
    [selected, 'HEAD', '/script-empty-response', 200, enabled],
    [selected, 'GET', '/script-empty-response?204', 204, enabled],
    [selected, 'GET', '/script-empty-response?205', 205, enabled],
    [selected, 'GET', '/script-empty-response?304', 304, enabled],
    [selected, 'GET', '/script-empty-response?skip', 200, false],
    [bypass, 'GET', '/script-empty-response?204', 204, false],
  ]) {
    const ip = await fakeAddress(port, host)
    const beforeExit = fs.readFileSync(exitLog, 'utf8'),
      beforeOrigin = fs.readFileSync(originLog, 'utf8')
    const response = await dialTun(
      ip,
      host,
      443,
      host === selected ? workerCA : originCA,
      20000,
      target,
      false,
      '',
      { method },
    )
    assert.match(
      response.response,
      new RegExp('^HTTP/1\\.[01] ' + status + ' '),
    )
    const split = response.raw.indexOf('\r\n\r\n')
    assert.ok(split >= 0)
    assert.equal(
      response.raw.length,
      split + 4,
      'empty response must not acquire a body',
    )
    const head = response.raw.subarray(0, split).toString('latin1')
    assert.equal(
      head.match(/^x-custom-script:[ \t]*([^\r\n]+)/im)?.[1].trim(),
      change ? 'metadata-response' : 'origin',
    )
    assert.match(head, /^etag:[ \t]*"empty-response"/im)
    assert.equal(
      fs.readFileSync(exitLog, 'utf8'),
      beforeExit + host + ':443\n',
      'one original exit for empty response',
    )
    assert.ok(
      [host, host + ':443'].some(
        (authority) =>
          fs.readFileSync(originLog, 'utf8') ===
          beforeOrigin + method + ' ' + authority + target + '\n',
      ),
      'one origin request for empty response',
    )
    if (host === selected)
      assert.notEqual(response.fingerprint, originLeaf.fingerprint256)
    else assert.equal(response.fingerprint, originLeaf.fingerprint256)
  }
  console.log(
    'PASS: body-less response header scripts ' +
      (enabled ? 'authorized mutation' : 'unchanged fallback') +
      ' with original exit and TLS',
  )
  console.log(
    'PASS: response script ' +
      (enabled ? 'authorized mutation' : 'unchanged fallback') +
      ' with original exit, TLS, scope and framing',
  )
}

async function probe(dir, port, mode, rewrite) {
  if (rewrite === 'response-script-on' || rewrite === 'response-script-off')
    return probeResponseScript(dir, port, rewrite === 'response-script-on')
  if (rewrite === 'script-on' || rewrite === 'script-off')
    return probeScript(dir, port, rewrite === 'script-on')
  const log = path.join(dir, 'exit-observations')
  const originLog = path.join(dir, 'origin-requests')
  const originCA = fs.readFileSync(path.join(dir, 'origin-ca.pem'))
  const originLeaf = new X509Certificate(
    fs.readFileSync(path.join(dir, 'origin-leaf.pem')),
  )
  const wholeBody = rewrite === 'body-whole'
  const bodyRewrite =
    wholeBody || rewrite === 'body-on' || rewrite === 'body-off'
  const mapLocal = [
    'map-local-v1',
    'map-local-v2',
    'mock-local-override',
  ].includes(rewrite)
  const cases = bodyRewrite
    ? [
        [selected, '/demo'],
        [selected, '/demo/other'],
        [selected, '/demo?oversize=1'],
        [selected, '/demo?binary=1'],
        [bypass, '/demo'],
      ]
    : rewrite
      ? [
          [selected, '/demo'],
          [selected, '/demo/other'],
          [bypass, '/demo'],
        ]
      : hosts.map((host) => [host, '/netverge-proof'])
  if (wholeBody) cases.push([selected, '/demo?variant=1'])
  for (const [host, requestPath] of cases) {
    const ip = await fakeAddress(port, host)
    const before = fs.readFileSync(log, 'utf8')
    const beforeOrigin = fs.readFileSync(originLog, 'utf8')
    if (mode === 'pending') {
      await assert.rejects(
        dialTun(ip, host, 443, originCA, 2200),
        /TUN\/TLS timeout|ECONNRESET|socket disconnected before secure TLS connection|TUN closed without response/,
      )
      assert.equal(
        fs.readFileSync(log, 'utf8'),
        before,
        'a fenced connection reached the original exit',
      )
      continue
    }
    const intercepted = mode === 'enabled' && host === selected
    const ca = intercepted
      ? new X509Certificate(
          fs.readFileSync(path.join(dir, 'whistle.der')),
        ).toString()
      : originCA
    const activeDemo = intercepted && requestPath === '/demo'
    const removeHeaders = rewrite === 'module-remove'
    const requestRewrite =
      removeHeaders || rewrite === 'request-on' || rewrite === 'request-off'
    const pathRewrite = rewrite === 'path-on' || rewrite === 'path-off'
    const queryProbe = removeHeaders || rewrite === 'module-pending'
    const keptQuery = '?id=7&id=8&raw=a%2Fb+%2f&Debug=keep'
    const query = queryProbe
      ? keptQuery + '&debug=1&%64ebug=2&debug'
      : pathRewrite
        ? '?id=7&id=8&raw=a%2Fb'
        : ''
    const extraHeaders =
      bodyRewrite &&
      (!requestPath.includes('?') || requestPath === '/demo?variant=1')
        ? 'X-NetVerge-Body-Probe: gzip\r\n'
        : ''
    const result = await dialTun(
      ip,
      host,
      443,
      ca,
      15000,
      requestPath + query,
      requestRewrite,
      extraHeaders,
    )
    const expectedCode =
      mapLocal && activeDemo && rewrite !== 'mock-local-override'
        ? '201'
        : '200'
    assert.match(
      result.response,
      new RegExp('^HTTP/1\\.[01] ' + expectedCode + ' '),
    )
    if (bodyRewrite) {
      const decoded = decodeHttpResponse(result.raw)
      if (requestPath === '/demo?oversize=1') {
        assert.equal(
          decoded.body.length,
          body.length + 1 + 360000,
          'oversized stream truncated',
        )
        assert.equal(
          decoded.body.subarray(0, body.length + 1).toString('utf8'),
          body + ':',
          'oversized stream must bypass body rewrite',
        )
      } else if (requestPath === '/demo?binary=1') {
        assert.equal(
          decoded.body.toString('utf8'),
          body,
          'binary MIME must bypass body rewrite',
        )
      } else if ((wholeBody || rewrite === 'body-on') && activeDemo) {
        assert.ok(
          !/^content-encoding:/im.test(decoded.head),
          'rewritten body must clear Content-Encoding',
        )
        assert.ok(
          !/^etag:/im.test(decoded.head),
          'rewritten body must clear stale ETag',
        )
        assert.ok(
          decoded.body.length > 0,
          'rewritten body was empty: ' + JSON.stringify(decoded.head),
        )
        assert.deepEqual(JSON.parse(decoded.body.toString('utf8')), {
          marker: 'netverge-body-rewritten',
          path: '/demo',
        })
      } else {
        assert.match(
          decoded.head,
          /^content-encoding:\s*gzip\s*$/im,
          'untouched gzip response must retain encoding',
        )
        const pathname = requestPath.split('?')[0]
        const expectedText = JSON.stringify({ marker: body, path: pathname })
        assert.equal(
          zlib.gunzipSync(decoded.body).toString('utf8'),
          requestPath === '/demo?variant=1'
            ? expectedText + '\n'
            : expectedText,
        )
        assert.match(decoded.head, /^etag:\s*"origin-etag"\s*$/im)
      }
    } else if (mapLocal && activeDemo) {
      const decoded = decodeHttpResponse(result.raw)
      assert.match(
        decoded.head,
        /^content-type:\s*application\/json;\s*charset=utf-8\s*$/im,
      )
      const expectedMarker =
        rewrite === 'map-local-v1'
          ? 'netverge-map-local-v1'
          : rewrite === 'map-local-v2'
            ? 'netverge-map-local-v2'
            : 'netverge-inline-mock'
      assert.deepEqual(JSON.parse(decoded.body.toString('utf8')), {
        marker: expectedMarker,
        path: '/demo',
      })
      assert.equal(
        fs.readFileSync(originLog, 'utf8'),
        beforeOrigin,
        'local response must not send an application request upstream',
      )
    } else {
      assert.ok(
        result.response.includes(body),
        'missing controlled origin response',
      )
      if (mapLocal) {
        // Both Host spellings are valid for HTTPS on port 443. Keep the full
        // append-only assertion: exactly one HTTP request, expected host/path,
        // no extra requests, and no unexpected port.
        const observed = fs.readFileSync(originLog, 'utf8')
        assert.ok(
          [host, host + ':443'].some(
            (authority) =>
              observed ===
              beforeOrigin + 'GET ' + authority + requestPath + '\n',
          ),
          'non-matching request must reach the expected origin exactly once: ' +
            host +
            requestPath,
        )
      }
    }
    if (rewrite && !bodyRewrite) {
      const expected =
        activeDemo &&
        (rewrite === 'on' ||
          rewrite === 'multi-both' ||
          rewrite === 'module-pending' ||
          rewrite === 'mock-local-override')
          ? '1'
          : activeDemo &&
              (rewrite === 'map-local-v1' || rewrite === 'map-local-v2')
            ? 'map-local'
            : activeDemo && rewrite === 'multi-override'
              ? 'override'
              : 'origin'
      const rawHeaders = result.response.split('\r\n\r\n')[0].split('\r\n')
      const fields = rawHeaders.filter((line) =>
        /^x-netverge-test:/i.test(line),
      )
      assert.deepEqual(
        fields.map((line) => line.slice(line.indexOf(':') + 1).trim()),
        activeDemo && removeHeaders ? [] : [expected],
        host + requestPath,
      )
      const extras = rawHeaders
        .filter((line) => /^x-netverge-extra:/i.test(line))
        .map((line) => line.slice(line.indexOf(':') + 1).trim())
      assert.deepEqual(
        extras,
        activeDemo && rewrite === 'multi-both' ? ['second'] : [],
        'extra response header: ' + host + requestPath,
      )
    }
    if (pathRewrite || queryProbe) {
      const expected =
        rewrite === 'path-on' && intercepted && requestPath === '/demo'
          ? '/changed'
          : requestPath
      const observed = result.response
        .split('\r\n\r\n')[0]
        .match(/^x-observed-path: ([^\r\n]+)/im)
      assert.equal(
        observed?.[1],
        expected + (activeDemo && removeHeaders ? keptQuery : query),
        'target at origin',
      )
    }
    if (requestRewrite) {
      const expected =
        activeDemo && removeHeaders
          ? 'missing'
          : activeDemo && rewrite === 'request-on'
            ? 'rewritten'
            : 'client, duplicate'
      const fields = result.response
        .split('\r\n\r\n')[0]
        .split('\r\n')
        .filter((line) => /^x-netverge-observed-request:/i.test(line))
      assert.deepEqual(
        fields.map((line) => line.slice(line.indexOf(':') + 1).trim()),
        [expected],
        'upstream request header: ' + host + requestPath,
      )
    }
    if (intercepted)
      assert.notEqual(result.fingerprint, originLeaf.fingerprint256)
    else assert.equal(result.fingerprint, originLeaf.fingerprint256)
    assert.equal(
      fs.readFileSync(log, 'utf8'),
      before + host + ':443\n',
      'flow must use the original HTTP exit once',
    )
  }
  console.log(
    'PASS: Windows TUN ' + mode + ' traffic and original exit verified',
  )
}

async function main() {
  const [action, dir, port, mode, rewrite] = process.argv.slice(2)
  if (action === 'serve') await serve(dir)
  else if (
    action === 'probe' &&
    ['pending', 'enabled', 'disabled'].includes(mode)
  )
    await probe(dir, port, mode, rewrite)
  else throw new Error('expected serve or probe with a valid TUN phase')
}

if (require.main === module)
  main().catch((err) => {
    console.error(err.message)
    process.exitCode = 1
  })
module.exports = { fakeAddress }
