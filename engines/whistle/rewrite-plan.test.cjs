'use strict'
const assert = require('node:assert/strict')
const { test } = require('node:test')
const {
  createRewriteEngine,
  planRequest,
  parseRuleFile,
  parseRuleSet,
  compileUrlRegex,
} = require('./rewrite-rules.cjs')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const host = 'api.example.test'
const authority = host + ':443'
const scope = new Set([host])
const rule = (id, path = '/v1', extra = {}) => ({ id, host, path, ...extra })
const lists = {
  request: [rule('first'), rule('target', '/v2'), rule('last')],
  response: [
    rule('response'),
    rule('other-host', '/v1', { host: 'other.example.test' }),
  ],
  body: [rule('body')],
  path: [
    rule('first-path', '/v1', { target: '/v2' }),
    rule('second-path', '/v1', { target: '/v3' }),
  ],
}
const ids = (rules) => rules.map((r) => r.id)

test('one original-path plan retains list order and chooses only the first URL rule', () => {
  const p = planRequest(scope, lists, '/v1?a=%2f&b=1&b=2', authority)
  assert.deepEqual(ids(p.request), ['first', 'last'])
  assert.deepEqual(ids(p.response), ['response'])
  assert.deepEqual(ids(p.body), ['body'])
  assert.equal(p.pathTarget, '/v2?a=%2f&b=1&b=2')
  assert.equal(planRequest(scope, lists, '/v1?', authority).pathTarget, '/v2?')
  assert.equal(
    planRequest(scope, lists, 'https://api.example.test/v1?x=%2F', authority)
      .pathTarget,
    'https://api.example.test/v2?x=%2F',
  )
})

test('query removal drops repeated decoded names and preserves the rest of the wire target', () => {
  const remove = rule('remove', '/v1', { target: '', remove_query: ['debug'] })
  const queryLists = { ...lists, path: [remove, ...lists.path] }
  const plan = (target) => planRequest(scope, queryLists, target, authority)
  assert.equal(
    plan('/v1?debug=1&raw=+%2f&%64ebug=2&id=1&id=2&debug&Debug=3&bad%=x')
      .pathTarget,
    '/v1?raw=+%2f&id=1&id=2&Debug=3&bad%=x',
  )
  assert.equal(
    plan('https://api.example.test/v1?debug=1').pathTarget,
    'https://api.example.test/v1',
  )
  assert.equal(plan('/v1?debug=1').pathRuleId, 'remove')
  assert.equal(plan('/v1?Debug=1').pathTarget, null)
  assert.equal(plan('/v1?').pathRuleId, undefined)
  assert.equal(plan('/other?debug=1').pathTarget, null)
})

test('a target path never causes a second match within the original plan', () => {
  const p = planRequest(scope, lists, '/v1', authority)
  assert.ok(!ids(p.request).includes('target'))
  lists.request.push(rule('new', '/v1'))
  try {
    assert.deepEqual(ids(p.request), ['first', 'last'])
  } finally {
    lists.request.pop()
  }
})

test('non-admitted scope, wrong port, userinfo and cross-host URLs cannot match', () => {
  const empty = { request: [], response: [], body: [], pathTarget: null }
  for (const [url, a] of [
    ['/v1', 'other.example.test:443'],
    ['/v1', host + ':8443'],
    ['https://other.example.test/v1', authority],
    ['//other.example.test/v1', authority],
    ['https://user@api.example.test/v1', authority],
    ['http://api.example.test/v1', authority],
    ['https://api.example.test/v1#fragment', authority],
    ['https://[invalid', authority],
    ['/v1/extra', authority],
  ])
    assert.deepEqual(planRequest(scope, lists, url, a), empty)
})

test('no authority can match if the allowed MITM scope is empty', () => {
  assert.deepEqual(planRequest(new Set(), lists, '/v1', authority), {
    request: [],
    response: [],
    body: [],
    pathTarget: null,
  })
})

test('method conditions share original host/path matching and preserve order', () => {
  const common = [
    rule('any'),
    rule('get', '/v1', { method: 'GET' }),
    rule('post', '/v1', { method: 'POST' }),
  ]
  const byMethod = {
    request: common,
    response: common,
    body: common,
    path: [
      rule('post-path', '/v1', { method: 'POST', target: '/post' }),
      rule('get-path', '/v1', { method: 'GET', target: '/get' }),
    ],
  }
  for (const [method, expected, target] of [
    ['GET', ['any', 'get'], '/get?q=%2f'],
    ['POST', ['any', 'post'], '/post?q=%2f'],
    ['PUT', ['any'], null],
    [undefined, ['any'], null],
  ]) {
    const p = planRequest(scope, byMethod, '/v1?q=%2f', authority, method)
    for (const phase of ['request', 'response', 'body'])
      assert.deepEqual(ids(p[phase]), expected)
    assert.equal(p.pathTarget, target)
  }
})

test('legacy and v2 files normalize optional methods without broadening invalid rules', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-method-rule-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const file = path.join(dir, 'rule.json')
  const action = {
    enabled: true,
    host,
    path: '/v1',
    header: 'X-Test',
    value: '1',
  }
  const validate = (item) => {
    assert.deepEqual(item, action)
    return item
  }
  for (const method of [undefined, null, 'GET', 'POST']) {
    fs.writeFileSync(
      file,
      JSON.stringify({ version: 2, rules: [{ ...action, method }] }),
    )
    assert.deepEqual(parseRuleFile(file, validate), [
      method == null ? action : { ...action, method },
    ])
  }
  fs.writeFileSync(file, JSON.stringify(action))
  assert.deepEqual(parseRuleFile(file, validate), [action])
  for (const method of ['get', '', '*', 'CONNECT', 'TRACE', 42, ['GET']]) {
    fs.writeFileSync(
      file,
      JSON.stringify({ version: 2, rules: [{ ...action, method }] }),
    )
    assert.throws(() => parseRuleFile(file, validate))
  }
})

test('bounded URL regex matches original admitted URL without widening scope or recursing', () => {
  const bothHosts = new Set([host, 'other.example.test'])
  const regexLists = {
    request: [
      rule('omitted-path-regex', '', {
        regex: '^https://api\\.example\\.test/v[12]/items/[0-9]+(?:\\?.*)?$',
      }),
      rule('anded-query-regex', '/v1/items/42', {
        method: 'GET',
        regex: '\\?(?:.*?&)?flag=1(?:&|$)',
      }),
      rule('post-rewrite-target', '', { regex: '/rewritten(?:\\?|$)' }),
      rule('empty-without-regex', ''),
      rule('invalid-regex-closed', '', { regex: '(?=items)' }),
    ],
    response: [rule('resp-regex', '', { regex: '/items/[0-9]{1,4}(?:\\?|$)' })],
    body: [
      rule('body-regex', '', {
        regex: '^https://api\\.example\\.test/v1/items/\\d+\\?',
      }),
    ],
    path: [
      rule('regex-path', '', {
        regex: '^https://api\\.example\\.test/v1/items/[0-9]+(?:\\?|$)',
        target: '/rewritten',
      }),
    ],
  }

  const hit = planRequest(
    bothHosts,
    regexLists,
    '/v1/items/42?a=%2f&flag=1',
    authority,
    'GET',
  )
  assert.deepEqual(ids(hit.request), [
    'omitted-path-regex',
    'anded-query-regex',
  ])
  assert.deepEqual(ids(hit.response), ['resp-regex'])
  assert.deepEqual(ids(hit.body), ['body-regex'])
  assert.equal(hit.pathTarget, '/rewritten?a=%2f&flag=1')

  const noFlag = planRequest(
    bothHosts,
    regexLists,
    'https://api.example.test/v1/items/42?flag=0',
    authority,
    'GET',
  )
  assert.deepEqual(ids(noFlag.request), ['omitted-path-regex'])
  assert.equal(noFlag.pathTarget, 'https://api.example.test/rewritten?flag=0')

  // Even when another hostname is in allowedHosts, a rule's exact host boundary prevents cross-host regex hits.
  assert.deepEqual(
    planRequest(
      bothHosts,
      regexLists,
      '/v1/items/42?flag=1',
      'other.example.test:443',
      'GET',
    ),
    { request: [], response: [], body: [], pathTarget: null },
  )
  // Overlong URLs (>2048 bytes) fail closed for regex matching while preserving exact non-regex behavior.
  const hugeQuery = '/v1/items/42?flag=1&pad=' + 'x'.repeat(2100)
  assert.deepEqual(
    ids(
      planRequest(bothHosts, regexLists, hugeQuery, authority, 'GET').request,
    ),
    [],
  )
})

test('compileUrlRegex enforces RE2-subset syntax, state bounds and linear-time execution', (t) => {
  const match = compileUrlRegex(
    '^https://api\\.example\\.test/(?:users|teams)/[a-zA-Z0-9._-]{1,8}(?:\\?[^#]*)?$',
  )
  assert.equal(match('https://api.example.test/users/alice_1?tab=2'), true)
  assert.equal(
    match('https://api.example.test/users/too_long_identifier'),
    false,
  )
  assert.equal(match('https://other.example.test/users/alice_1'), false)

  // Classic catastrophic backtracking input completes in linear time on the Thompson NFA.
  const redos = compileUrlRegex('^https://api\\.example\\.test/(a+)+$')
  const start = Date.now()
  assert.equal(
    redos('https://api.example.test/' + 'a'.repeat(1800) + 'b'),
    false,
  )
  assert.equal(redos('https://api.example.test/' + 'a'.repeat(1800)), true)
  assert.ok(Date.now() - start < 200)

  for (const invalid of [
    '',
    42,
    '(a)\\1',
    '\\k<id>',
    '(?=demo)',
    '(?!demo)',
    '(?<=demo)',
    '(?<!demo)',
    '(?i)demo',
    '(?<name>demo)',
    '\\bdemo\\b',
    '\\p{L}',
    'a++',
    '()',
    '(?:)',
    'demo|',
    '|demo',
    'a||b',
    '(a*)+',
    '(a?)+',
    '(^)+',
    '^*',
    '$?',
    '[]',
    '[^]',
    '[z-a]',
    '[\\d-z]',
    '[abc',
    '(abc',
    'abc)',
    '{1,2}',
    'a{0}',
    'a{0,0}',
    'a{3,2}',
    'a{17}',
    'a}b',
    '(((((((((a)))))))))',
    'a'.repeat(257),
    '(abcdefghij){13}',
    'https://api.example.test/\n',
  ]) {
    assert.throws(
      () => compileUrlRegex(invalid),
      `expected rejection for ${invalid}`,
    )
  }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-regex-rule-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const file = path.join(dir, 'rule.json')
  const validate = (item) => {
    if (!/^\/[^?#\s]*$/.test(item.path)) throw new Error()
    return item
  }
  const base = { enabled: true, host, path: '', header: 'X-Test', value: '1' }
  fs.writeFileSync(
    file,
    JSON.stringify({
      version: 2,
      rules: [{ ...base, regex: '^https://api\\.example\\.test/v1$' }],
    }),
  )
  assert.deepEqual(parseRuleFile(file, validate), [
    { ...base, regex: '^https://api\\.example\\.test/v1$' },
  ])
  fs.writeFileSync(file, JSON.stringify({ version: 2, rules: [base] }))
  assert.throws(() => parseRuleFile(file, validate))
  fs.writeFileSync(
    file,
    JSON.stringify({ version: 2, rules: [{ ...base, regex: '(?=v1)' }] }),
  )
  assert.throws(() => parseRuleFile(file, validate))
})

test('typed rule set normalizes stable IDs, source, revision, per-rule hits and diagnostics', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-rule-diag-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const reqFile = path.join(dir, 'request-header-rule.json')
  const pathFile = path.join(dir, 'url-path-rule.json')

  // Legacy single-rule migrates to deterministic local ID and revision 1.
  fs.writeFileSync(
    reqFile,
    JSON.stringify({
      enabled: true,
      host,
      path: '/v1',
      header: 'X-Custom-Legacy',
      value: '1',
    }),
  )
  const migrated = parseRuleSet(reqFile, 'request-header', (item) => item)
  assert.equal(migrated.revision, 1)
  assert.equal(migrated.rules[0].id, 'local:request-header:1')
  assert.equal(migrated.rules[0].source, 'local')
  assert.equal(migrated.rules[0].phase, 'request-header')

  // Explicit module source, stable IDs and revision round-trip; duplicates/invalid fail closed.
  fs.writeFileSync(
    reqFile,
    JSON.stringify({
      version: 2,
      revision: 7,
      rules: [
        {
          id: 'com.example.debug:req-1',
          source: 'module:com.example.debug',
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Custom-Debug',
          value: 'on',
        },
        {
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Custom-Second',
          value: 'two',
        },
      ],
    }),
  )
  fs.writeFileSync(
    pathFile,
    JSON.stringify({
      version: 2,
      revision: 3,
      rules: [
        { id: 'redirect-v1', enabled: true, host, path: '/v1', target: '/v2' },
      ],
    }),
  )

  const engine = createRewriteEngine({
    dataDir: dir,
    hosts: [host],
    strip: (r, k) => {
      delete r.headers[k]
    },
  })
  t.after(() => engine.close())

  const req = { url: '/v1?x=1', method: 'GET', headers: {}, rawHeaders: [] }
  const entry = { matchedRuleIds: [] }
  const planned = engine.plan(req, authority)
  engine.applyRequestRules(req, planned.request, entry)
  engine.applyPathRules(req, planned.pathTarget, entry, planned.pathRuleId)
  assert.deepEqual(entry.matchedRuleIds, [
    'com.example.debug:req-1',
    'local:request-header:2',
    'redirect-v1',
  ])
  const reqDiag = engine.diagnostics().find((d) => d.phase === 'request-header')
  assert.deepEqual(reqDiag, {
    phase: 'request-header',
    revision: 7,
    activeRules: 2,
    error: null,
    ruleHits: { 'com.example.debug:req-1': 1, 'local:request-header:2': 1 },
  })

  // Reject duplicate IDs, fallback collisions, invalid sources and zero revision.
  for (const bad of [
    { version: 2, revision: 0, rules: [] },
    {
      version: 2,
      rules: [
        { id: 'dup', enabled: true, host, path: '/v1', target: '/v2' },
        { id: 'dup', enabled: false, host, path: '/v2', target: '/v3' },
      ],
    },
    {
      version: 2,
      rules: [
        { enabled: true, host, path: '/v1', target: '/v2' },
        {
          id: 'local:url-path:1',
          enabled: true,
          host,
          path: '/v2',
          target: '/v3',
        },
      ],
    },
    {
      version: 2,
      rules: [
        {
          id: 'bad',
          source: 'module:Invalid_Upper',
          enabled: true,
          host,
          path: '/v1',
          target: '/v2',
        },
      ],
    },
  ]) {
    fs.writeFileSync(pathFile, JSON.stringify(bad))
    assert.throws(() => parseRuleSet(pathFile, 'url-path', (item) => item))
  }

  // Corrupting a watched file surfaces INVALID_RULE_FILE diagnostic and fails closed.
  engine.close()
  fs.writeFileSync(pathFile, '{broken')
  const brokenEngine = createRewriteEngine({
    dataDir: dir,
    hosts: [host],
    strip: () => {},
  })
  t.after(() => brokenEngine.close())
  const pathDiag = brokenEngine
    .diagnostics()
    .find((d) => d.phase === 'url-path')
  assert.deepEqual(pathDiag, {
    phase: 'url-path',
    revision: 0,
    activeRules: 0,
    error: 'INVALID_RULE_FILE',
    ruleHits: {},
  })
})

test('compiled module bundle applies with local-wins precedence and fails closed on bad sources', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-mod-bundle-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const modFile = path.join(dir, 'compiled-module-rules.json')
  const reqFile = path.join(dir, 'request-header-rule.json')
  const pathFile = path.join(dir, 'url-path-rule.json')

  fs.writeFileSync(
    modFile,
    JSON.stringify({
      version: 1,
      profileUid: 'prof-a',
      revision: 2,
      request: [
        {
          id: 'com.example.mod:h1',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Custom-Shared',
          value: '',
          remove: true,
        },
        {
          id: 'com.example.mod:h2',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Custom-Mod-Only',
          value: 'yes',
        },
      ],
      response: [
        {
          id: 'com.example.mod:h3',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Debug',
          value: '',
          remove: true,
        },
      ],
      path: [
        {
          id: 'com.example.mod:p1',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          target: '/from-module',
        },
      ],
      body: [],
    }),
  )
  fs.writeFileSync(
    reqFile,
    JSON.stringify({
      version: 2,
      rules: [
        {
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Custom-Shared',
          value: 'from-local',
        },
      ],
    }),
  )
  fs.writeFileSync(
    pathFile,
    JSON.stringify({
      version: 2,
      rules: [{ enabled: true, host, path: '/v1', target: '/from-local' }],
    }),
  )

  const engine = createRewriteEngine({
    dataDir: dir,
    hosts: [host],
    strip: (r, k) => {
      delete r.headers[k]
    },
  })
  t.after(() => engine.close())

  const req = { url: '/v1', method: 'GET', headers: {}, rawHeaders: [] }
  const entry = { matchedRuleIds: [] }
  const planned = engine.plan(req, authority)
  engine.applyRequestRules(req, planned.request, entry)
  engine.applyPathRules(req, planned.pathTarget, entry, planned.pathRuleId)
  assert.equal(req.headers['x-custom-shared'], 'from-local')
  assert.equal(req.headers['x-custom-mod-only'], 'yes')
  assert.equal(req.url, '/from-local')
  assert.deepEqual(entry.matchedRuleIds, [
    'com.example.mod:h1',
    'com.example.mod:h2',
    'local:request-header:1',
    'local:url-path:1',
  ])

  for (const fields of [
    { 'X-Debug': 'origin', 'X-Keep': 'stay' },
    ['X-Debug', 'origin', 'x-debug', 'duplicate', 'X-Keep', 'stay'],
  ]) {
    const stored = new Map([['x-debug', 'implicit']])
    const res = {
      removeHeader: (name) => stored.delete(name),
      writeHead: (status, result) => result,
    }
    engine.applyResponseRules(res, planned.response, entry)
    const headers = res.writeHead(200, fields)
    assert.deepEqual(
      headers,
      Array.isArray(fields) ? ['X-Keep', 'stay'] : { 'X-Keep': 'stay' },
    )
    assert.equal(stored.has('x-debug'), false)
  }

  // A bundle containing a non-module source must fail closed.
  engine.close()
  fs.unlinkSync(reqFile)
  fs.unlinkSync(pathFile)
  fs.writeFileSync(
    modFile,
    JSON.stringify({
      version: 1,
      profileUid: 'prof-a',
      revision: 3,
      request: [
        {
          id: 'spoof',
          source: 'local',
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Custom-Spoof',
          value: '1',
        },
      ],
      response: [],
      path: [],
      body: [],
    }),
  )
  const rejectedEngine = createRewriteEngine({
    dataDir: dir,
    hosts: [host],
    strip: () => {},
  })
  t.after(() => rejectedEngine.close())
  assert.deepEqual(
    rejectedEngine.plan({ url: '/v1', method: 'GET' }, authority),
    {
      request: [],
      response: [],
      body: [],
      pathTarget: null,
    },
  )
})

test('terminal local responses verify blob integrity, supersede forwarding and keep local header overrides', (t) => {
  const { createHash } = require('node:crypto')
  const { EMPTY_SHA256 } = require('./local-response.cjs')
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-local-resp-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const blobsDir = path.join(dir, 'approved-blobs')
  fs.mkdirSync(blobsDir, { recursive: true })
  const modFile = path.join(dir, 'compiled-module-rules.json')
  const respFile = path.join(dir, 'response-header-rule.json')
  const pathFile = path.join(dir, 'url-path-rule.json')

  const payload = Buffer.from('{"mock":"v1"}', 'utf8')
  const sha = createHash('sha256').update(payload).digest('hex')
  fs.writeFileSync(path.join(blobsDir, sha), payload)

  fs.writeFileSync(
    modFile,
    JSON.stringify({
      version: 1,
      profileUid: 'prof-a',
      revision: 4,
      request: [
        {
          id: 'com.example.mod:req',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Custom-Mod',
          value: '1',
        },
      ],
      response: [
        {
          id: 'com.example.mod:res',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Mod-Extra',
          value: 'skip',
        },
      ],
      path: [
        {
          id: 'com.example.mod:url',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          target: '/changed',
        },
      ],
      body: [
        {
          id: 'com.example.mod:body',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          search: 'v1',
          value: 'mutated',
        },
      ],
      local: [
        {
          id: 'com.example.mod:map-1',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          status: 201,
          contentType: 'application/json; charset=utf-8',
          headers: [
            ['X-Mock', 'module-default'],
            ['X-Origin-Note', 'local'],
          ],
          bodySha256: sha,
          bodyLen: payload.length,
        },
        {
          id: 'com.example.mod:mock-2',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '/v1',
          status: 200,
          contentType: 'text/plain; charset=utf-8',
          bodySha256: sha,
          bodyLen: payload.length,
        },
        {
          id: 'com.example.mod:empty-204',
          source: 'module:com.example.mod',
          enabled: true,
          host,
          path: '',
          regex: '^https://api\\.example\\.test/v1/empty$',
          method: 'DELETE',
          status: 204,
          bodySha256: EMPTY_SHA256,
          bodyLen: 0,
        },
      ],
    }),
  )
  fs.writeFileSync(
    respFile,
    JSON.stringify({
      version: 2,
      rules: [
        {
          enabled: true,
          host,
          path: '/v1',
          header: 'X-Mock',
          value: 'local-override',
        },
      ],
    }),
  )
  fs.writeFileSync(
    pathFile,
    JSON.stringify({
      version: 2,
      rules: [{ enabled: true, host, path: '/v1', target: '/local-forward' }],
    }),
  )

  const engine = createRewriteEngine({
    dataDir: dir,
    hosts: [host],
    strip: () => {},
  })
  t.after(() => engine.close())

  const planned = engine.plan({ url: '/v1?keep=1', method: 'GET' }, authority)
  assert.equal(planned.localResponse?.id, 'com.example.mod:map-1')
  assert.deepEqual(planned.request, [])
  assert.deepEqual(planned.body, [])
  assert.equal(planned.pathTarget, null)
  assert.deepEqual(
    planned.response.map((r) => r.id),
    ['local:response-header:1'],
  )

  for (const method of ['GET', 'HEAD']) {
    let statusOut = 0,
      headersOut = [],
      bodyOut = null
    const entry = { matchedRuleIds: [] }
    const res = {
      removeHeader() {},
      writeHead(s, h) {
        statusOut = s
        headersOut = h
      },
      end(b) {
        bodyOut = b ?? null
      },
    }
    engine.applyResponseRules(res, planned.response, entry)
    engine.sendLocalResponse(
      { url: '/v1', method, resume() {}, on() {} },
      res,
      planned.localResponse,
      entry,
    )
    assert.equal(statusOut, 201)
    assert.equal(entry.localRule, true)
    assert.deepEqual(entry.matchedRuleIds, [
      'com.example.mod:map-1',
      'local:response-header:1',
    ])
    const map = new Map()
    for (let i = 0; i + 1 < headersOut.length; i += 2)
      map.set(headersOut[i].toLowerCase(), headersOut[i + 1])
    assert.equal(map.get('content-type'), 'application/json; charset=utf-8')
    assert.equal(map.get('content-length'), String(payload.length))
    assert.equal(map.get('x-mock'), 'local-override')
    assert.equal(map.get('x-origin-note'), 'local')
    assert.equal(map.has('x-mod-extra'), false)
    assert.deepEqual(bodyOut, method === 'HEAD' ? null : payload)
  }

  const plan204 = engine.plan({ url: '/v1/empty', method: 'DELETE' }, authority)
  let status204 = 0,
    headers204 = [],
    body204 = 'unset'
  engine.sendLocalResponse(
    { url: '/v1/empty', method: 'DELETE', resume() {}, on() {} },
    {
      writeHead(s, h) {
        status204 = s
        headers204 = h
      },
      end(b) {
        body204 = b ?? null
      },
    },
    plan204.localResponse,
    { matchedRuleIds: [] },
  )
  assert.equal(status204, 204)
  assert.equal(body204, null)
  assert.ok(!headers204.some((k) => /^content-(?:type|length)$/i.test(k)))
  assert.equal(engine.counts().localHits, 3)
  assert.deepEqual(
    engine.diagnostics().find((d) => d.phase === 'local-response'),
    {
      phase: 'local-response',
      revision: 4,
      activeRules: 3,
      error: null,
      ruleHits: {
        'com.example.mod:map-1': 2,
        'com.example.mod:mock-2': 0,
        'com.example.mod:empty-204': 1,
      },
    },
  )

  // Tampering with the approved blob fails closed on reload.
  engine.close()
  fs.writeFileSync(
    path.join(blobsDir, sha),
    Buffer.from('{"mock":"tampered"}', 'utf8'),
  )
  const tampered = createRewriteEngine({
    dataDir: dir,
    hosts: [host],
    strip: () => {},
  })
  t.after(() => tampered.close())
  assert.equal(
    tampered.plan({ url: '/v1', method: 'GET' }, authority).localResponse,
    undefined,
  )
  assert.equal(
    tampered.diagnostics().find((d) => d.phase === 'local-response')?.error,
    'INVALID_MODULE_BUNDLE',
  )
})
