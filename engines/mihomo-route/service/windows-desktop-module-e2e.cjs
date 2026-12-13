'use strict'

const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { execFileSync } = require('node:child_process')
const { setTimeout: sleep } = require('node:timers/promises')
const { isDeepStrictEqual } = require('node:util')
const { fakeAddress } = require('../../whistle/windows-tun-lab.cjs')

// JSON is accepted as YAML, but compact fixtures can exceed the native
// 2048-byte per-line limit as the manifest grows. Keep the production
// limits intact and fail immediately with a clear fixture error.
function writeFixtureManifest(file, manifest) {
  const text = JSON.stringify(manifest, null, 2) + '\n'
  assert.ok(Buffer.byteLength(text) <= 65536, 'fixture manifest exceeds 64 KiB')
  for (const line of text.split('\n')) {
    assert.ok(
      Buffer.byteLength(line) <= 2048,
      'fixture manifest line exceeds 2048 bytes',
    )
  }
  fs.writeFileSync(file + '.tmp', text)
  fs.renameSync(file + '.tmp', file)
}

function writeModuleManifest(file, selected, version, changes) {
  writeFixtureManifest(file, {
    kind: 'netverge-module',
    schema: 1,
    id: 'com.example.desktop-approval',
    name: 'Desktop Approval Fixture',
    version,
    rewrite: changes.map(([id, type, action]) => ({
      id,
      type,
      match: { host: selected, path: '/demo' },
      action,
    })),
  })
}

async function verifyReadOnlySubscription({
  app,
  manifest,
  mitm,
  until,
  automation,
}) {
  const { createHash } = require('node:crypto')
  const digest = (bytes) => createHash('sha256').update(bytes).digest('hex')
  const revision = process.env.GITHUB_SHA
  const repo = process.env.GITHUB_REPOSITORY
  assert.match(revision, /^[0-9a-f]{40}$/)
  assert.match(repo, /^[\w.-]+\/[\w.-]+$/)
  const fixture =
    'engines/mihomo-route/service/fixtures/subscription-preview.yaml'
  const source =
    'https://raw.githubusercontent.com/' + repo + '/' + revision + '/' + fixture
  const manifestSha = digest(
    execFileSync('git', ['show', revision + ':' + fixture]),
  )
  const approved = JSON.parse(
    fs.readFileSync(
      path.join(mitm, 'module-approvals', 'desktop-fixture.json'),
      'utf8',
    ),
  ).modules['com.example.desktop-approval'].approved_sha256
  assert.match(approved, /^[0-9a-f]{64}$/)
  const snapshot = (node) => {
    if (!fs.existsSync(node)) return null
    if (fs.statSync(node).isFile()) return digest(fs.readFileSync(node))
    return Object.fromEntries(
      fs
        .readdirSync(node)
        .sort()
        .map((name) => [name, snapshot(path.join(node, name))]),
    )
  }
  const state = () => [
    snapshot(path.resolve(path.dirname(manifest), '../..')),
    snapshot(path.join(mitm, 'module-approvals')),
    snapshot(path.join(mitm, 'approved-blobs')),
    snapshot(path.join(mitm, 'compiled-module-rules.json')),
  ]
  const before = state()
  assert.ok(before[3], 'expected an active compiled module')
  await until(
    'open read-only subscription dialog',
    () => automation(app, 'OpenSubscription') === 'OK',
  )
  assert.deepEqual(state(), before)
  const submit = (url) =>
    until(
      'submit explicit manifest URL',
      () =>
        automation(app, 'FetchSubscription', undefined, undefined, url) ===
        'DISPATCHED',
    )
  const read = () => JSON.parse(automation(app, 'ReadSubscription') || '[]')
  await submit(source)
  const names = await until(
    'display remote revision and approved baseline',
    () => {
      const items = read()
      return items.includes('Manifest SHA256: ' + manifestSha) && items
    },
  )
  assert.ok(names.includes('Approved module SHA256: ' + approved))
  assert.deepEqual(
    [
      ...new Set(names.filter((s) => /^(Added|Removed|Changed): /.test(s))),
    ].sort(),
    [
      'Added: local-response/preview-asset',
      'Added: script/preview-note',
      'Changed: response-header/res-init',
    ],
  )
  for (const asset of [
    'assets/subscription-preview.json',
    'scripts/subscription-preview.js',
  ]) {
    assert.ok(names.includes('Not downloaded: ' + asset))
  }
  assert.deepEqual(
    state(),
    before,
    'successful preview changed profile or approvals',
  )
  await submit(source.replace(/\.yaml$/, '-absent.yaml'))
  const failed = await until(
    'report missing subscription without retaining stale diff',
    () => {
      const items = read()
      return items.includes('Subscription source returned HTTP 404') && items
    },
  )
  assert.ok(!failed.some((s) => s.startsWith('Manifest SHA256: ')))
  await until(
    'dismiss subscription preview',
    () => automation(app, 'CloseSubscription') === 'OK',
  )
  await until(
    'local edit remains pending',
    () => automation(app, 'ModuleUpdatePending', '1.1') === 'OK',
  )
  assert.deepEqual(
    state(),
    before,
    'failed or dismissed preview changed profile or approvals',
  )
}

async function verifyModuleApproval({
  app,
  manifest,
  mitm,
  netFixture,
  temp,
  dnsPort,
  selected,
  advancedModule,
  until,
  automation,
}) {
  const probe = (expected) => {
    execFileSync(
      process.execPath,
      [netFixture, 'probe', temp, String(dnsPort), 'enabled', expected],
      { stdio: 'inherit', timeout: 75000 },
    )
  }
  const assertEmptyRecent = () =>
    assert.equal(automation(app, 'RecentEmpty'), 'OK')

  await until(
    'discovered module awaiting approval',
    () => automation(app, 'ModulePending', '1.0') === 'OK',
  )
  probe('off')
  await until(
    'click Approve for discovered module',
    () => automation(app, 'ApproveModule', '1.0') === 'OK',
  )
  await until(
    'module is active',
    () => automation(app, 'ModuleActive', '1.0') === 'OK',
  )
  await sleep(1200)
  probe('on')
  console.log(
    'PASS: desktop module approval enabled the scoped rewrite over TUN/TLS',
  )

  const updatedActions = advancedModule
    ? [
        ['req-rm', 'request-header', { remove: ['X-Custom-NetVerge-Test'] }],
        ['res-rm', 'response-header', { remove: ['X-NetVerge-Test'] }],
        ['url-rm', 'url', { 'remove-query': ['debug'] }],
        [
          'body-whole',
          'response-body',
          {
            search: '{"marker":"netverge-windows-tun-origin","path":"/demo"}',
            replace: '{"marker":"netverge-body-rewritten","path":"/demo"}',
            'match-whole': true,
          },
        ],
      ]
    : [
        [
          'res-set',
          'response-header',
          { set: { 'X-NetVerge-Test': 'override' } },
        ],
      ]
  writeModuleManifest(manifest, selected, '1.1', updatedActions)
  await until(
    'refresh module list after a manifest edit',
    () => automation(app, 'RefreshMitm') === 'OK',
  )
  await until(
    'updated module awaiting approval',
    () => automation(app, 'ModuleUpdatePending', '1.1') === 'OK',
  )
  if (advancedModule)
    await verifyReadOnlySubscription({ app, manifest, mitm, until, automation })
  probe(advancedModule ? 'module-pending' : 'on')
  if (advancedModule)
    console.log(
      'PASS: HTTPS subscription preview showed the approved-baseline diff, left assets unverified and preserved active bytes and TLS behavior after refresh failure and dismissal',
    )
  await until(
    'click Approve for updated module',
    () => automation(app, 'ApproveModule', '1.1') === 'OK',
  )
  await until(
    'updated module is active',
    () => automation(app, 'ModuleActive', '1.1') === 'OK',
  )
  await sleep(1200)
  probe(advancedModule ? 'module-remove' : 'multi-override')
  if (!advancedModule) {
    console.log(
      'PASS: editing the manifest preserved the approved rewrite until the update was approved',
    )
    return
  }
  console.log(
    'PASS: approved module removed both headers and selected query parameters only on the matched request',
  )
  probe('body-whole')
  console.log(
    'PASS: a whole-body rule rewrote the exact gzip payload and preserved the one-byte variant',
  )

  const profileRoot = path.resolve(path.dirname(manifest), '../..')
  const assetFile = path.join(profileRoot, 'assets', 'mock.json')
  fs.mkdirSync(path.dirname(assetFile), { recursive: true })
  fs.writeFileSync(
    assetFile,
    '{"marker":"netverge-map-local-v1","path":"/demo"}',
  )
  writeModuleManifest(manifest, selected, '1.2', [
    ['url-forward', 'url', { replace: '/changed' }],
    [
      'req-set',
      'request-header',
      { set: { 'X-Custom-NetVerge-Test': 'rewritten' } },
    ],
    [
      'map-first',
      'map-local',
      {
        status: 201,
        file: 'assets/mock.json',
        headers: { 'X-NetVerge-Test': 'map-local' },
      },
    ],
    [
      'mock-second',
      'mock',
      {
        status: 200,
        'content-type': 'application/json; charset=utf-8',
        body: '{"marker":"shadowed","path":"/demo"}',
      },
    ],
  ])
  await until(
    'refresh module list after adding map-local',
    () => automation(app, 'RefreshMitm') === 'OK',
  )
  await until(
    'map-local module awaiting approval',
    () => automation(app, 'ModuleUpdatePending', '1.2') === 'OK',
  )
  await until(
    'approve map-local module',
    () => automation(app, 'ApproveModule', '1.2') === 'OK',
  )
  await until(
    'map-local module active',
    () => automation(app, 'ModuleActive', '1.2') === 'OK',
  )
  await sleep(1200)
  probe('map-local-v1')
  console.log(
    'PASS: map-local took terminal precedence with zero upstream origin HTTP request',
  )

  // Editing only the referenced workspace asset must mark UpdatePending while keeping approved v1 bytes active.
  fs.writeFileSync(
    assetFile,
    '{"marker":"netverge-map-local-v2","path":"/demo"}',
  )
  await until(
    'refresh module list after editing map-local asset',
    () => automation(app, 'RefreshMitm') === 'OK',
  )
  await until(
    'asset edit marks module UpdatePending',
    () => automation(app, 'ModuleUpdatePending', '1.2') === 'OK',
  )
  probe('map-local-v1')
  await until(
    'approve updated map-local asset',
    () => automation(app, 'ApproveModule', '1.2') === 'OK',
  )
  await until(
    're-approved map-local module active',
    () => automation(app, 'ModuleActive', '1.2') === 'OK',
  )
  await sleep(1200)
  probe('map-local-v2')
  console.log(
    'PASS: unapproved asset edit preserved v1 bytes until re-approval committed v2',
  )
  await until(
    'open recent requests for JSON preview',
    () => automation(app, 'OpenPreviewPanel') === 'OK',
  )
  // Old map-local probes have the same method/path/status. Start with an
  // empty inspector so the details button identifies the new captured row.
  await until(
    'clear old requests before capture',
    () => automation(app, 'ClearRecent') === 'OK',
  )
  await sleep(2500)
  assertEmptyRecent()
  await until(
    'arm one-shot JSON response preview',
    () => automation(app, 'ArmPreview') === 'OK',
  )
  probe('map-local-v2')
  await until(
    'inspect captured local JSON response',
    () => automation(app, 'PreviewCaptured') === 'OK',
  )
  await until(
    'copy sanitized HAR from request details',
    () => automation(app, 'CopyHar') === 'OK',
  )
  const exportedHar = automation(app, 'ReadExportClipboard')
  const clipboardHar = JSON.parse(exportedHar)
  const { entries } = clipboardHar.log
  assert.equal(
    entries.length,
    1,
    'clipboard HAR must contain only the selected request',
  )
  const [exported] = entries
  assert.equal(exported.request.url, 'https://api.example.test/demo')
  assert.equal(exported.response.status, 201)
  assert.equal(exported._netverge.localResponse, true)
  assert.ok(
    !Object.hasOwn(exported.response.content, 'text'),
    'clipboard HAR must omit the response body',
  )
  const hasSingleResponseHeader = (name, value) => {
    const matches = exported.response.headers.filter(
      (header) => header.name.toLowerCase() === name,
    )
    return matches.length === 1 && matches[0].value === value
  }
  assert.ok(
    hasSingleResponseHeader(
      'content-length',
      String(fs.statSync(assetFile).size),
    ),
    'clipboard HAR must retain the asset byte length',
  )
  assert.ok(
    hasSingleResponseHeader('x-netverge-test', '[redacted]'),
    'clipboard HAR must redact the custom response header',
  )
  assert.ok(
    !/netverge-map-local-v2|origin-sensitive-secret|client-sensitive-secret/.test(
      exportedHar,
    ),
    'HAR leaked response preview or credential',
  )
  const exportDir = fs.mkdtempSync(path.join(temp, 'har-export-'))
  const chooseHarFile = async (action, file) => {
    await until(
      'open the HAR save dialog',
      () => automation(app, 'OpenHarSave') === 'DISPATCHED',
    )
    await until(
      action + ' in the native dialog',
      () => automation(app, action, undefined, file) === 'OK',
    )
  }
  await chooseHarFile('CancelHarSave', path.join(exportDir, 'cancelled.har'))
  await until(
    'return to inspector without a save notice',
    () => automation(app, 'HarSaveCancelled') === 'OK',
  )
  assert.deepEqual(
    fs.readdirSync(exportDir),
    [],
    'cancelling HAR export must leave the destination empty',
  )

  const savedPath = path.join(exportDir, 'selected.har')
  await chooseHarFile('ConfirmHarSave', savedPath)
  await until(
    'desktop reports the HAR was saved',
    () => automation(app, 'HarSaveComplete') === 'OK',
  )
  assert.deepEqual(fs.readdirSync(exportDir), ['selected.har'])
  const savedHar = JSON.parse(fs.readFileSync(savedPath, 'utf8'))
  assert.ok(
    isDeepStrictEqual(savedHar, clipboardHar),
    'saved HAR must match the sanitized clipboard document',
  )
  console.log(
    'PASS: native HAR save cancelled without a file, then saved only the selected sanitized document',
  )

  await until(
    'copy sanitized cURL from request details',
    () => automation(app, 'CopyCurl') === 'OK',
  )
  assert.equal(
    automation(app, 'ReadExportClipboard'),
    "curl.exe --disable --globoff --path-as-is --request 'GET' --url 'https://api.example.test/demo'",
  )
  console.log(
    'PASS: desktop copied sanitized HAR metadata and a Windows cURL template; response preview and credentials omitted',
  )
  // The disposable runner uses an isolated TUN range and DNS listener, not
  // system DNS hijacking. Map only the fixture host to its verified fake IP
  // for the real native app resolver, then restore the exact hosts file.
  assert.equal(process.env.GITHUB_ACTIONS, 'true')
  const fakeIp = await fakeAddress(dnsPort, selected)
  const hostsFile = path.join(
    process.env.SystemRoot,
    'System32',
    'drivers',
    'etc',
    'hosts',
  )
  const originalHosts = fs.readFileSync(hostsFile)
  assert.ok(!originalHosts.toString('utf8').includes(selected))
  try {
    fs.appendFileSync(hostsFile, '\r\n' + fakeIp + ' ' + selected + '\r\n')
    execFileSync('ipconfig.exe', ['/flushdns'], {
      stdio: 'ignore',
      timeout: 15000,
    })
    const originLog = path.join(temp, 'origin-requests')
    const exitLog = path.join(temp, 'exit-observations')
    const beforeOrigin = fs.readFileSync(originLog, 'utf8')
    const beforeExit = fs.readFileSync(exitLog, 'utf8')
    await until(
      'show explicit replay confirmation',
      () => automation(app, 'ReplayPrepare') === 'OK',
    )
    assert.equal(
      fs.readFileSync(exitLog, 'utf8'),
      beforeExit,
      'replay preparation must not send traffic',
    )
    await until(
      'confirm one native replay',
      () => automation(app, 'ReplayConfirm') === 'DISPATCHED',
    )
    await until(
      'replay result status',
      () => automation(app, 'ReplayComplete') === 'OK',
    )
    assert.equal(
      fs.readFileSync(exitLog, 'utf8'),
      beforeExit + selected + ':443\n',
      'replay must take original route exactly once',
    )
    assert.equal(
      fs.readFileSync(originLog, 'utf8'),
      beforeOrigin,
      'map-local replay must not send an upstream HTTP request',
    )
    console.log(
      'PASS: explicit native replay used the original TUN exit exactly once and returned the local HTTP 201 response',
    )
  } finally {
    fs.writeFileSync(hostsFile, originalHosts)
    execFileSync('ipconfig.exe', ['/flushdns'], {
      stdio: 'ignore',
      timeout: 15000,
    })
  }
  await until(
    'clear preview and recent requests',
    () => automation(app, 'ClearRecent') === 'OK',
  )
  await sleep(2500)
  assertEmptyRecent()
  console.log(
    'PASS: opt-in JSON preview observed final local response; clear discarded the session preview',
  )

  // Exercise the current package's consent UI separately from rewrite approval.
  const scriptRel = 'scripts/consent.js'
  const scriptFile = path.join(profileRoot, ...scriptRel.split('/'))
  fs.mkdirSync(path.dirname(scriptFile), { recursive: true })
  fs.writeFileSync(
    scriptFile,
    [
      'if ($script.type !== "http-request" || !$script.name.endsWith(":consent") || $script.binaryBodyMode || $environment.system !== "Windows") throw 1;',
      'if (!/^[a-f0-9-]{36}$/.test($request.id) || !/^[a-f0-9-]{36}$/.test($script.sessionID) || $script.startTime <= 0) throw 2;',
      '$done({body: $request.body === "pair-check" ? $request.id + ":" + $script.sessionID : $request.body + "!",headers:{"X-Custom-Script":"request"}});',
    ].join('\n'),
  )
  const metadataRel = 'scripts/metadata-consent.js'
  const metadataFile = path.join(profileRoot, ...metadataRel.split('/'))
  fs.writeFileSync(
    metadataFile,
    'if ("body" in $request || Object.keys($request.headers).length) throw 1; $done({headers:{"X-Custom-Script":"metadata"}});\n',
  )
  const emptyRel = 'scripts/empty-response-consent.js'
  const emptyFile = path.join(profileRoot, ...emptyRel.split('/'))
  fs.writeFileSync(
    emptyFile,
    'if ("body" in $response || Object.keys($response.headers).length || ![200,204,205,304].includes($response.status)) throw 1; $done({headers:{"X-Custom-Script":"metadata-response"}});\n',
  )
  const responseRel = 'scripts/response-consent.js'
  const responseFile = path.join(profileRoot, ...responseRel.split('/'))
  fs.writeFileSync(
    responseFile,
    [
      'if ($script.type !== "http-response" || $script.binaryBodyMode || $environment.system !== "Windows") throw 1;',
      'if (!/^[a-f0-9-]{36}$/.test($request.id) || !/^[a-f0-9-]{36}$/.test($script.sessionID)) throw 2;',
      'if ($request.method === "POST") {',
      '  const [id,session] = $response.body.split(":");',
      '  if (!$script.name.endsWith(":pair-response") || id !== $request.id || !/^[a-f0-9-]{36}$/.test(session) || session === $script.sessionID) throw 3;',
      '  $done({body:"pair-ok",headers:{"X-Custom-Script":"response"}});',
      '} else { if (!$script.name.endsWith(":response-consent")) throw 4; $done({body:$response.body+"!",headers:{"X-Custom-Script":"response"}}); }',
    ].join('\n'),
  )
  const withScript = JSON.parse(fs.readFileSync(manifest, 'utf8'))
  withScript.version = '1.3'
  withScript.scripts = [
    {
      id: 'consent',
      type: 'http-request',
      match: {
        host: selected,
        path: '/script-body',
        method: 'POST',
        regex:
          '^https://api\\.example\\.test/script-body(?:\\?(?:go|pair)=1)?$',
      },
      script: scriptRel,
      'requires-body': true,
      'max-size': 1024,
      timeout: 1,
    },
    {
      id: 'response-consent',
      type: 'http-response',
      match: {
        host: selected,
        path: '/script-response',
        method: 'GET',
        regex: '^https://api\\.example\\.test/script-response(?:\\?[^s].*)?$',
      },
      script: responseRel,
      'requires-body': true,
      'max-size': 1024,
      timeout: 1,
    },
    {
      id: 'pair-response',
      type: 'http-response',
      match: {
        host: selected,
        path: '/script-body',
        method: 'POST',
        regex: '^https://api\\.example\\.test/script-body\\?pair=1$',
      },
      script: responseRel,
      'requires-body': true,
      'max-size': 1024,
      timeout: 1,
    },
    {
      id: 'metadata-consent',
      type: 'http-request',
      match: {
        host: selected,
        path: '/script-header',
        regex: '^https://api\\.example\\.test/script-header$',
      },
      script: metadataRel,
      'requires-body': false,
      timeout: 1,
    },
    {
      id: 'empty-response-consent',
      type: 'http-response',
      match: { host: selected, path: '/script-empty-response' },
      script: emptyRel,
      'requires-body': false,
      timeout: 1,
    },
  ]
  writeFixtureManifest(manifest, withScript)
  await until(
    'refresh module script fixture',
    () => automation(app, 'RefreshMitm') === 'OK',
  )
  await until(
    'script fixture pending approval',
    () => automation(app, 'ModuleUpdatePending', '1.3') === 'OK',
  )
  await until(
    'approve pinned script fixture',
    () => automation(app, 'ApproveModule', '1.3') === 'OK',
  )
  await until(
    'script fixture active',
    () => automation(app, 'ModuleActive', '1.3') === 'OK',
  )
  await until(
    'module approval does not grant script consent',
    () => automation(app, 'ScriptNotGranted') === 'OK',
  )
  probe('script-off')
  probe('response-script-off')
  await until(
    'open separate consent dialog',
    () => automation(app, 'ScriptReview') === 'OK',
  )
  await until(
    'cancel consent dialog',
    () => automation(app, 'ScriptCancel') === 'OK',
  )
  await until(
    'reopen consent dialog',
    () => automation(app, 'ScriptReview') === 'OK',
  )
  await until(
    'confirm session consent',
    () => automation(app, 'ScriptAuthorize') === 'DISPATCHED',
  )
  await until(
    'session consent granted',
    () => automation(app, 'ScriptGranted') === 'OK',
  )
  probe('script-on')
  probe('response-script-on')
  probe('map-local-v2')
  await until(
    'revoke session consent',
    () => automation(app, 'ScriptRevoke') === 'DISPATCHED',
  )
  await until(
    'session consent revoked',
    () => automation(app, 'ScriptNotGranted') === 'OK',
  )
  probe('script-off')
  probe('response-script-off')
  await until(
    'open consent for revision test',
    () => automation(app, 'ScriptReview') === 'OK',
  )
  await until(
    'grant before revision test',
    () => automation(app, 'ScriptAuthorize') === 'DISPATCHED',
  )
  await until(
    'revision test consent granted',
    () => automation(app, 'ScriptGranted') === 'OK',
  )
  fs.writeFileSync(scriptFile, 'while(true){}\n')
  fs.writeFileSync(responseFile, 'while(true){}\n')
  fs.writeFileSync(metadataFile, 'while(true){}\n')
  fs.writeFileSync(emptyFile, 'while(true){}\n')
  probe('script-off')
  probe('response-script-off')
  await until(
    'refresh edited script',
    () => automation(app, 'RefreshMitm') === 'OK',
  )
  await until(
    'edited script requires module approval',
    () => automation(app, 'ModuleUpdatePending', '1.3') === 'OK',
  )
  await until(
    'approve new script revision',
    () => automation(app, 'ApproveModule', '1.3') === 'OK',
  )
  await until(
    'new revision requires fresh consent',
    () => automation(app, 'ScriptNotGranted') === 'OK',
  )
  await until(
    'open consent before restart',
    () => automation(app, 'ScriptReview') === 'OK',
  )
  await until(
    'grant consent before restart',
    () => automation(app, 'ScriptAuthorize') === 'DISPATCHED',
  )
  await until(
    'consent granted before restart',
    () => automation(app, 'ScriptGranted') === 'OK',
  )
  probe('script-off')
  probe('response-script-off') // approved infinite loop must forward original on timeout
  console.log(
    'PASS: request and response scripts: approval, cancel, grant, revoke, source edit and timeout tested on real HTTP traffic',
  )
}

async function verifyCompiledModuleBundle({
  mitm,
  file,
  selected,
  sha256,
  netFixture,
  temp,
  dnsPort,
}) {
  const probe = (expected) => {
    execFileSync(
      process.execPath,
      [netFixture, 'probe', temp, String(dnsPort), 'enabled', expected],
      { stdio: 'inherit', timeout: 75000 },
    )
  }
  const moduleBundleFile = path.join(mitm, 'compiled-module-rules.json')
  const modRule = (value) => ({
    id: 'com.example.debug:resp',
    source: 'module:com.example.debug',
    enabled: true,
    host: selected,
    path: '',
    regex: '^https://api\\.example\\.test/demo$',
    header: 'X-NetVerge-Test',
    value,
  })
  fs.writeFileSync(
    moduleBundleFile + '.tmp',
    JSON.stringify({
      version: 1,
      profileUid: 'desktop-fixture',
      revision: 1,
      request: [],
      response: [modRule('1')],
      path: [],
      body: [],
    }),
  )
  fs.renameSync(moduleBundleFile + '.tmp', moduleBundleFile)
  await sleep(1200)
  probe('on')
  console.log(
    'PASS: compiled module rewrite bundle applied over Windows TUN and native TLS',
  )

  fs.writeFileSync(
    moduleBundleFile + '.tmp',
    JSON.stringify({
      version: 1,
      profileUid: 'desktop-fixture',
      revision: 2,
      request: [],
      response: [modRule('module-shadowed')],
      path: [],
      body: [],
    }),
  )
  fs.renameSync(moduleBundleFile + '.tmp', moduleBundleFile)
  fs.writeFileSync(
    file + '.tmp',
    JSON.stringify({
      version: 2,
      rules: [
        {
          enabled: true,
          host: selected,
          path: '/demo',
          header: 'X-NetVerge-Test',
          value: '1',
        },
      ],
    }),
  )
  fs.renameSync(file + '.tmp', file)
  await sleep(1200)
  probe('on')
  console.log(
    'PASS: local rewrite rule retained precedence over conflicting module rule',
  )

  const mockPayload = Buffer.from(
    '{"marker":"netverge-inline-mock","path":"/demo"}',
    'utf8',
  )
  const mockSha = sha256(mockPayload)
  const blobsDir = path.join(mitm, 'approved-blobs')
  fs.mkdirSync(blobsDir, { recursive: true })
  fs.writeFileSync(path.join(blobsDir, mockSha), mockPayload)
  fs.writeFileSync(
    moduleBundleFile + '.tmp',
    JSON.stringify({
      version: 1,
      profileUid: 'desktop-fixture',
      revision: 3,
      request: [],
      response: [],
      path: [
        {
          id: 'com.example.debug:url',
          source: 'module:com.example.debug',
          enabled: true,
          host: selected,
          path: '/demo',
          target: '/changed',
        },
      ],
      body: [],
      local: [
        {
          id: 'com.example.debug:mock',
          source: 'module:com.example.debug',
          enabled: true,
          host: selected,
          path: '/demo',
          status: 200,
          contentType: 'application/json; charset=utf-8',
          headers: [['X-NetVerge-Test', 'module-shadowed']],
          bodySha256: mockSha,
          bodyLen: mockPayload.length,
        },
      ],
    }),
  )
  fs.renameSync(moduleBundleFile + '.tmp', moduleBundleFile)
  await sleep(1200)
  probe('mock-local-override')
  console.log(
    'PASS: terminal local response suppressed upstream origin request and kept local header override',
  )
  fs.unlinkSync(moduleBundleFile)
  fs.rmSync(blobsDir, { recursive: true, force: true })
  fs.unlinkSync(file)
}

module.exports = {
  writeModuleManifest,
  verifyModuleApproval,
  verifyCompiledModuleBundle,
}
