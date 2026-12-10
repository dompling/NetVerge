import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { promoteStagedUpdater } from '../staged-updater-gate.mjs'

const root = fs.mkdtempSync(join(tmpdir(), 'netverge-promotion-'))
after(() => fs.rmSync(root, { recursive: true, force: true }))
const cli = process.env.TAURI_FIXTURE_CLI
assert.ok(cli, 'The runner must supply an exact Tauri test CLI')
const policy = {
  version: '2.0.0',
  assetBase: 'https://release-fixture.invalid/download/2.0.0/',
  targets: {
    'windows-x86_64': 'netverge-win-x64.exe',
    'windows-aarch64': 'netverge-win-arm64.exe',
    'darwin-x86_64': 'netverge-mac-x64.app.tar.gz',
    'darwin-aarch64': 'netverge-mac-arm64.app.tar.gz',
  },
}
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex')
const pass = 'disposable-release-fixture-pass'
function run(exe, args, opts = {}) {
  return spawnSync(exe, args, { timeout: 45000, windowsHide: true, stdio: 'ignore', ...opts })
}
function tauri(args, env = process.env) {
  const result = run(process.execPath, [cli, 'signer', ...args], { env })
  assert.equal(result.status, 0, 'Tauri fixture command failed: ' + args[0])
}
const keyFile = join(root, 'fixture-key')
const wrongKey = join(root, 'unrelated-key')
for (const file of [keyFile, wrongKey]) {
  tauri(['generate', '--ci', '--password', pass, '--write-keys', file])
}
const rawPub = (path) => Buffer.from(fs.readFileSync(path + '.pub', 'utf8').trim(), 'base64')
const pin = join(root, 'fixture-public.minisign')
const wrongPin = join(root, 'unrelated-public.minisign')
fs.writeFileSync(pin, rawPub(keyFile))
fs.writeFileSync(wrongPin, rawPub(wrongKey))
const key = fs.readFileSync(keyFile, 'utf8').trim()
const results = {}
const platforms = {}
const bytes = new Map()
const files = Object.entries(policy.targets)
for (const [id, file] of files) {
  const path = join(root, file)
  fs.writeFileSync(path, 'synthetic fixture bundle for ' + id + '\n')
  bytes.set(file, fs.readFileSync(path))
  tauri(['sign', '--app-version', policy.version, path], {
    ...process.env,
    TAURI_SIGNING_PRIVATE_KEY: key,
    TAURI_SIGNING_PRIVATE_KEY_PASSWORD: pass,
  })
  platforms[id] = {
    url: policy.assetBase + file,
    signature: fs.readFileSync(path + '.sig', 'utf8').trim(),
  }
  results[id] = 'success'
}
const windows = 'windows-x86_64'
const mac = 'darwin-aarch64'
const candidate = { result: 'success', results, manifest: { version: policy.version, platforms } }
function actualVerifier({ file, bundle, envelope, version }, pinnedKey = pin) {
  const work = fs.mkdtempSync(join(root, 'verify-'))
  try {
    const payload = join(work, file)
    const signature = join(work, 'signature.minisig')
    fs.writeFileSync(payload, bundle)
    fs.writeFileSync(signature, envelope)
    const verification = run('minisign', ['-V', '-q', '-m', payload, '-p', pinnedKey, '-x', signature])
    if (verification.status !== 0) return false
    const lines = envelope.toString('utf8').trimEnd().split(/\r?\n/)
    if (lines.length !== 4 || !lines[2].startsWith('trusted comment: ')) return false
    const fields = lines[2].slice('trusted comment: '.length).split('\t')
    const versions = fields.filter((x) => x.startsWith('version:'))
    const filenames = fields.filter((x) => x.startsWith('file:'))
    return versions.length === 1 && versions[0] === 'version:' + version &&
      filenames.length === 1 && filenames[0] === 'file:' + file
  } finally {
    fs.rmSync(work, { recursive: true, force: true })
  }
}
function storage() {
  const channel = fs.mkdtempSync(join(root, 'channel-'))
  const active = join(channel, 'active.json')
  const oldAssets = join(channel, 'old-bundle.bin')
  const previousManifest = '{ "version": "1.0.0", "old": true }\n'
  fs.writeFileSync(active, JSON.stringify({ tag: 'v1.0.0', manifest: previousManifest }) + '\n')
  fs.writeFileSync(oldAssets, 'existing installer: must not be removed\n')
  const snapshot = [fs.readFileSync(active), fs.readFileSync(oldAssets)]
  const names = fs.readdirSync(channel).sort()
  let activations = 0
  return {
    get activations() { return activations },
    readPointer: () => JSON.parse(fs.readFileSync(active, 'utf8')),
    assertUnchanged: () => {
      assert.equal(activations, 0)
      assert.deepEqual(fs.readdirSync(channel).sort(), names)
      assert.deepEqual(fs.readFileSync(active), snapshot[0])
      assert.deepEqual(fs.readFileSync(oldAssets), snapshot[1])
    },
    assertOldAssets: () => assert.deepEqual(fs.readFileSync(oldAssets), snapshot[1]),
    activate: (prepared) => {
      activations++
      const stagedPointer = join(channel, 'ready.tmp')
      fs.writeFileSync(stagedPointer, JSON.stringify({
        tag: 'v' + prepared.version,
        manifest: prepared.manifestJson,
        bundles: prepared.bundles,
      }), { flag: 'wx' })
      fs.renameSync(stagedPointer, active)
    },
  }
}
function go(box, overrides = {}) {
  return promoteStagedUpdater({
    policy,
    candidate: structuredClone(candidate),
    readBundle: (file) => bytes.get(file),
    verifyBundle: actualVerifier,
    activate: box.activate,
    ...overrides,
  })
}
function blocked(name, pattern, change) {
  test(name, () => {
    const box = storage()
    const c = structuredClone(candidate)
    const override = change(c) ?? {}
    assert.throws(() => go(box, { candidate: c, ...override }), pattern)
    box.assertUnchanged()
  })
}
blocked('cancelled candidate preserves the previous tag, manifest, and old assets', /did not succeed/, (c) => { c.result = 'cancelled' })
blocked('failed target preserves the previous channel', /did not succeed for darwin/, (c) => { c.results[mac] = 'failure' })
blocked('last bundle missing leaves the previous channel untouched', /Missing, empty/, () => ({
  readBundle: (file) => file === policy.targets[mac] ? undefined : bytes.get(file),
}))
blocked('missing target in manifest leaves the previous channel untouched', /target set/, (c) => { delete c.manifest.platforms[mac] })
blocked('unexpected manifest target leaves the previous channel untouched', /target set/, (c) => {
  c.manifest.platforms['linux-x86_64'] = c.manifest.platforms[windows]
})
blocked('foreign URL leaves the previous channel untouched', /Unexpected asset URL/, (c) => {
  c.manifest.platforms[windows].url = 'https://other-fixture.invalid/unexpected.exe'
})
blocked('malformed base64 signature leaves the previous channel untouched', /signature encoding/, (c) => {
  c.manifest.platforms[windows].signature = 'x!'
})
blocked('changed bundle bytes leave the previous channel untouched', /Signature or signed version/, () => ({
  readBundle: (file) => file === policy.targets[mac] ? Buffer.from('changed artifact') : bytes.get(file),
}))
blocked('wrong public key leaves the previous channel untouched', /Signature or signed version/, () => ({
  verifyBundle: (input) => actualVerifier(input, wrongPin),
}))
blocked('manifest version differing from the signed version leaves the previous channel untouched', /Signature or signed version/, (c) => {
  c.manifest.version = '3.0.0'
  return { policy: { ...policy, version: '3.0.0' } }
})
blocked('signed file swapped between platform slots leaves the previous channel untouched', /Signature or signed version/, (c) => {
  c.manifest.platforms[windows].signature = c.manifest.platforms[mac].signature
  return { readBundle: (file) => file === policy.targets[windows] ? bytes.get(policy.targets[mac]) : bytes.get(file) }
})
blocked('cancellation during verification leaves the previous channel untouched', /fixture cancelled/, () => {
  const controller = new AbortController()
  return {
    signal: controller.signal,
    verifyBundle: (input) => {
      const verified = actualVerifier(input)
      if (input.file === policy.targets[mac]) controller.abort(new Error('fixture cancelled'))
      return verified
    },
  }
})
test('complete signed candidate activates exactly once and keeps old artifacts', () => {
  const box = storage()
  go(box)
  assert.equal(box.activations, 1)
  const active = box.readPointer()
  assert.equal(active.tag, 'v2.0.0')
  assert.deepEqual(JSON.parse(active.manifest), candidate.manifest)
  assert.deepEqual(active.bundles, files.map(([target, file]) => ({ target, file, sha256: sha(bytes.get(file)) })))
  box.assertOldAssets()
})
