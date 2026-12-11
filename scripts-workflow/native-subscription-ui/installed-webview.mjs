import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { access } from 'node:fs/promises'
import { get } from 'node:http'
import { createRequire } from 'node:module'
import { createServer } from 'node:net'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

assert.equal(process.platform, 'win32')
assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted')
const exe = process.env.NETVERGE_INSTALLED_EXE
assert.ok(exe && path.isAbsolute(exe))
await access(exe)
const require = createRequire(path.join(process.argv[2], 'package.json'))
const { chromium } = require('playwright-core')
const profile = 'ci-review-fixture'
const source = 'https://fixture.invalid/native-module'
const storageKey = 'netverge.moduleSubscriptionReviews.v1'

async function retry(fn, name) {
  const end = Date.now() + 45_000
  while (Date.now() < end) {
    const result = await fn()
    if (result) return result
    await sleep(350)
  }
  throw new Error(`Timed out: ${name}`)
}

async function openApp() {
  const socket = createServer()
  await new Promise((resolve, reject) =>
    socket.once('error', reject).listen(0, '127.0.0.1', resolve),
  )
  const { port } = socket.address()
  await new Promise((resolve) => socket.close(resolve))
  const endpoints = ['127.0.0.1', '[::1]'].map(
    (host) => `http://${host}:${port}`,
  )
  const env = {
    ...process.env,
    WEBVIEW2_USER_DATA_FOLDER: path.join(
      process.env.RUNNER_TEMP,
      'netverge-webview-user-data',
    ),
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}`,
  }
  const app = spawn(exe, [], { cwd: path.dirname(exe), env, stdio: 'ignore' })
  const state = { app }
  app.on('error', (error) => {
    state.error = error
  })
  try {
    const endpoint = await retry(async () => {
      if (state.error) throw state.error
      assert.equal(
        app.exitCode,
        null,
        'Installed app exited before WebView startup',
      )
      for (const candidate of endpoints) {
        const online = await new Promise((resolve) => {
          const request = get(`${candidate}/json/version`, (response) => {
            response.resume()
            resolve(response.statusCode === 200)
          })
          request.once('error', () => resolve(false))
          request.setTimeout(1_000, () => request.destroy())
        })
        if (online) return candidate
      }
      return false
    }, 'installed WebView2 endpoint')
    state.browser = await chromium.connectOverCDP(endpoint, { timeout: 10_000 })
    const context = state.browser.contexts()[0]
    const page = await retry(
      () =>
        context
          .pages()
          .find((candidate) =>
            /^https?:\/\/tauri\.localhost(?:\/|$)/.test(candidate.url()),
          ),
      'installed Tauri webview',
    )
    state.page = page
    page.setDefaultTimeout(20_000)
    await page.waitForFunction(
      () => typeof window.__TAURI_INTERNALS__?.invoke === 'function',
    )
    const actual = await page.evaluate(() =>
      window.__TAURI_INTERNALS__.invoke('get_mitm_status'),
    )
    assert.equal(actual.developmentRequested, false)
    assert.notEqual(actual.serviceModeRequested, true)
    assert.equal(actual.caFingerprint, null)
    console.log(
      'Observed the installed app WebView; real native status reports no interception or CA.',
    )

    // Fixture responses exist only in this runner's page; preserve the app's
    // packaged UI and native WebView storage without starting routing or HTTPS.
    await page.evaluate(
      ({ actual, profile, source }) => {
        const fetchOriginal = window.fetch.bind(window)
        const calls = []
        window.__reviewFixtureCalls = calls
        window.fetch = (input, init) => {
          const url = new URL(
            typeof input === 'string' || input instanceof URL
              ? input
              : input.url,
            location.href,
          )
          if (url.hostname !== 'ipc.localhost')
            return fetchOriginal(input, init)
          const command = decodeURIComponent(url.pathname.slice(1))
          const reply = (value, ok = true) =>
            Promise.resolve(
              new Response(JSON.stringify(value), {
                headers: {
                  'content-type': 'application/json',
                  'Tauri-Response': ok ? 'ok' : 'error',
                },
              }),
            )
          switch (command) {
            case 'get_mitm_status':
              return reply({
                ...actual,
                serviceModeRequested: true,
                serviceModeNextStart: false,
              })
            case 'get_mitm_profile_modules':
              return reply({
                profileUid: profile,
                modules: [],
                diagnostics: [],
              })
            case 'preview_mitm_module_subscription': {
              const body = JSON.parse(init.body)
              calls.push(body)
              if (body.profileUid !== profile || body.source !== source) {
                return reply('Unexpected fixture input', false)
              }
              return reply({
                name: 'Installed UI fixture',
                id: 'example.installed-ui',
                version: '3.2.1',
                manifestSha256: 'a'.repeat(64),
                approvedSha256: 'b'.repeat(64),
                changes: [
                  { status: 'changed', entry: 'Fixture entry', fields: [] },
                ],
                proposedHostnames: [],
                unverifiedAssets: [],
              })
            }
            default:
              return fetchOriginal(input, init)
          }
        }
      },
      { actual, profile, source },
    )
    const probe = await page.evaluate(() =>
      window.__TAURI_INTERNALS__.invoke('get_mitm_profile_modules'),
    )
    assert.equal(
      probe.profileUid,
      profile,
      'Fixture must handle IPC before using preview',
    )
    const link = page
      .locator('.layout-content__left')
      .getByRole('button', { name: 'MITM', exact: true })
    if (new URL(page.url()).pathname !== '/mitm') await link.click()
    await page
      .getByRole('button', { name: 'Preview subscription', exact: true })
      .click()
    return state
  } catch (error) {
    if (state.app.pid) {
      const diagnostics = spawnSync(
        'pwsh',
        [
          '-NoProfile',
          '-Command',
          `
        $app = Get-Process -Id ${state.app.pid} -ErrorAction SilentlyContinue
        $webviews = @(Get-CimInstance Win32_Process -Filter "Name = 'msedgewebview2.exe'" |
          Where-Object CommandLine -Match 'netverge-webview')
        $port = @(Get-NetTCPConnection -State Listen -LocalPort ${port} -ErrorAction SilentlyContinue)
        "Runner diagnostic: main-window=$([bool]$app.MainWindowHandle) test-webviews=$($webviews.Count) debug-flag=$([bool]($webviews | Where-Object CommandLine -Match 'remote-debugging-port=${port}')) listeners=$($port.Count)"
      `,
        ],
        { encoding: 'utf8', timeout: 10_000 },
      )
      if (diagnostics.stdout) console.error(diagnostics.stdout.trim())
    }
    await stopApp(state)
    throw error
  }
}

async function stopApp(state, graceful = false) {
  try {
    if (graceful && state.app.exitCode === null) {
      const exit = state.page
        .evaluate(() => window.__TAURI_INTERNALS__.invoke('exit_app'))
        .catch(() => {})
      await retry(
        () => state.app.exitCode !== null,
        'graceful desktop app shutdown',
      )
      assert.equal(state.app.exitCode, 0)
      await exit
    }
  } finally {
    if (
      state.app.pid &&
      state.app.exitCode === null &&
      state.app.signalCode === null
    ) {
      spawnSync('taskkill.exe', ['/PID', String(state.app.pid), '/T', '/F'], {
        timeout: 10_000,
      })
    }
    await state.browser?.close().catch(() => {})
  }
}

async function checkRecord(page) {
  const dialog = page.getByRole('dialog', {
    name: 'Module subscription preview',
  })
  await dialog
    .locator('summary')
    .filter({ hasText: /^3\.2\.1/ })
    .click()
  await dialog
    .getByText('Added: 0 · Changed: 1 · Removed: 0', { exact: true })
    .waitFor()
  await dialog
    .getByText(`Baseline at review time: ${'b'.repeat(64)}`, { exact: true })
    .waitFor()
}

let state = await openApp()
try {
  const { page } = state
  assert.equal(
    await page.evaluate((key) => localStorage.getItem(key), storageKey),
    null,
  )
  await page.getByRole('textbox', { name: 'HTTPS manifest URL' }).fill(source)
  await page.getByRole('button', { name: 'Fetch preview', exact: true }).click()
  await page
    .getByRole('button', { name: 'Save review record', exact: true })
    .click()
  await checkRecord(page)
  const saved = await page.evaluate(
    (key) => localStorage.getItem(key),
    storageKey,
  )
  assert.ok(saved)
  assert.doesNotMatch(saved, /fixture\.invalid/)
  assert.deepEqual(await page.evaluate(() => window.__reviewFixtureCalls), [
    { profileUid: profile, source },
  ])
  const firstPid = state.app.pid
  await stopApp(state, true)
  state = undefined
  state = await openApp()
  assert.notEqual(state.app.pid, firstPid)
  await checkRecord(state.page)
  assert.equal(
    await state.page.evaluate((key) => localStorage.getItem(key), storageKey),
    saved,
  )
  assert.deepEqual(
    await state.page.evaluate(() => window.__reviewFixtureCalls),
    [],
  )
  console.log(
    'PASS: installed Windows WebView preview, save, and offline review after app restart (synthetic IPC).',
  )
} finally {
  if (state) await stopApp(state, true)
}
