import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import path from 'node:path'

import react from '@vitejs/plugin-react'
import { createServer } from 'vite'

const playwrightRoot = process.argv[2]
assert.ok(playwrightRoot && path.isAbsolute(playwrightRoot))
const require = createRequire(path.join(playwrightRoot, 'package.json'))
const { chromium } = require('playwright-core')

const calls = []
const fixtureId = 'virtual:native-subscription-preview-fixture'
const previewModule = '\0' + fixtureId
const server = await createServer({
  configFile: false,
  root: process.cwd(),
  server: { host: '127.0.0.1', port: 0, strictPort: true },
  resolve: {
    alias: [
      { find: '@/services/cmds', replacement: fixtureId },
      { find: '@', replacement: path.resolve('src') },
    ],
  },
  plugins: [
    {
      name: 'native-subscription-preview-fixture',
      enforce: 'pre',
      resolveId(id) {
        if (id === fixtureId) return previewModule
        if (id === './rewrite-rule-model')
          return '\0native-preview-error-fixture'
      },
      load(id) {
        if (id === '\0native-preview-error-fixture') {
          return 'export const errorDetail = (error) => String(error)'
        }
        if (id !== previewModule) return
        return `
          export async function previewMitmModuleSubscription(profile, source) {
            const url = new URL('/__fixture__/preview', window.location.origin);
            url.searchParams.set('profile', profile);
            url.searchParams.set('source', source);
            const response = await fetch(url);
            if (!response.ok) throw new Error('Fixture preview failed');
            return response.json();
          }
        `
      },
      configureServer(vite) {
        vite.middlewares.use('/__fixture__/preview', (req, res) => {
          const params = new URL(req.url, 'http://127.0.0.1').searchParams
          calls.push([params.get('profile'), params.get('source')])
          if (params.get('profile') !== 'profile-a') {
            res.writeHead(400).end()
            return
          }
          res.setHeader('Content-Type', 'application/json')
          res.end(
            JSON.stringify({
              name: 'Fixture module',
              id: 'example.fixture',
              version: '3.2.1',
              manifestSha256: 'a'.repeat(64),
              approvedSha256: 'b'.repeat(64),
              changes: [
                { status: 'changed', entry: 'fixture entry', fields: [] },
              ],
              proposedHostnames: [],
              unverifiedAssets: [],
            }),
          )
        })
      },
    },
    react(),
  ],
})

const userData = await mkdtemp(path.join(tmpdir(), 'netverge-subscription-'))
let context
try {
  await server.listen()
  const address = server.httpServer.address()
  assert.ok(address && typeof address !== 'string')
  const origin = `http://127.0.0.1:${address.port}`
  async function open() {
    context = await chromium.launchPersistentContext(userData, {
      channel: 'msedge',
      headless: true,
    })
    await context.route('**/*', (route) => {
      if (new URL(route.request().url()).origin === origin)
        return route.continue()
      return route.abort()
    })
    const page = context.pages()[0] ?? (await context.newPage())
    page.setDefaultTimeout(15000)
    await page.goto(`${origin}/scripts-workflow/native-subscription-ui/`)
    return page
  }

  const openPreview = (page) =>
    page
      .getByRole('button', { name: 'Preview subscription', exact: true })
      .click()
  async function requestPreview(page) {
    await page
      .getByRole('textbox', { name: 'HTTPS manifest URL' })
      .fill('https://fixture.invalid/module?token=synthetic-marker')
    await page
      .getByRole('button', { name: 'Fetch preview', exact: true })
      .click()
  }
  async function checkSaved(page) {
    await page
      .locator('summary')
      .filter({ hasText: /^3\.2\.1/ })
      .click()
    await page
      .getByText('Added: 0 · Changed: 1 · Removed: 0', { exact: true })
      .waitFor()
    await page.getByText(`Baseline at review time: ${'b'.repeat(64)}`).waitFor()
  }

  let page = await open()
  await openPreview(page)
  await requestPreview(page)
  await page
    .getByRole('button', { name: 'Save review record', exact: true })
    .click()
  await checkSaved(page)
  const saved = await page.evaluate(() =>
    localStorage.getItem('netverge.moduleSubscriptionReviews.v1'),
  )
  assert.ok(saved)
  assert.doesNotMatch(saved, /fixture\.invalid|synthetic-marker/)
  assert.equal(calls.length, 1)
  await context.close()
  context = undefined

  page = await open()
  await openPreview(page)
  await checkSaved(page)
  assert.equal(calls.length, 1, 'reopening history must not fetch a preview')
  await page.getByRole('button', { name: 'Close preview', exact: true }).click()
  await page.getByRole('button', { name: 'Profile B', exact: true }).click()
  await openPreview(page)
  await page.getByText('No saved reviews for this profile.').waitFor()
  assert.equal(
    await page
      .locator('summary')
      .filter({ hasText: /^3\.2\.1/ })
      .count(),
    0,
  )
  assert.equal(calls.length, 1, 'switching profiles must not fetch a preview')
  await requestPreview(page)
  await page.getByText('Fixture preview failed', { exact: false }).waitFor()
  assert.equal(
    await page
      .getByRole('button', { name: 'Save review record', exact: true })
      .count(),
    0,
  )
  assert.deepEqual(
    calls.map(([profile]) => profile),
    ['profile-a', 'profile-b'],
  )
  assert.equal(
    await page.evaluate(() =>
      localStorage.getItem('netverge.moduleSubscriptionReviews.v1'),
    ),
    saved,
  )

  console.log(
    'PASS: preview/save, reopen after browser restart, profile isolation, and failed preview cannot save (synthetic IPC only).',
  )
} finally {
  try {
    await context?.close()
  } finally {
    await server.close()
    await rm(userData, { recursive: true, force: true })
  }
}
