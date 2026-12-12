import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import react from '@vitejs/plugin-react'
import { createServer } from 'vite'

const edge = [process.env['ProgramFiles(x86)'], process.env.ProgramFiles]
  .filter(Boolean)
  .map((root) => path.join(root, 'Microsoft', 'Edge', 'Application', 'msedge.exe'))
  .find(existsSync)
if (!edge) throw new Error('Microsoft Edge executable was not found')

const profile = await mkdtemp(path.join(tmpdir(), 'netverge-review-ui-'))
const server = await createServer({
  configFile: false,
  plugins: [react()],
  resolve: { alias: { '@': path.resolve('src') } },
  server: { host: '127.0.0.1', port: 0, open: false },
})
let browser
let socket
try {
  await server.listen()
  const address = server.httpServer.address()
  const url = 'http://127.0.0.1:' + address.port + '/.review-history-ui/'
  browser = spawn(edge, [
    '--headless=new', '--disable-gpu', '--no-first-run',
    '--remote-debugging-port=0', '--user-data-dir=' + profile, url,
  ], { stdio: ['ignore', 'ignore', 'pipe'] })
  const base = await new Promise((resolve, reject) => {
    let stderr = ''
    const deadline = setTimeout(() => reject(new Error('Edge debugging endpoint did not start: ' + stderr)), 15000)
    browser.stderr.on('data', (chunk) => {
      stderr += chunk
      const match = stderr.match(/DevTools listening on ws:\/\/(127\.0\.0\.1:\d+)\//)
      if (!match) return
      clearTimeout(deadline)
      resolve('http://' + match[1])
    })
    browser.once('error', (e) => { clearTimeout(deadline); reject(e) })
  })
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
  let target
  for (let i = 0; i < 100 && !target; i++) {
    const tabs = await (await fetch(base + '/json/list')).json()
    target = tabs.find((tab) => tab.type === 'page' && tab.url === url)
    if (!target) await sleep(100)
  }
  if (!target) throw new Error('Edge fixture page was not found')
  socket = new WebSocket(target.webSocketDebuggerUrl)
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true })
    socket.addEventListener('error', reject, { once: true })
  })
  let id = 0
  const request = (method, params) => new Promise((resolve, reject) => {
    const requestId = ++id
    const deadline = setTimeout(() => reject(new Error('Browser evaluation timed out')), 5000)
    const handle = (event) => {
      const reply = JSON.parse(event.data)
      if (reply.id !== requestId) return
      clearTimeout(deadline)
      socket.removeEventListener('message', handle)
      if (reply.error || reply.result.exceptionDetails) {
        reject(new Error(JSON.stringify(reply.error || reply.result.exceptionDetails)))
      } else {
        resolve(reply.result.result?.value)
      }
    }
    socket.addEventListener('message', handle)
    socket.send(JSON.stringify({ id: requestId, method, params }))
  })
  const evaluate = (expression) => request('Runtime.evaluate', { expression, returnByValue: true })
  const key = async (name, code, virtualKey) => {
    const params = {
      key: name, code, windowsVirtualKeyCode: virtualKey, nativeVirtualKeyCode: virtualKey,
    }
    // Native buttons activate on the carriage-return keypress, not a bare Enter keydown.
    const text = name === 'Enter' ? '\r' : name === ' ' ? ' ' : ''
    const down = text
      ? { type: 'keyDown', text, unmodifiedText: text }
      : { type: 'rawKeyDown' }
    await request('Input.dispatchKeyEvent', { ...params, ...down })
    await request('Input.dispatchKeyEvent', { type: 'keyUp', ...params })
  }
  const focusedSummary = 'document.activeElement?.matches("[role=dialog] button[aria-controls][aria-expanded]")'
  async function verifyKeyboard() {
    await request('Page.bringToFront', {})
    await request('Emulation.setFocusEmulationEnabled', { enabled: true })
    await sleep(300)
    let reached = false
    for (let index = 0; index < 10 && !reached; index++) {
      await key('Tab', 'Tab', 9)
      reached = await evaluate(focusedSummary)
    }
    if (!reached) throw new Error('Tab did not reach a saved comparison button')
    await toggleFocusedComparison()
    await evaluate('document.body.dataset.keyboard = "verified"')
  }
  async function toggleFocusedComparison() {
    const { id, label, expanded } = await evaluate(`({
      id: document.activeElement.id,
      label: document.activeElement.textContent.trim(),
      expanded: document.activeElement.getAttribute('aria-expanded'),
    })`)
    if (!id || !label.includes('Baseline:') || expanded !== 'false') {
      throw new Error('Tab did not focus a labeled, collapsed comparison')
    }
    const sameButton = focusedSummary + ' && document.activeElement.id === ' + JSON.stringify(id)
    const expandedValue = sameButton + ' && document.activeElement.getAttribute("aria-expanded")'
    async function expectExpanded(expected, action) {
      for (let i = 0; i < 25; i++) {
        const value = await evaluate(expandedValue)
        if (value === false) throw new Error(action + ' moved focus away from the comparison')
        if (value === expected) return
        await sleep(20)
      }
      throw new Error(action + ' did not set aria-expanded=' + expected + ' on the focused comparison')
    }
    await key('Enter', 'Enter', 13)
    await expectExpanded('true', 'Enter')
    await key(' ', 'Space', 32)
    await expectExpanded('false', 'Space')
    if (await evaluate('document.activeElement.textContent.trim()') !== label) throw new Error('Keyboard interaction changed the label')
  }
  async function waitForState(condition, error) {
    for (let i = 0; i < 50; i++) {
      if (await evaluate(condition)) return
      await sleep(20)
    }
    throw new Error(error)
  }
  async function verifyPreviewKeyboard() {
    const opener = `document.activeElement?.matches('#root button') &&
      document.activeElement.textContent.trim() === 'Preview subscription'`
    for (let i = 0; i < 4 && !(await evaluate(opener)); i++) {
      await key('Tab', 'Tab', 9)
    }
    if (!(await evaluate(opener))) throw new Error('Tab did not reach the preview opener')
    await key('Enter', 'Enter', 13)
    await waitForState(
      `!!document.querySelector('[role=dialog] #module-subscription-form input[type=url]') &&
        !!document.activeElement?.closest('[role=dialog]')`,
      'Enter did not open and focus the preview dialog',
    )
    await key('Tab', 'Tab', 9)
    const urlFocused = 'document.activeElement?.matches("#module-subscription-form input[type=url]")'
    if (!(await evaluate(urlFocused))) throw new Error('Tab did not reach the manifest URL')
    // Keep submit enabled so an unintended form submission cannot pass unnoticed.
    await request('Input.insertText', { text: 'https://example.test/synthetic.json' })
    await waitForState(
      `document.querySelector('button[form="module-subscription-form"]')?.disabled === false`,
      'The mock URL did not enable Fetch preview',
    )
    if (!(await evaluate(urlFocused))) throw new Error('Editing the URL lost focus')
    await key('Tab', 'Tab', 9)
    if (!(await evaluate(focusedSummary)) ||
        !(await evaluate('!!document.activeElement.closest("#module-subscription-form")'))) {
      throw new Error('Tab from the URL did not reach a saved comparison in the preview form')
    }
    await toggleFocusedComparison()
    await key('Escape', 'Escape', 27)
    await waitForState(
      '!document.querySelector("[role=dialog]") && ' + opener,
      'Escape did not close the dialog and restore focus to the preview opener',
    )
    await evaluate('document.body.dataset.keyboard = "preview-verified"')
  }
  for (let i = 0; i < 240; i++) {
    const state = await evaluate('({ done: document.body?.dataset.done, results: document.body?.dataset.results, keyboard: document.body?.dataset.keyboard })')
    if (state.done) {
      const lines = JSON.parse(state.results)
      for (const line of lines) console.log(line)
      if (state.done !== 'passed' || lines.length !== 13 || !lines.every((line) => line.startsWith('PASS: '))) {
        throw new Error('Review history UI acceptance failed')
      }
      process.exitCode = 0
      break
    }
    if (state.keyboard === 'ready') await verifyKeyboard()
    if (state.keyboard === 'preview-ready') await verifyPreviewKeyboard()
    if (i === 239) throw new Error('Review history fixture never reported completion: ' + JSON.stringify(state))
    await sleep(250)
  }
} finally {
  socket?.close()
  browser?.kill()
  await server.close()
  await rm(profile, { recursive: true, force: true, maxRetries: 5 }).catch(() => {})
}
