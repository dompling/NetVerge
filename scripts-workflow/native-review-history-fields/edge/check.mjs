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
    const down = name === ' '
      ? { type: 'keyDown', text: ' ', unmodifiedText: ' ' }
      : { type: 'rawKeyDown' }
    await request('Input.dispatchKeyEvent', { ...params, ...down })
    await request('Input.dispatchKeyEvent', { type: 'keyUp', ...params })
  }
  const focusedSummary = 'document.activeElement?.matches("[role=dialog] details > summary")'
  const openSummary = focusedSummary + ' && document.activeElement.parentElement.open'
  async function verifyKeyboard() {
    await request('Page.bringToFront', {})
    await request('Emulation.setFocusEmulationEnabled', { enabled: true })
    await sleep(300)
    const inventory = await evaluate(`(() => {
      const dialog = document.querySelector('[role=dialog]')
      const describe = (node) => {
        const style = getComputedStyle(node)
        return {
          tag: node.tagName,
          label: node.textContent?.trim().slice(0, 100),
          tabIndex: node.tabIndex,
          explicitTabIndex: node.getAttribute('tabindex'),
          visible: node.getClientRects().length > 0 && style.visibility === 'visible',
          disabled: node.matches(':disabled'),
        }
      }
      const candidates = [...dialog.querySelectorAll(
        'summary, button, a[href], input, select, textarea, [tabindex], [contenteditable]',
      )].map(describe)
      const firstSummary = dialog.querySelector('details > summary')
      const initial = document.activeElement
      // This temporary focus probe is diagnostic only and does not count as Tab coverage.
      firstSummary?.focus()
      const programmaticFocusReachedSummary = document.activeElement === firstSummary
      initial instanceof HTMLElement && initial.focus()
      return { candidates, programmaticFocusReachedSummary, documentFocused: document.hasFocus() }
    })()`)
    console.log('FOCUS INVENTORY: ' + JSON.stringify(inventory))
    await evaluate(`(() => {
      window.__keys = []
      document.addEventListener('keydown', (event) => {
        // Read the flag after dispatch so later listeners' preventDefault is included.
        window.__keys.push({
          key: event.key,
          code: event.code,
          get defaultPrevented() { return event.defaultPrevented },
        })
      }, true)
    })()`)
    console.log('DIALOG DOM ORDER: ' + await evaluate(`JSON.stringify(
      [...document.querySelectorAll('[role=dialog] :is(summary, button, [tabindex])')]
        .map((el) => ({ tag: el.tagName, label: el.textContent.trim().slice(0, 90),
          tabindex: el.getAttribute('tabindex') })),
    )`))
    const visited = []
    let reached = false
    for (let index = 0; index < 10 && !reached; index++) {
      const before = await evaluate('document.activeElement?.tagName')
      await key('Tab', 'Tab', 9)
      const after = await evaluate('document.activeElement?.tagName')
      console.log('TAB ' + (index + 1) + ' ACTIVE: ' + before + ' -> ' + after)
      reached = await evaluate(focusedSummary)
      visited.push(await evaluate('document.activeElement?.tagName + ":" + (document.activeElement?.textContent?.trim().slice(0, 72) || "")'))
    }
    console.log('window.__keys: ' + await evaluate('JSON.stringify(window.__keys)'))
    if (!reached) throw new Error('Tab did not reach a summary; focus path: ' + JSON.stringify(visited))
    if (await evaluate(openSummary)) throw new Error('The focused summary was already expanded')
    const label = await evaluate('document.activeElement.textContent')
    if (!label.includes('Baseline:')) throw new Error('Focused summary does not identify a baseline')
    await key('Enter', 'Enter', 13)
    if (!await evaluate(openSummary)) throw new Error('Enter did not expand the focused summary')
    await key(' ', 'Space', 32)
    if (!await evaluate(focusedSummary) || await evaluate(openSummary)) {
      throw new Error('Space did not collapse the history while keeping focus')
    }
    if (await evaluate('document.activeElement.textContent') !== label) throw new Error('Keyboard interaction moved focus')
    await evaluate('document.body.dataset.keyboard = "verified"')
  }
  for (let i = 0; i < 240; i++) {
    const state = await evaluate('({ done: document.body?.dataset.done, results: document.body?.dataset.results, keyboard: document.body?.dataset.keyboard })')
    if (state.done) {
      const lines = JSON.parse(state.results)
      for (const line of lines) console.log(line)
      if (state.done !== 'passed' || lines.length !== 12 || !lines.every((line) => line.startsWith('PASS: '))) {
        throw new Error('Review history UI acceptance failed')
      }
      process.exitCode = 0
      break
    }
    if (state.keyboard === 'ready') await verifyKeyboard()
    if (i === 239) throw new Error('Review history fixture never reported completion: ' + JSON.stringify(state))
    await sleep(250)
  }
} finally {
  socket?.close()
  browser?.kill()
  await server.close()
  await rm(profile, { recursive: true, force: true, maxRetries: 5 }).catch(() => {})
}
