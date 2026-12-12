import { mockIPC } from '@tauri-apps/api/mocks'
import { createRoot } from 'react-dom/client'
import { ModuleSubscriptionHistoryButton } from '@/components/mitm/module-subscription-preview'
import { reviewHistoryStorageKey, saveReviewRecord } from '@/components/mitm/module-subscription-review-history'

const send = (value: object) => window.webkit.messageHandlers.qa.postMessage(value)
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))
async function waitFor(label: string, condition: () => unknown) {
  for (let i = 0; i < 160; i++) {
    if (condition()) return
    await sleep(25)
  }
  throw new Error('Timeout: ' + label)
}

let ipc = 0
mockIPC(() => { ipc++; throw new Error('Unexpected native request') })
let clicks = 0
document.addEventListener('click', (e) => { if (e.isTrusted) clicks++ }, true)
const button = (name: string) => [...document.querySelectorAll('button')]
  .find((b) => b.textContent?.trim() === name)
async function tap(control: Element, label: string) {
  await sleep(350)
  const rect = control.getBoundingClientRect()
  const x = rect.left + rect.width / 2
  const y = rect.top + rect.height / 2
  if (!rect.width || !rect.height || !control.contains(document.elementFromPoint(x, y)))
    throw new Error('Obscured: ' + label)
  const before = clicks
  send({ kind: 'tap', x, y, label })
  await waitFor('trusted click: ' + label, () => clicks === before + 1)
}

async function check() {
  if (localStorage.length) throw new Error('Nonempty test store')
  const [row] = saveReviewRecord(localStorage, 'qa-profile', {
    version: '8.8.37', manifestSha256: 'a'.repeat(64), approvedSha256: 'b'.repeat(64),
    changes: [{ status: 'added' }, { status: 'changed' }, { status: 'changed' }],
  })
  const original = localStorage.getItem(reviewHistoryStorageKey)
  createRoot(document.getElementById('root')!).render(
    <main style={{ padding: 60 }}><ModuleSubscriptionHistoryButton profileUid="qa-profile" /></main>,
  )
  await waitFor('history opener', () => button('Review history'))
  await tap(button('Review history')!, 'open')
  const summary = () => document.querySelector('[role=dialog] button[aria-expanded]')
  await waitFor('collapsed comparison', () => summary()?.getAttribute('aria-expanded') === 'false')
  const title = summary()!.textContent!
  if (!title.includes('8.8.37') || !title.includes(new Date(row.savedAt).toLocaleString()) ||
      !title.includes('Baseline: bbbbbbbb')) throw new Error('Lost version, local timestamp or baseline')
  await tap(summary()!, 'expand')
  const panel = () => document.getElementById(summary()!.getAttribute('aria-controls')!)
  await waitFor('expanded and visible digest', () => summary()?.getAttribute('aria-expanded') === 'true'
    && panel()?.getBoundingClientRect().height && getComputedStyle(panel()!).visibility === 'visible')
  const details = panel()!.textContent!
  if (!details.includes('a'.repeat(64)) || !details.includes('b'.repeat(64)) ||
      !details.includes('Added: 1 · Changed: 2 · Removed: 0')) throw new Error('Wrong comparison')
  await tap(summary()!, 'collapse')
  await waitFor('collapsed and hidden', () => summary()?.getAttribute('aria-expanded') === 'false'
    && (!panel() || getComputedStyle(panel()!).visibility === 'hidden'))
  await tap(button('Close review history')!, 'close')
  await waitFor('closed', () => !document.querySelector('[role=dialog]'))
  if (clicks !== 4 || ipc || !original || localStorage.getItem(reviewHistoryStorageKey) !== original)
    throw new Error('Unexpected click, IPC or local history mutation')
  send({ kind: 'pass', clicks })
}
check().catch((error) => send({ kind: 'error', reason: String(error) }))
