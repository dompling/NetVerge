import { mockIPC } from '@tauri-apps/api/mocks'
import { flushSync } from 'react-dom'
import { createRoot } from 'react-dom/client'
import {
  ModuleSubscriptionHistoryButton,
  ModuleSubscriptionPreviewButton,
} from '@/components/mitm/module-subscription-preview'

const key = 'netverge.moduleSubscriptionReviews.v1'
const empty = 'No saved reviews for this profile.'
const unreadable = 'Local review history could not be loaded.'
const unsaved = 'Local review record could not be saved.'
const records = 'Saved review records'
const priorHash = 'a'.repeat(64)
const candidateHash = 'b'.repeat(64)
const log: string[] = []
const output = (line: string) => {
  log.push(line)
  document.body.dataset.results = JSON.stringify(log)
}
const root = createRoot(document.getElementById('root')!)
let revision = 0
function mount() {
  flushSync(() => root.render(
    <div key={++revision}>
      <ModuleSubscriptionHistoryButton profileUid="profile-a" />
      <ModuleSubscriptionPreviewButton profileUid="profile-a" />
    </div>,
  ))
}

let calls = 0
mockIPC((command, args) => {
  if (command !== 'preview_mitm_module_subscription' ||
      args?.source !== 'https://example.test/synthetic.json') {
    throw new Error('Unexpected mock request')
  }
  calls++
  return {
    id: 'synthetic.fixture',
    name: 'Synthetic summary',
    version: '1.2.3',
    manifestSha256: candidateHash,
    approvedSha256: null,
    proposedHostnames: [],
    changes: [],
    unverifiedAssets: [],
  }
})

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const contains = (label: string) => document.body.textContent?.includes(label)
const btn = (label: string) => [...document.querySelectorAll('button')].find(
  (node) => node.textContent?.trim() === label,
)
async function waitFor(condition: () => unknown, label: string) {
  for (let i = 0; i < 200; i++) {
    if (condition()) return
    await sleep(20)
  }
  throw new Error(label + '; dialog=' + document.querySelector('[role=dialog]')?.textContent)
}
function assert(value: unknown, description: string) {
  if (!value) throw new Error(description)
}
async function open(label: string) {
  mount()
  await waitFor(() => btn(label), label + ' button')
  btn(label)!.click()
  await waitFor(() => document.querySelector('[role=dialog]'), 'dialog')
}
async function fetchSyntheticPreview() {
  const input = document.querySelector<HTMLInputElement>('input[type=url]')!
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
    input, 'https://example.test/synthetic.json',
  )
  input.dispatchEvent(new Event('input', { bubbles: true }))
  await waitFor(() => !btn('Fetch preview')?.disabled, 'enabled preview button')
  btn('Fetch preview')!.click()
  await waitFor(() => btn('Save review record'), 'mock preview result')
}
async function test() {
  window.localStorage.removeItem(key)
  await open('Review history')
  await waitFor(() => contains(empty), 'valid empty history')
  assert(!contains(unreadable), 'empty history must not show error')
  assert(window.localStorage.getItem(key) === null, 'empty lookup wrote to storage')
  output('PASS: successfully empty history is displayed without a load error')

  const corrupted = '{"malformed-history":'
  window.localStorage.setItem(key, corrupted)
  for (const button of ['Review history', 'Preview subscription']) {
    await open(button)
    await waitFor(() => contains(unreadable), button + ' load error')
    assert(!contains(empty) && !contains(records), button + ' showed misleading empty state')
    assert(window.localStorage.getItem(key) === corrupted, 'unreadable history was changed')
  }
  assert(calls === 0, 'opening history unexpectedly attempted preview')
  output('PASS: both dialogs report unreadable history, with no empty message or storage write')

  window.localStorage.setItem(key, '')
  await open('Review history')
  await waitFor(() => contains(unreadable), 'empty string is not missing history')
  assert(!contains(empty), 'empty string showed a misleading empty state')
  await open('Preview subscription')
  await waitFor(() => contains(unreadable), 'preview shows corrupt empty history')
  await fetchSyntheticPreview()
  btn('Save review record')!.click()
  await waitFor(() => contains(unsaved), 'saving rejects corrupt empty history')
  assert(window.localStorage.getItem(key) === '', 'save overwrote corrupt empty history')
  output('PASS: an existing empty string is reported as corrupt and never overwritten')

  const previous = JSON.stringify([{
    profileUid: 'profile-a', version: '1.0.0', manifestSha256: priorHash,
    approvedSha256: null, savedAt: '2026-01-01T00:00:00.000Z',
    added: 0, changed: 0, removed: 0,
  }])
  window.localStorage.setItem(key, previous)
  await open('Preview subscription')
  await waitFor(() => contains('1.0.0'), 'prior saved history')
  await fetchSyntheticPreview()

  const original = Storage.prototype.setItem
  let attempts = 0
  Storage.prototype.setItem = function (name: string, value: string) {
    if (name === key) {
      attempts++
      throw new DOMException('Synthetic quota failure', 'QuotaExceededError')
    }
    original.call(this, name, value)
  }
  try {
    btn('Save review record')!.click()
    await waitFor(() => contains(unsaved), 'save failure feedback')
    assert(attempts === 1 && calls === 2, 'expected one write attempt and one mocked preview')
    assert(contains(records) && contains('1.0.0') && !contains(unreadable), 'prior loaded list was lost or mislabeled')
    assert(window.localStorage.getItem(key) === previous, 'save failure modified storage')
    output('PASS: failed save keeps the previously loaded list and leaves stored bytes unchanged')
  } finally {
    Storage.prototype.setItem = original
  }

  document.body.dataset.done = 'passed'
}

void test().catch((error: unknown) => {
  output(String(error))
  document.body.dataset.done = 'failed'
})
