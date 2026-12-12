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
const saved = 'Review record saved locally. No revision was approved or applied.'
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
let candidateDigest = candidateHash
let approvedDigest: string | null = null
let comparisonChanges: Array<{
  entry: string
  status: 'added' | 'removed'
  fields: []
}> = []
mockIPC((command, args) => {
  if (command !== 'preview_mitm_module_subscription' ||
      args?.source !== 'https://example.test/synthetic.json') {
    throw new Error('Unexpected mock request')
  }
  calls++
  return {
    id: 'synthetic.fixture',
    name: calls === 3 ? 'Synthetic retry summary' : 'Synthetic summary',
    version: '1.2.3',
    manifestSha256: candidateDigest,
    approvedSha256: approvedDigest,
    proposedHostnames: [],
    changes: comparisonChanges,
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
function setSource(value: string) {
  const input = document.querySelector<HTMLInputElement>('input[type=url]')!
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
    input, value,
  )
  input.dispatchEvent(new Event('input', { bubbles: true }))
}
async function fetchSyntheticPreview() {
  setSource('https://example.test/synthetic.json')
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
    assert(!contains(saved), 'save failure showed a success message')
    assert(attempts === 1 && calls === 2, 'expected one write attempt and one mocked preview')
    assert(contains(records) && contains('1.0.0') && !contains(unreadable), 'prior loaded list was lost or mislabeled')
    assert(window.localStorage.getItem(key) === previous, 'save failure modified storage')
    output('PASS: failed save keeps the previously loaded list and leaves stored bytes unchanged')
  } finally {
    Storage.prototype.setItem = original
  }

  const submit = () => document.querySelector<HTMLButtonElement>(
    'button[form="module-subscription-form"]',
  )
  await waitFor(() => submit() && !submit()?.disabled, 'retry submit available')
  submit()!.click()
  await waitFor(
    () => contains('Synthetic retry summary') && btn('Save review record'),
    'fresh same-URL result rendered',
  )
  assert(calls === 3, 'same URL issued exactly one new preview')
  assert(!contains(unsaved), 'same URL retry kept the prior failure')
  Storage.prototype.setItem = function () {
    throw new DOMException('Synthetic quota failure', 'QuotaExceededError')
  }
  try {
    btn('Save review record')!.click()
    await waitFor(() => contains(unsaved), 'save failed again before changing URL')
    setSource('https://example.test/another.json')
    await waitFor(() => !contains(unsaved), 'editing URL clears the prior failure')
    assert(contains(records) && contains('1.0.0'), 'editing URL hid the prior history')
    assert(!btn('Save review record') && calls === 3, 'editing URL retained a stale preview or requested one')
    assert(window.localStorage.getItem(key) === previous, 'preview retry or editing URL modified storage')
  } finally {
    Storage.prototype.setItem = original
  }
  output('PASS: same URL retry and URL edits clear stale save errors and preserve history')

  await fetchSyntheticPreview()
  assert(!contains(saved), 'preview alone showed save confirmation')
  assert(window.localStorage.getItem(key) === previous, 'preview saved automatically')
  btn('Save review record')!.click()
  await waitFor(() => contains(saved), 'explicit local save confirmation')
  assert(!contains(unsaved), 'successful save left an error on screen')
  const firstSave = window.localStorage.getItem(key)!
  const rows = JSON.parse(firstSave)
  assert(rows.length === 2, 'save did not preserve previous history')
  assert(
    rows[0].manifestSha256 === candidateHash &&
      rows[0].approvedSha256 === null,
    'saved comparison changed the approved baseline',
  )
  btn('Save review record')!.click()
  const afterRepeat = window.localStorage.getItem(key)!
  assert(
    JSON.parse(afterRepeat).filter((row: { manifestSha256: string }) =>
      row.manifestSha256 === candidateHash).length === 1,
    'repeated save duplicated the same comparison',
  )
  setSource('https://example.test/other.json')
  await waitFor(() => !contains(saved), 'editing clears success feedback')
  assert(window.localStorage.getItem(key) === afterRepeat, 'editing changed saved bytes')
  const priorCalls = calls
  await open('Review history')
  await waitFor(() => contains('1.2.3'), 'saved record reopens in offline history')
  assert(calls === priorCalls && !contains(saved), 'history reopened with a request or stale toast')
  output('PASS: only a successful manual save confirms locally, deduplicates and reopens without approval')

  const fixtureRow = JSON.parse(previous)[0]
  const updated = JSON.stringify([
    { ...fixtureRow, version: '2.0.0' },
    { ...fixtureRow, version: '9.9.9', profileUid: 'profile-b' },
  ])
  const signal = (name: string | null, area: Storage = window.localStorage) =>
    flushSync(() => window.dispatchEvent(new StorageEvent('storage', {
      key: name,
      storageArea: area,
    })))
  for (const button of ['Review history', 'Preview subscription']) {
    window.localStorage.setItem(key, previous)
    await open(button)
    await waitFor(() => contains('1.0.0'), button + ' existing history')
    window.localStorage.setItem(key, updated)
    signal('unrelated-key')
    signal(key, window.sessionStorage)
    assert(contains('1.0.0') && !contains('2.0.0'), 'an unrelated event refreshed history')
    signal(key)
    await waitFor(() => contains('2.0.0'), button + ' refreshed history')
    assert(!contains('1.0.0') && !contains('9.9.9'), 'old history or foreign record remained visible')
    assert(window.localStorage.getItem(key) === updated, 'refresh modified storage')
    window.localStorage.removeItem(key)
    signal(null)
    await waitFor(() => contains(empty), button + ' cleared history refreshed')
    assert(!contains(unreadable), 'removed history showed a read error')
  }
  assert(calls === priorCalls, 'refresh issued a preview request')
  output('PASS: both open dialogs refresh the active profile only on relevant local storage events')

  const frame = document.createElement('iframe')
  frame.hidden = true
  frame.srcdoc = '<!doctype html><title>Second same-origin document</title>'
  await new Promise<void>((resolve) => {
    frame.addEventListener('load', () => resolve(), { once: true })
    document.body.append(frame)
  })
  try {
    const secondDocument = frame.contentWindow!
    const external = secondDocument.localStorage
    for (const button of ['Review history', 'Preview subscription']) {
      window.localStorage.setItem(key, previous)
      await open(button)
      await waitFor(() => contains('1.0.0') && !contains('2.0.0'), button + ' initial version')
      let deliveries = 0
      const received = (event: StorageEvent) => {
        if (event.isTrusted && event.key === key && event.newValue === updated &&
            event.storageArea === window.localStorage) deliveries++
      }
      window.addEventListener('storage', received)
      try {
        const originalSet = Storage.prototype.setItem
        let extraWrites = 0
        Storage.prototype.setItem = function (name: string, value: string) {
          if (name === key) extraWrites++
          return originalSet.call(this, name, value)
        }
        try {
          external.setItem(key, updated)
          await waitFor(() => deliveries === 1 && contains('2.0.0'), button + ' browser-delivered update')
          assert(!contains('1.0.0') && !contains('9.9.9'), 'old or foreign version still visible')
          assert(window.localStorage.getItem(key) === updated && extraWrites === 0, 'receiving document wrote to history')
        } finally {
          Storage.prototype.setItem = originalSet
        }
      } finally {
        window.removeEventListener('storage', received)
      }
    }
    assert(calls === priorCalls, 'browser storage event issued a preview request')
    output('PASS: a second same-origin document triggers trusted browser updates in both dialogs without writes or preview requests')
  } finally {
    frame.remove()
  }

  for (const badField of ['candidate', 'approved']) {
    candidateDigest = badField === 'candidate' ? 'invalid-digest' : candidateHash
    approvedDigest = badField === 'approved' ? 'invalid-digest' : null
    window.localStorage.setItem(key, previous)
    await open('Preview subscription')
    await waitFor(() => contains('1.0.0'), 'prior history before invalid save')
    await fetchSyntheticPreview()
    btn('Save review record')!.click()
    await waitFor(() => contains(unsaved), 'invalid ' + badField + ' digest rejected')
    assert(!contains(saved) && contains('1.0.0'), 'invalid digest confirmed or hid prior history')
    assert(window.localStorage.getItem(key) === previous, 'invalid digest changed stored bytes')
  }
  output('PASS: invalid candidate and approved digests cannot overwrite local history or show save confirmation')

  window.localStorage.removeItem(key)
  candidateDigest = candidateHash
  const comparisons = [
    { baseline: 'c'.repeat(64), status: 'added', summary: 'Added: 1 · Changed: 0 · Removed: 0' },
    { baseline: 'd'.repeat(64), status: 'removed', summary: 'Added: 0 · Changed: 0 · Removed: 1' },
  ] as const
  for (const { baseline, status } of comparisons) {
    approvedDigest = baseline
    comparisonChanges = [{ entry: 'synthetic fixture entry', status, fields: [] }]
    await open('Preview subscription')
    await fetchSyntheticPreview()
    btn('Save review record')!.click()
    await waitFor(() => contains(saved), 'comparison explicitly saved')
  }
  btn('Save review record')!.click()
  const finalHistory = window.localStorage.getItem(key)!
  assert(JSON.parse(finalHistory).length === 2, 'repeated comparison should not create a third record')
  const beforeHistoryCalls = calls
  await open('Review history')
  const summaries = () => [...document.querySelectorAll<HTMLButtonElement>(
    '[role=dialog] button[aria-expanded][aria-controls]',
  )]
  async function expand(button: HTMLButtonElement) {
    assert(button.getAttribute('aria-expanded') === 'false', 'comparison is not collapsed')
    button.click()
    const panel = document.getElementById(button.getAttribute('aria-controls')!)
    assert(
      panel && panel.getAttribute('role') === 'region' && panel.getAttribute('aria-labelledby') === button.id,
      'the comparison button and region are not associated',
    )
    await waitFor(() => button.getAttribute('aria-expanded') === 'true' &&
      getComputedStyle(panel!).visibility === 'visible', 'expanded comparison panel')
    return panel!.textContent ?? ''
  }
  await waitFor(() => summaries().length === 2, 'two saved comparisons reopened')
  for (const { baseline, summary } of comparisons) {
    const button = summaries().find((node) =>
      node.textContent?.includes('Baseline: ' + baseline.slice(0, 8)))
    assert(button, 'the comparison with its approved baseline is missing')
    const content = await expand(button!)
    assert(
      content.includes('Baseline at review time: ' + baseline) && content.includes(summary),
      'expanded history mixed the comparison counts or baseline',
    )
  }
  assert(calls === beforeHistoryCalls, 'offline history re-open requested a preview')
  assert(window.localStorage.getItem(key) === finalHistory, 'reading details modified storage')
  output('PASS: same candidate with two baselines reopens as two distinct comparisons with the right counts')

  const sameTime = '2026-01-01T00:00:00.000Z'
  const collidingPrefix = 'abcdef12'
  const labelRows = [
    { approvedSha256: collidingPrefix + '3'.repeat(56), label: 'Baseline: abcdef123…', added: 1 },
    { approvedSha256: collidingPrefix + '4'.repeat(56), label: 'Baseline: abcdef124…', added: 2 },
    { approvedSha256: '5'.repeat(64), label: 'Baseline: 55555555…', added: 3 },
    { approvedSha256: null, label: 'No approved baseline', added: 4 },
  ]
  const labelStorage = JSON.stringify(labelRows.map(({ approvedSha256, added }) => ({
    profileUid: 'profile-a', version: '1.2.3', manifestSha256: candidateHash,
    approvedSha256, savedAt: sameTime, added, changed: 0, removed: 0,
  })))
  window.localStorage.setItem(key, labelStorage)
  const beforeLabels = calls
  await open('Review history')
  await waitFor(() => summaries().length === labelRows.length, 'same-second histories loaded')
  for (const { approvedSha256, label, added } of labelRows) {
    const matches = summaries().filter((node) => node.textContent?.trim().endsWith(label))
    assert(matches.length === 1, 'the collapsed label is missing or not unique: ' + label)
    const summary = matches[0]
    const expected = '1.2.3 · ' + new Date(sameTime).toLocaleString() + ' · ' + label
    assert(summary.textContent?.trim() === expected, 'the version or same displayed second did not match')
    const content = await expand(summary)
    const fullBaseline = approvedSha256
      ? 'Baseline at review time: ' + approvedSha256
      : 'No approved baseline at review time.'
    assert(
      content.includes('Manifest SHA256: ' + candidateHash) && content.includes(fullBaseline) &&
        content.includes('Added: ' + added + ' · Changed: 0 · Removed: 0'),
      'expanded history lost the candidate, full baseline or its counts',
    )
  }
  assert(calls === beforeLabels && window.localStorage.getItem(key) === labelStorage, 'reading labels wrote or requested data')
  output('PASS: same-version same-second collapsed labels distinguish colliding baselines and no baseline')

  await open('Review history')
  await waitFor(() => summaries().length === labelRows.length, 'keyboard review ready')
  document.body.dataset.keyboard = 'ready'
  await waitFor(() => document.body.dataset.keyboard === 'verified', 'real keyboard input verified')
  assert(calls === beforeLabels && window.localStorage.getItem(key) === labelStorage, 'keyboard review wrote or requested data')
  output('PASS: Tab reaches a labeled comparison and Enter and Space toggle it without losing focus')

  // Remount without opening the preview by script: the real opener must own focus.
  mount()
  const opener = btn('Preview subscription')
  assert(opener && !document.querySelector('[role=dialog]'), 'preview opener not ready')
  const methods = {
    setItem: Storage.prototype.setItem,
    removeItem: Storage.prototype.removeItem,
    clear: Storage.prototype.clear,
  }
  let writes = 0
  let submits = 0
  const observeSubmit = (event: Event) => {
    if ((event.target as HTMLElement)?.id === 'module-subscription-form') submits++
  }
  document.addEventListener('submit', observeSubmit, true)
  try {
    for (const name of ['setItem', 'removeItem', 'clear'] as const) {
      Storage.prototype[name] = function (this: Storage, ...args: string[]) {
        if (this === window.localStorage && (name === 'clear' || args[0] === key)) writes++
        return Reflect.apply(methods[name], this, args)
      }
    }
    document.body.dataset.keyboard = 'preview-ready'
    await waitFor(() => document.body.dataset.keyboard === 'preview-verified', 'preview keyboard path')
    assert(document.activeElement === opener && !document.querySelector('[role=dialog]'),
      'Escape failed to restore focus to the original preview opener')
    assert(submits === 0 && calls === beforeLabels, 'keyboard navigation submitted the preview form or requested data')
    assert(writes === 0 && window.localStorage.getItem(key) === labelStorage, 'preview keyboard navigation wrote history')
  } finally {
    Object.assign(Storage.prototype, methods)
    document.removeEventListener('submit', observeSubmit, true)
  }
  output('PASS: Preview subscription Tab reaches URL then comparison, Enter and Space retain focus, Escape restores opener without submitting, requesting or writing history')

  const legacyDate = 'Fri, 03 Jul 2026 08:09:10 GMT (synthetic-import-label)'
  const isoDate = '2026-07-03T08:09:10.000Z'
  const oldRecord = JSON.stringify([{ ...fixtureRow, savedAt: legacyDate }])
  window.localStorage.setItem(key, oldRecord)
  const beforeDate = calls
  const localDate = new Date(isoDate).toLocaleString()
  await open('Review history')
  await waitFor(() => summaries().some((node) => node.textContent?.includes(localDate)), 'legacy instant displayed')
  assert(!contains('synthetic-import-label') && calls === beforeDate, 'opening the old record exposed a comment or fetched data')
  assert(window.localStorage.getItem(key) === oldRecord, 'opening history rewrote its timestamp')

  approvedDigest = null
  comparisonChanges = []
  await open('Preview subscription')
  await fetchSyntheticPreview()
  assert(calls === beforeDate + 1 && window.localStorage.getItem(key) === oldRecord, 'preview alone rewrote the old record')
  btn('Save review record')!.click()
  await waitFor(() => contains(saved), 'manual save with a legacy date')
  const persisted = window.localStorage.getItem(key)!
  const retained = JSON.parse(persisted)
  assert(
    retained.length === 2 && retained[1].manifestSha256 === priorHash &&
    retained[1].savedAt === isoDate && !persisted.includes('synthetic-import-label'),
    'the old instant was lost or its comment survived the explicit save',
  )
  output('PASS: a legacy timestamp keeps the same displayed instant and loses its comment only on explicit save')

  const brokenDate = JSON.stringify([{ ...fixtureRow, savedAt: 'not-a-timestamp' }])
  window.localStorage.setItem(key, brokenDate)
  await open('Preview subscription')
  await waitFor(() => contains(unreadable), 'invalid timestamp reported')
  assert(!contains(empty), 'invalid timestamp was treated as empty history')
  await fetchSyntheticPreview()
  btn('Save review record')!.click()
  await waitFor(() => contains(unsaved), 'manual save blocked for invalid timestamp')
  assert(!contains(saved) && window.localStorage.getItem(key) === brokenDate, 'saving over an invalid timestamp changed history')
  output('PASS: an invalid saved timestamp reports unreadable history and cannot be overwritten')

  document.body.dataset.done = 'passed'
}

void test().catch((error: unknown) => {
  output(String(error))
  document.body.dataset.done = 'failed'
})
