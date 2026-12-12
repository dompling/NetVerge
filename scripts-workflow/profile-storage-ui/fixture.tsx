import { mockIPC } from '@tauri-apps/api/mocks'
import i18n from 'i18next'
import { flushSync } from 'react-dom'
import { createRoot } from 'react-dom/client'
import { initReactI18next } from 'react-i18next'
import { ProfileStorageStatus } from '@/components/profile/profile-storage-status'
import profiles from '@/locales/en/profiles.json'

const lines: string[] = []
const output = (text: string) => {
  lines.push(text)
  document.body.dataset.results = JSON.stringify(lines)
}
const pending: Array<{resolve: (value: string) => void; reject: () => void}> = []
mockIPC((cmd) => {
  if (cmd !== 'get_active_profile_storage') throw new Error('Unexpected command: ' + cmd)
  return new Promise<string>((resolve, reject) => {
    pending.push({resolve, reject: () => reject(new Error('synthetic failure'))})
  })
})

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const waitFor = async (condition: () => boolean, label: string) => {
  for (let i = 0; i < 200; i++) {
    if (condition()) return
    await sleep(20)
  }
  throw new Error(label + '; state=' + document.querySelector('[role=status]')?.textContent)
}
const matches = (label: string) =>
  document.querySelector('[role=status]')?.textContent === 'Active profile storage: ' + label

async function main() {
  await i18n.use(initReactI18next).init({
    lng: 'en', fallbackLng: 'en', resources: {en: {translation: {profiles}}},
  })
  const root = createRoot(document.getElementById('root')!)
  const render = (key: string, switching = false) =>
    flushSync(() => root.render(<ProfileStorageStatus key={key} switching={switching} />))
  for (const [index, [value, label]] of [
    ['no_selection', 'No active profile'],
    ['legacy_file', 'Legacy profile file'],
    ['workspace_file', 'Profile workspace file'],
    ['unavailable', 'Storage unavailable'],
  ].entries()) {
    render('fixture-' + index)
    await waitFor(() => matches('Checking…') && pending.length === 1, value + ' pending')
    pending.shift()!.resolve(value)
    await waitFor(() => matches(label), value)
    output('PASS: ' + value + ' renders ' + label)
  }

  render('old-request')
  await waitFor(() => pending.length === 1, 'old pending request')
  const stale = pending.shift()!
  render('switching', true)
  await sleep(100)
  if (!matches('Checking…') || pending.length) throw new Error('Switch did not suppress stale status and reads')
  render('new-request')
  await waitFor(() => matches('Checking…') && pending.length === 1, 'fresh request')
  stale.resolve('legacy_file')
  await sleep(100)
  if (!matches('Checking…')) throw new Error('Previous profile response was displayed')
  pending.shift()!.reject()
  await waitFor(() => matches('Could not check storage'), 'unknown on command failure')
  output('PASS: profile switch ignores the old response and command failure displays unknown')
  document.body.dataset.done = 'passed'
}

void main().catch((error: unknown) => {
  output(String(error))
  document.body.dataset.done = 'failed'
})
