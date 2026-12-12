import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { join } from 'node:path'

if (process.env.RUNNER_ENVIRONMENT !== 'github-hosted') throw new Error('Hosted runners only')
const root = join(process.env.RUNNER_TEMP, 'nv-history')
mkdirSync(root)
const site = join(root, 'site')
mkdirSync(site)
const source = readFileSync('src/components/mitm/module-subscription-review-history.ts', 'utf8')
writeFileSync(join(site, 'history.js'), stripTypeScriptTypes(source))
writeFileSync(join(site, 'index.html'), `<!doctype html><meta charset="utf-8">
<script type="module">
import { saveReviewRecord, readReviewHistory, reviewHistoryStorageKey } from './history.js'

if (location.origin !== 'http://tauri.localhost' || localStorage.getItem(reviewHistoryStorageKey) !== null) {
  throw new Error('Expected an empty disposable origin')
}
const profile = 'LNativeReviewFixture'
saveReviewRecord(localStorage, profile, {
  version: '8.8.37',
  manifestSha256: 'a1'.repeat(32),
  approvedSha256: 'b2'.repeat(32),
  changes: ['added', 'changed', 'changed', 'removed', 'removed', 'removed'].map(status => ({ status })),
})
const [record] = readReviewHistory(localStorage, profile)
const time = new Date(record.savedAt)
if (time.toISOString() !== record.savedAt || Math.abs(Date.now() - time.getTime()) > 30000) {
  throw new Error('Expected a current ISO timestamp')
}
window.savedReceipt = { version: record.version, localTime: time.toLocaleString() }
</script>`)
