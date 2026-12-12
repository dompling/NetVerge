import { expect, it } from 'vitest'

import {
  readReviewHistory,
  saveReviewRecord,
} from './module-subscription-review-history'

it('drops legacy extra fields only on manual save without losing other profiles', () => {
  let raw: string | null = null
  let writes = 0
  const storage = {
    getItem: () => raw,
    setItem: (_key: string, text: string) => {
      raw = text
      writes++
    },
  }
  const preview = {
    version: '1.2.3',
    manifestSha256: 'a'.repeat(64),
    approvedSha256: 'b'.repeat(64),
    changes: [] as const,
  }
  const record = {
    profileUid: 'profile-a',
    version: '1.2.3+account-4827',
    manifestSha256: preview.manifestSha256,
    approvedSha256: preview.approvedSha256,
    savedAt: '2026-01-01T00:00:00.000Z',
    added: 1,
    changed: 0,
    removed: 0,
  }
  const legacy = JSON.stringify([
    {
      ...record,
      source: 'https://example.test/?token=synthetic-test-secret',
      unknown: { request: 'raw-synthetic-metadata' },
    },
    { ...record, profileUid: 'profile-b', rawPreview: 'synthetic-legacy-b' },
  ])
  raw = legacy
  expect(readReviewHistory(storage, 'profile-a')).toEqual([
    { ...record, version: '1.2.3' },
  ])
  expect(raw).toBe(legacy)
  expect(writes).toBe(0)

  saveReviewRecord(storage, 'profile-a', {
    ...preview,
    manifestSha256: 'c'.repeat(64),
  })
  expect(writes).toBe(1)
  expect(raw).not.toMatch(/synthetic|account-4827|rawPreview|source/)
  expect(readReviewHistory(storage, 'profile-b')).toEqual([
    { ...record, profileUid: 'profile-b', version: '1.2.3' },
  ])
  expect(readReviewHistory(storage, 'profile-a')).toHaveLength(2)
})
