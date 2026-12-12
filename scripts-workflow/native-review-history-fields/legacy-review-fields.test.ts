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

it('shares the latest 20 records across profiles without mixing their display', () => {
  const history = new Map<string, string>()
  const storage = {
    getItem: (key: string) => history.get(key) ?? null,
    setItem: (key: string, value: string) => { history.set(key, value) },
  }
  const preview = (id: number) => ({
    version: '1.2.3',
    manifestSha256: id.toString(16).padStart(64, '0'),
    approvedSha256: null,
    changes: [],
  })

  saveReviewRecord(storage, 'profile-a', preview(0))
  for (let i = 1; i < 20; i++) {
    saveReviewRecord(storage, 'profile-b', preview(i))
  }
  expect(readReviewHistory(storage, 'profile-a')).toMatchObject([
    { profileUid: 'profile-a', manifestSha256: preview(0).manifestSha256 },
  ])
  const before = readReviewHistory(storage, 'profile-b')
  expect(before).toHaveLength(19)
  expect(before.every((row) => row.profileUid === 'profile-b')).toBe(true)

  saveReviewRecord(storage, 'profile-b', preview(20))
  const after = readReviewHistory(storage, 'profile-b')
  expect(readReviewHistory(storage, 'profile-a')).toEqual([])
  expect(after.map((row) => row.manifestSha256)).toEqual(
    Array.from({ length: 20 }, (_, i) => preview(20 - i).manifestSha256),
  )
})

it('distinguishes a missing key from a corrupt empty string without overwriting it', () => {
  let raw: string | null = null
  const writes: string[] = []
  const storage = {
    getItem: () => raw,
    setItem: (_key: string, text: string) => {
      writes.push(text)
      raw = text
    },
  }
  const preview = {
    version: '1.2.3',
    manifestSha256: 'a'.repeat(64),
    approvedSha256: null,
    changes: [] as const,
  }
  expect(readReviewHistory(storage, 'profile-a')).toEqual([])
  expect(writes).toEqual([])
  saveReviewRecord(storage, 'profile-a', preview)
  expect(writes).toHaveLength(1)

  raw = ''
  expect(() => readReviewHistory(storage, 'profile-a')).toThrow()
  expect(() => saveReviewRecord(storage, 'profile-a', preview)).toThrow()
  expect(writes).toHaveLength(1)
  expect(raw).toBe('')
})

it.each(['manifestSha256', 'approvedSha256'] as const)(
  'refuses an invalid %s before writing any history',
  (field) => {
    let raw: string | null = null
    let writes = 0
    const storage = {
      getItem: () => raw,
      setItem: (_key: string, value: string) => {
        raw = value
        writes++
      },
    }
    const valid = {
      version: '1.2.3',
      manifestSha256: 'a'.repeat(64),
      approvedSha256: null,
      changes: [] as const,
    }
    saveReviewRecord(storage, 'profile-a', valid)
    const original = raw
    expect(() => saveReviewRecord(storage, 'profile-a', {
      ...valid,
      [field]: 'not-a-digest',
    })).toThrow('Invalid local review record.')
    expect(writes).toBe(1)
    expect(raw).toBe(original)
    expect(readReviewHistory(storage, 'profile-a')).toHaveLength(1)
  },
)
