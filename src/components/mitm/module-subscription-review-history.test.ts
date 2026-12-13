import { describe, expect, it } from 'vitest'

import {
  readReviewHistory,
  saveReviewRecord,
} from './module-subscription-review-history'

const candidate = 'a'.repeat(64)
const baseline = 'b'.repeat(64)
const preview = {
  version: '1.2.3',
  manifestSha256: candidate,
  approvedSha256: baseline,
  changes: [{ status: 'added' }, { status: 'changed' }, { status: 'changed' }],
} as const

function localStorageFixture() {
  let raw: string | null = null
  return {
    getItem: () => raw,
    setItem: (_key: string, value: string) => {
      raw = value
    },
  }
}

describe('native module subscription review history', () => {
  it('saves an explicit summary and reads it back without a preview', () => {
    const storage = localStorageFixture()
    expect(readReviewHistory(storage, 'profile-a')).toEqual([])
    const saved = saveReviewRecord(storage, 'profile-a', preview)
    expect(saved).toEqual([
      {
        profileUid: 'profile-a',
        version: '1.2.3',
        manifestSha256: candidate,
        approvedSha256: baseline,
        savedAt: expect.any(String),
        added: 1,
        changed: 2,
        removed: 0,
      },
    ])
    expect(readReviewHistory(storage, 'profile-a')).toEqual(saved)
    expect(readReviewHistory(storage, 'profile-b')).toEqual([])
  })

  it('preserves distinct comparison baselines for the same manifest', () => {
    const storage = localStorageFixture()
    saveReviewRecord(storage, 'profile-a', preview)
    const updated = { ...preview, approvedSha256: null, changes: [] }
    saveReviewRecord(storage, 'profile-a', updated)
    const records = saveReviewRecord(storage, 'profile-a', updated)
    expect(records).toMatchObject([
      { manifestSha256: candidate, approvedSha256: null, changed: 0 },
      { manifestSha256: candidate, approvedSha256: baseline, changed: 2 },
    ])
  })

  it('does not persist the source, raw preview fields, or a URL-shaped label', () => {
    const storage = localStorageFixture()
    const secret = 'synthetic-secret'
    const unsafe = {
      ...preview,
      version: `https://example.test/${secret}`,
      source: `https://example.test/?token=${secret}`,
      changes: [{ status: 'removed', fields: [{ approved: secret }] }],
      proposedHostnames: [secret],
      unverifiedAssets: [{ path: secret }],
    } as const
    saveReviewRecord(storage, 'profile-a', unsafe)
    expect(storage.getItem()).not.toContain(secret)
    expect(readReviewHistory(storage, 'profile-a')).toMatchObject([
      { version: null, removed: 1 },
    ])
  })

  it('rejects unknown change statuses without rewriting saved history', () => {
    const storage = localStorageFixture()
    saveReviewRecord(storage, 'profile-a', preview)
    const before = storage.getItem()
    const invalid = {
      ...preview,
      changes: [{ status: 'added' }, { status: 'synthetic-private-label' }],
    } as unknown as typeof preview

    expect(() => saveReviewRecord(storage, 'profile-a', invalid)).toThrow(
      'Invalid local review record.',
    )
    expect(storage.getItem()).toBe(before)
  })

  it('keeps only the numeric core of a version label', () => {
    const storage = localStorageFixture()
    saveReviewRecord(storage, 'profile-a', {
      ...preview,
      version: '1.2.3-rc.account-4827+build-947',
    })
    saveReviewRecord(storage, 'profile-b', {
      ...preview,
      version: 'customer-938',
    })
    expect(storage.getItem()).not.toMatch(/account|customer|build/)
    expect(readReviewHistory(storage, 'profile-a')).toMatchObject([
      { version: '1.2.3', manifestSha256: candidate, changed: 2 },
    ])
    expect(readReviewHistory(storage, 'profile-b')).toMatchObject([
      { version: null, manifestSha256: candidate, changed: 2 },
    ])
  })

  it('hides legacy label suffixes and removes them on the next explicit save', () => {
    const storage = localStorageFixture()
    const [first] = saveReviewRecord(storage, 'profile-a', preview)
    const legacy = JSON.stringify([{ ...first, version: '1.2.3+account-4827' }])
    storage.setItem('', legacy)
    expect(readReviewHistory(storage, 'profile-a')).toMatchObject([
      { version: '1.2.3', approvedSha256: baseline },
    ])
    expect(storage.getItem()).toBe(legacy)

    saveReviewRecord(storage, 'profile-b', preview)
    expect(storage.getItem()).not.toContain('account-4827')
    expect(readReviewHistory(storage, 'profile-a')).toMatchObject([
      { version: '1.2.3', approvedSha256: baseline },
    ])
  })

  it('bounds retained records and keeps the newest comparisons', () => {
    const storage = localStorageFixture()
    for (let i = 0; i < 22; i++) {
      saveReviewRecord(storage, 'profile-a', {
        ...preview,
        manifestSha256: i.toString(16).padStart(64, '0'),
      })
    }
    const records = readReviewHistory(storage, 'profile-a')
    expect(records).toHaveLength(20)
    expect(records[0].manifestSha256).toBe('15'.padStart(64, '0'))
    expect(records[19].manifestSha256).toBe('2'.padStart(64, '0'))
  })
})
