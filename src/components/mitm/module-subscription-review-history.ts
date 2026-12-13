export const reviewHistoryStorageKey = 'netverge.moduleSubscriptionReviews.v1'
export const reviewHistoryLimit = 20
const versionLabel = /^[A-Za-z0-9][A-Za-z0-9.+_-]{0,31}$/
const numericVersion = /^(\d{1,4}\.\d{1,4}\.\d{1,4})(?:[-+][A-Za-z0-9.+_-]+)?$/
const digest = /^[0-9a-f]{64}$/

type PreviewSummary = {
  version: string
  manifestSha256: string
  approvedSha256: string | null
  changes: ReadonlyArray<{ status: 'added' | 'changed' | 'removed' }>
}

interface ReviewRecord {
  profileUid: string
  version: string | null
  manifestSha256: string
  approvedSha256: string | null
  savedAt: string
  added: number
  changed: number
  removed: number
}

function isReviewRecord(value: unknown): value is ReviewRecord {
  if (value === null || typeof value !== 'object') return false
  const row = value as Partial<ReviewRecord>
  return (
    typeof row.profileUid === 'string' &&
    (row.version === null ||
      (typeof row.version === 'string' && versionLabel.test(row.version))) &&
    typeof row.manifestSha256 === 'string' &&
    digest.test(row.manifestSha256) &&
    (row.approvedSha256 === null ||
      (typeof row.approvedSha256 === 'string' &&
        digest.test(row.approvedSha256))) &&
    typeof row.savedAt === 'string' &&
    Number.isFinite(Date.parse(row.savedAt)) &&
    [row.added, row.changed, row.removed].every(
      (count) =>
        typeof count === 'number' && Number.isSafeInteger(count) && count >= 0,
    )
  )
}

function retainedVersion(value: string | null) {
  return value && versionLabel.test(value)
    ? (numericVersion.exec(value)?.[1] ?? null)
    : null
}

function readRecords(storage: Pick<Storage, 'getItem'>): ReviewRecord[] {
  const raw = storage.getItem(reviewHistoryStorageKey)
  if (raw === null) return []
  const records: unknown = JSON.parse(raw)
  if (!Array.isArray(records) || !records.every(isReviewRecord)) {
    throw new Error('Invalid local review history.')
  }
  return records.slice(0, reviewHistoryLimit).map((row) => ({
    profileUid: row.profileUid,
    version: retainedVersion(row.version),
    manifestSha256: row.manifestSha256,
    approvedSha256: row.approvedSha256,
    savedAt: new Date(row.savedAt).toISOString(),
    added: row.added,
    changed: row.changed,
    removed: row.removed,
  }))
}

export function readReviewHistory(
  storage: Pick<Storage, 'getItem'>,
  profileUid: string,
) {
  return readRecords(storage).filter((row) => row.profileUid === profileUid)
}

export function saveReviewRecord(
  storage: Pick<Storage, 'getItem' | 'setItem'>,
  profileUid: string,
  preview: PreviewSummary,
) {
  const record: ReviewRecord = {
    profileUid,
    version: retainedVersion(preview.version),
    manifestSha256: preview.manifestSha256,
    approvedSha256: preview.approvedSha256,
    savedAt: new Date().toISOString(),
    added: 0,
    changed: 0,
    removed: 0,
  }
  for (const { status } of preview.changes) {
    switch (status) {
      case 'added':
      case 'changed':
      case 'removed':
        record[status]++
        break
      default:
        throw new Error('Invalid local review record.')
    }
  }

  if (!isReviewRecord(record)) {
    throw new Error('Invalid local review record.')
  }

  const retained = readRecords(storage).filter(
    (row) =>
      row.profileUid !== profileUid ||
      row.manifestSha256 !== record.manifestSha256 ||
      row.approvedSha256 !== record.approvedSha256,
  )
  const next = [record, ...retained].slice(0, reviewHistoryLimit)
  storage.setItem(reviewHistoryStorageKey, JSON.stringify(next))
  return next.filter((row) => row.profileUid === profileUid)
}
