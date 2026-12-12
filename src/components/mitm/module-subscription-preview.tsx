import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import { type FormEvent, useEffect, useId, useState } from 'react'

import { previewMitmModuleSubscription } from '@/services/cmds'

import {
  readReviewHistory,
  reviewHistoryLimit,
  reviewHistoryStorageKey,
  saveReviewRecord,
} from './module-subscription-review-history'
import { errorDetail } from './rewrite-rule-model'

type Preview = Awaited<ReturnType<typeof previewMitmModuleSubscription>>
type LoadState = { source: string } & (
  | { kind: 'idle' | 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; preview: Preview }
)

const statusLabels = {
  added: 'Added',
  changed: 'Changed',
  removed: 'Removed',
} as const

function PreviewResult({ preview }: { preview: Preview }) {
  return (
    <Stack spacing={1} sx={{ overflowWrap: 'anywhere' }}>
      <Typography variant="subtitle1">{`${preview.name} (${preview.version})`}</Typography>
      <Typography variant="caption">{preview.id}</Typography>
      <Typography variant="caption">{`Manifest SHA256: ${preview.manifestSha256}`}</Typography>
      <Typography variant="caption">
        {preview.approvedSha256
          ? `Approved module SHA256: ${preview.approvedSha256}`
          : 'No approved revision for this module in this profile.'}
      </Typography>
      {preview.proposedHostnames.length > 0 && (
        <Typography variant="body2">
          Proposed hosts (unchanged by preview):{' '}
          {preview.proposedHostnames.join(', ')}
        </Typography>
      )}
      {!preview.changes.length && (
        <Typography variant="body2">
          No rule or script definition changes.
        </Typography>
      )}
      {preview.changes.map((change) => (
        <Box component="details" key={change.entry}>
          <Box component="summary" sx={{ cursor: 'pointer' }}>
            {`${statusLabels[change.status]}: ${change.entry}`}
          </Box>
          <Stack spacing={0.5} sx={{ pl: 2, pt: 0.5 }}>
            {change.fields.map((field) => (
              <Typography key={field.name} variant="body2">
                {field.name}: {field.approved ?? '—'} → {field.candidate ?? '—'}
              </Typography>
            ))}
          </Stack>
        </Box>
      ))}
      {preview.unverifiedAssets.length > 0 && (
        <Alert severity="warning">
          Referenced files were not downloaded. Their contents have not been
          compared.
        </Alert>
      )}
      {preview.unverifiedAssets.map((asset) => (
        <Stack key={asset.entry} spacing={0}>
          <Typography variant="body2">{`Not downloaded: ${asset.path}`}</Typography>
          <Typography variant="caption">
            {asset.entry}
            {asset.approvedSha256 &&
              ` · Previously approved content: ${asset.approvedSha256}`}
          </Typography>
        </Stack>
      ))}
    </Stack>
  )
}

type HistoryState =
  | { kind: 'loaded'; records: ReturnType<typeof readReviewHistory> }
  | { kind: 'unreadable' }

function reviewBaselineLabel(
  digest: string | null,
  baselines: ReadonlySet<string>,
) {
  if (digest === null) return 'No approved baseline'

  let length = 8
  for (const other of baselines) {
    if (other === digest) continue
    while (
      length < digest.length &&
      other.startsWith(digest.slice(0, length))
    ) {
      length++
    }
  }
  const shortDigest = digest.slice(0, length)
  return `Baseline: ${shortDigest}${length < digest.length ? '…' : ''}`
}

function ReviewHistory({ history }: { history: HistoryState }) {
  const historyId = useId()
  if (history.kind === 'unreadable') {
    return (
      <Alert severity="error">Local review history could not be loaded.</Alert>
    )
  }

  const { records } = history
  const baselines = new Set<string>()
  for (const { approvedSha256 } of records) {
    if (approvedSha256 !== null) baselines.add(approvedSha256)
  }
  return (
    <Stack spacing={1} sx={{ overflowWrap: 'anywhere' }}>
      <Typography variant="subtitle2">Saved review records</Typography>
      <Typography variant="caption">
        Historical comparisons only. Saving a record does not approve or apply a
        revision.
      </Typography>
      <Typography variant="caption">
        This view shows the current profile. All profiles share the latest{' '}
        {reviewHistoryLimit} saved records.
      </Typography>
      {records.length === 0 && (
        <Typography>No saved reviews for this profile.</Typography>
      )}
      {records.map((record, index) => (
        <Accordion
          key={`${record.manifestSha256}:${record.approvedSha256}`}
          disableGutters
          variant="outlined"
        >
          <AccordionSummary
            id={`${historyId}-summary-${index}`}
            aria-controls={`${historyId}-panel-${index}`}
            expandIcon={<ExpandMoreIcon />}
          >
            <span>
              {record.version ?? 'Version label not saved'} ·{' '}
              {new Date(record.savedAt).toLocaleString()} ·{' '}
              {reviewBaselineLabel(record.approvedSha256, baselines)}
            </span>
          </AccordionSummary>
          <AccordionDetails>
            <Stack spacing={0.5}>
              <Typography variant="caption">{`Manifest SHA256: ${record.manifestSha256}`}</Typography>
              <Typography variant="caption">
                {record.approvedSha256
                  ? `Baseline at review time: ${record.approvedSha256}`
                  : 'No approved baseline at review time.'}
              </Typography>
              <Typography variant="caption">
                {`Added: ${record.added} · Changed: ${record.changed} · Removed: ${record.removed}`}
              </Typography>
            </Stack>
          </AccordionDetails>
        </Accordion>
      ))}
    </Stack>
  )
}

function loadHistory(profileUid: string): HistoryState {
  try {
    return {
      kind: 'loaded',
      records: readReviewHistory(window.localStorage, profileUid),
    }
  } catch {
    return { kind: 'unreadable' }
  }
}

function useReviewHistory(profileUid: string) {
  const [history, setHistory] = useState(() => loadHistory(profileUid))

  useEffect(() => {
    const refresh = (event: StorageEvent) => {
      if (event.key !== null && event.key !== reviewHistoryStorageKey) return
      try {
        if (event.storageArea !== window.localStorage) return
      } catch {
        return
      }
      setHistory(loadHistory(profileUid))
    }
    window.addEventListener('storage', refresh)
    return () => window.removeEventListener('storage', refresh)
  }, [profileUid])

  return [history, setHistory] as const
}

function HistoryDialog({
  profileUid,
  close,
}: {
  profileUid: string
  close: () => void
}) {
  const [history] = useReviewHistory(profileUid)
  return (
    <Dialog open onClose={close} fullWidth maxWidth="md">
      <DialogTitle>Module subscription review history</DialogTitle>
      <DialogContent>
        <ReviewHistory history={history} />
      </DialogContent>
      <DialogActions>
        <Button onClick={close}>Close review history</Button>
      </DialogActions>
    </Dialog>
  )
}

export function ModuleSubscriptionHistoryButton({
  profileUid,
}: {
  profileUid: string
}) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button size="small" variant="outlined" onClick={() => setOpen(true)}>
        Review history
      </Button>
      {open && (
        <HistoryDialog profileUid={profileUid} close={() => setOpen(false)} />
      )}
    </>
  )
}

function PreviewDialog({
  profileUid,
  close,
}: {
  profileUid: string
  close: () => void
}) {
  const [state, setState] = useState<LoadState>({ kind: 'idle', source: '' })
  const [history, setHistory] = useReviewHistory(profileUid)
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saved' | 'error'>(
    'idle',
  )
  const saveHistory = () => {
    if (state.kind !== 'ready') return
    try {
      setHistory({
        kind: 'loaded',
        records: saveReviewRecord(
          window.localStorage,
          profileUid,
          state.preview,
        ),
      })
      setSaveStatus('saved')
    } catch {
      setSaveStatus('error')
    }
  }
  const { source } = state
  const busy = state.kind === 'loading'

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (busy || !source.trim()) return
    setSaveStatus('idle')
    setState({ kind: 'loading', source })
    try {
      const preview = await previewMitmModuleSubscription(
        profileUid,
        source.trim(),
      )
      setState({ kind: 'ready', source, preview })
    } catch (error) {
      setState({ kind: 'error', source, message: errorDetail(error) })
    }
  }

  return (
    <Dialog
      open
      onClose={close}
      fullWidth
      maxWidth="md"
      aria-labelledby="module-subscription-title"
    >
      <DialogTitle id="module-subscription-title">
        Module subscription preview
      </DialogTitle>
      <DialogContent>
        <Box
          component="form"
          id="module-subscription-form"
          onSubmit={(event) => void submit(event)}
        >
          <Stack spacing={2}>
            <Typography variant="body2" color="text.secondary">
              Fetch one public HTTPS manifest directly (without a proxy) and
              compare it with this profile’s approved revision. Nothing is
              installed, enabled or executed.
            </Typography>
            <TextField
              label="HTTPS manifest URL"
              type="url"
              value={source}
              disabled={busy}
              autoComplete="off"
              slotProps={{ htmlInput: { maxLength: 4096, spellCheck: false } }}
              onChange={(event) => {
                setSaveStatus('idle')
                setState({ kind: 'idle', source: event.target.value })
              }}
              fullWidth
            />
            {state.kind === 'error' && (
              <Alert severity="error">{state.message}</Alert>
            )}
            {state.kind === 'ready' && (
              <Stack spacing={1} sx={{ alignItems: 'flex-start' }}>
                <PreviewResult preview={state.preview} />
                <Button type="button" onClick={saveHistory}>
                  Save review record
                </Button>
              </Stack>
            )}
            {saveStatus === 'saved' && (
              <Alert severity="success" role="status">
                Review record saved locally. No revision was approved or
                applied.
              </Alert>
            )}
            {saveStatus === 'error' && (
              <Alert severity="error">
                Local review record could not be saved.
              </Alert>
            )}
            <ReviewHistory history={history} />
          </Stack>
        </Box>
      </DialogContent>
      <DialogActions>
        <Button type="button" onClick={close}>
          Close preview
        </Button>
        <Button
          type="submit"
          form="module-subscription-form"
          variant="contained"
          disabled={busy || !source.trim()}
        >
          {busy ? 'Fetching…' : 'Fetch preview'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

export function ModuleSubscriptionPreviewButton({
  profileUid,
}: {
  profileUid: string
}) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button size="small" variant="outlined" onClick={() => setOpen(true)}>
        Preview subscription
      </Button>
      {open && (
        <PreviewDialog
          key={profileUid}
          profileUid={profileUid}
          close={() => setOpen(false)}
        />
      )}
    </>
  )
}
