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
import { useTranslation } from 'react-i18next'

import { previewMitmModuleSubscription } from '@/services/cmds'

import {
  readReviewHistory,
  reviewHistoryLimit,
  reviewHistoryStorageKey,
  saveReviewRecord,
} from './module-subscription-review-history'

type Preview = Awaited<ReturnType<typeof previewMitmModuleSubscription>>
type LoadState = { source: string } & (
  | { kind: 'idle' | 'loading' }
  | { kind: 'error' }
  | { kind: 'ready'; preview: Preview }
)

function PreviewResult({ preview }: { preview: Preview }) {
  const { t } = useTranslation()
  return (
    <Stack spacing={1} sx={{ overflowWrap: 'anywhere' }}>
      <Typography variant="subtitle1">{`${preview.name} (${preview.version})`}</Typography>
      <Typography variant="caption">{preview.id}</Typography>
      <Typography variant="caption">
        {t('settings.moduleManagement.manifestSha', {
          digest: preview.manifestSha256,
        })}
      </Typography>
      <Typography variant="caption">
        {preview.approvedSha256
          ? t('settings.moduleManagement.approvedSha', {
              digest: preview.approvedSha256,
            })
          : t('settings.moduleManagement.noApproved')}
      </Typography>
      {preview.proposedHostnames.length > 0 && (
        <Typography variant="body2">
          {t('settings.moduleManagement.proposed', {
            hosts: preview.proposedHostnames.join(', '),
          })}
        </Typography>
      )}
      {!preview.changes.length && (
        <Typography variant="body2">
          {t('settings.moduleManagement.noChanges')}
        </Typography>
      )}
      {preview.changes.map((change) => (
        <Accordion key={change.entry} disableGutters variant="outlined">
          <AccordionSummary expandIcon={<ExpandMoreIcon />}>
            {t('settings.moduleManagement.changeEntry', {
              status: t(`settings.moduleManagement.${change.status}`),
              entry: change.entry,
            })}
          </AccordionSummary>
          <AccordionDetails>
            {change.fields.map((field) => (
              <Typography key={field.name} variant="body2">
                {field.name}: {field.approved ?? '—'} → {field.candidate ?? '—'}
              </Typography>
            ))}
          </AccordionDetails>
        </Accordion>
      ))}
      {preview.unverifiedAssets.length > 0 && (
        <Alert severity="warning">
          {t('settings.moduleManagement.unverified')}
        </Alert>
      )}
      {preview.unverifiedAssets.map((asset) => (
        <Stack key={asset.entry} spacing={0}>
          <Typography variant="body2">
            {t('settings.moduleManagement.notDownloaded', { path: asset.path })}
          </Typography>
          <Typography variant="caption">
            {asset.entry}
            {asset.approvedSha256 &&
              t('settings.moduleManagement.previousContent', {
                digest: asset.approvedSha256,
              })}
          </Typography>
        </Stack>
      ))}
    </Stack>
  )
}

type HistoryState =
  | { kind: 'loaded'; records: ReturnType<typeof readReviewHistory> }
  | { kind: 'unreadable' }

function reviewBaselinePrefix(digest: string, baselines: ReadonlySet<string>) {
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
  return `${shortDigest}${length < digest.length ? '…' : ''}`
}

function ReviewHistory({ history }: { history: HistoryState }) {
  const { t } = useTranslation()
  const { i18n } = useTranslation()
  const historyId = useId()
  if (history.kind === 'unreadable') {
    return (
      <Alert severity="error">
        {t('settings.moduleManagement.historyError')}
      </Alert>
    )
  }

  const { records } = history
  const baselines = new Set<string>()
  for (const { approvedSha256 } of records) {
    if (approvedSha256 !== null) baselines.add(approvedSha256)
  }
  return (
    <Stack spacing={1} sx={{ overflowWrap: 'anywhere' }}>
      <Typography variant="subtitle2">
        {t('settings.moduleManagement.savedRecords')}
      </Typography>
      <Typography variant="caption">
        {t('settings.moduleManagement.historyOnly')}
      </Typography>
      <Typography variant="caption">
        {t('settings.moduleManagement.historyLimit', {
          count: reviewHistoryLimit,
        })}
      </Typography>
      {records.length === 0 && (
        <Typography>{t('settings.moduleManagement.noReviews')}</Typography>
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
              {record.version ?? t('settings.moduleManagement.noVersion')} ·{' '}
              {new Date(record.savedAt).toLocaleString(
                i18n.resolvedLanguage === 'zh' ? 'zh-CN' : undefined,
              )}{' '}
              ·{' '}
              {record.approvedSha256 === null
                ? t('settings.moduleManagement.noBaseline')
                : t('settings.moduleManagement.baseline', {
                    digest: reviewBaselinePrefix(
                      record.approvedSha256,
                      baselines,
                    ),
                  })}
            </span>
          </AccordionSummary>
          <AccordionDetails>
            <Stack spacing={0.5}>
              <Typography variant="caption">
                {t('settings.moduleManagement.manifestSha', {
                  digest: record.manifestSha256,
                })}
              </Typography>
              <Typography variant="caption">
                {record.approvedSha256
                  ? t('settings.moduleManagement.historicalBaseline', {
                      digest: record.approvedSha256,
                    })
                  : t('settings.moduleManagement.noHistoricalBaseline')}
              </Typography>
              <Typography variant="caption">
                {t('settings.moduleManagement.changeCounts', {
                  added: record.added,
                  changed: record.changed,
                  removed: record.removed,
                })}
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
  const { t } = useTranslation()
  const [history] = useReviewHistory(profileUid)
  return (
    <Dialog open onClose={close} fullWidth maxWidth="md">
      <DialogTitle>{t('settings.moduleManagement.historyTitle')}</DialogTitle>
      <DialogContent>
        <ReviewHistory history={history} />
      </DialogContent>
      <DialogActions>
        <Button onClick={close}>
          {t('settings.moduleManagement.closeHistory')}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

export function ModuleSubscriptionHistoryButton({
  profileUid,
}: {
  profileUid: string
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button size="small" variant="outlined" onClick={() => setOpen(true)}>
        {t('settings.moduleManagement.history')}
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
  const { t } = useTranslation()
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
    } catch {
      setState({ kind: 'error', source })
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
        {t('settings.moduleManagement.previewTitle')}
      </DialogTitle>
      <DialogContent>
        <Box
          component="form"
          id="module-subscription-form"
          onSubmit={(event) => void submit(event)}
        >
          <Stack spacing={2}>
            <Typography variant="body2" color="text.secondary">
              {t('settings.moduleManagement.previewHelp')}
            </Typography>
            <TextField
              label={t('settings.moduleManagement.manifestUrl')}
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
              <Alert severity="error">
                {t('settings.moduleManagement.previewError')}
              </Alert>
            )}
            {state.kind === 'ready' && (
              <Stack spacing={1} sx={{ alignItems: 'flex-start' }}>
                <PreviewResult preview={state.preview} />
                <Button type="button" onClick={saveHistory}>
                  {t('settings.moduleManagement.saveRecord')}
                </Button>
              </Stack>
            )}
            {saveStatus === 'saved' && (
              <Alert severity="success" role="status">
                {t('settings.moduleManagement.saved')}
              </Alert>
            )}
            {saveStatus === 'error' && (
              <Alert severity="error">
                {t('settings.moduleManagement.saveError')}
              </Alert>
            )}
            <ReviewHistory history={history} />
          </Stack>
        </Box>
      </DialogContent>
      <DialogActions>
        <Button type="button" onClick={close}>
          {t('settings.moduleManagement.closePreview')}
        </Button>
        <Button
          type="submit"
          form="module-subscription-form"
          variant="contained"
          disabled={busy || !source.trim()}
        >
          {busy
            ? t('settings.moduleManagement.fetching')
            : t('settings.moduleManagement.fetch')}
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
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button size="small" variant="outlined" onClick={() => setOpen(true)}>
        {t('settings.moduleManagement.preview')}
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
