import {
  Alert,
  Box,
  Button,
  Card,
  Chip,
  Divider,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  Switch,
  Typography,
} from '@mui/material'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import useSWR from 'swr'

import type { DiscoveredModulePreview } from '@/services/bindings'
import {
  getMitmProfileModules,
  revertMitmModuleApproval,
  setMitmModuleApproval,
  setMitmScriptAuthorization,
} from '@/services/cmds'

const MITM_MODULES_KEY = 'mitm-profile-modules'

export function ModuleListCard({
  profileUid,
  canRunScripts,
}: {
  profileUid: string
  canRunScripts: boolean
}) {
  const { t } = useTranslation()
  const [busyId, setBusyId] = useState<string | null>(null)
  const [actionError, setActionError] = useState(false)
  const [review, setReview] = useState<{
    profileUid: string
    module: DiscoveredModulePreview
  } | null>(null)
  const { data, error, mutate } = useSWR(
    [MITM_MODULES_KEY, profileUid],
    () => getMitmProfileModules(),
    {
      shouldRetryOnError: false,
    },
  )

  if (error)
    return (
      <Alert
        severity="error"
        action={
          <Button onClick={() => void mutate()}>
            {t('settings.moduleManagement.refresh')}
          </Button>
        }
      >
        {t('settings.moduleManagement.readError')}
      </Alert>
    )
  if (!data)
    return (
      <Alert severity="info">{t('settings.moduleManagement.loading')}</Alert>
    )
  if (data.profileUid !== profileUid)
    return (
      <Alert
        severity="info"
        action={
          <Button onClick={() => void mutate()}>
            {t('settings.moduleManagement.refresh')}
          </Button>
        }
      >
        {t('settings.moduleManagement.noWorkspace')}
      </Alert>
    )

  const updateApproval = async (
    mod: DiscoveredModulePreview,
    enabled: boolean,
  ) => {
    if (!data.profileUid) return
    setBusyId(mod.id)
    setActionError(false)
    try {
      const updated = await setMitmModuleApproval(
        data.profileUid,
        mod.id,
        mod.contentSha256,
        enabled,
      )
      await mutate(updated, { revalidate: false })
    } catch {
      setActionError(true)
    } finally {
      setBusyId(null)
    }
  }

  // `revertAvailable` means an earlier approval was retained by the backend.
  // Showing the control on a module with no approved revision would offer a
  // swap that cannot happen.
  const canRevert = (mod: DiscoveredModulePreview) =>
    mod.revertAvailable && mod.approvedSha256 !== null

  const revertApproval = async (mod: DiscoveredModulePreview) => {
    if (!data.profileUid || !mod.approvedSha256) return
    setBusyId(mod.id)
    setActionError(false)
    try {
      const updated = await revertMitmModuleApproval(
        data.profileUid,
        mod.id,
        mod.approvedSha256,
      )
      await mutate(updated, { revalidate: false })
    } catch {
      setActionError(true)
    } finally {
      setBusyId(null)
    }
  }

  const updateScriptAuthorization = async (
    profileUid: string,
    mod: DiscoveredModulePreview,
    authorized: boolean,
  ) => {
    if (!canRunScripts || data.profileUid !== profileUid || busyId !== null)
      return
    setBusyId(mod.id)
    setActionError(false)
    setReview(null)
    try {
      const updated = await setMitmScriptAuthorization(
        profileUid,
        mod.id,
        mod.contentSha256,
        authorized,
      )
      await mutate(updated, { revalidate: false })
    } catch {
      setActionError(true)
    } finally {
      setBusyId(null)
    }
  }

  return (
    <Card variant="outlined" sx={{ p: 2 }}>
      <Stack spacing={1.5}>
        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
          {t('settings.moduleManagement.list')}
        </Typography>
        {actionError && (
          <Alert severity="error">
            {t('settings.moduleManagement.actionError')}
          </Alert>
        )}
        {!data.modules.length && (
          <Alert severity="info">
            {t('settings.moduleManagement.noModules')}
          </Alert>
        )}
        {data.diagnostics.map((diag) => (
          <Alert
            key={`${diag.manifestPath}:${diag.line ?? 0}:${diag.message}`}
            severity="warning"
          >
            {t('settings.moduleManagement.diagnostic', {
              location: `${diag.manifestPath}${diag.line ? `:${diag.line}` : ''}`,
            })}
          </Alert>
        ))}
        {data.modules.map((mod, idx) => {
          const needsApproval =
            mod.state === 'unapproved' || mod.state === 'update_pending'
          return (
            <Stack key={mod.id} spacing={0.75}>
              {idx > 0 && <Divider />}
              <Stack
                direction="row"
                spacing={1}
                sx={{ alignItems: 'center', justifyContent: 'space-between' }}
              >
                <Box sx={{ minWidth: 0 }}>
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {`${mod.name} (${mod.version})`}
                  </Typography>
                  <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ fontFamily: 'monospace', overflowWrap: 'anywhere' }}
                  >
                    {`${mod.id} · ${mod.manifestPath} · sha256:${mod.contentSha256.slice(0, 12)}`}
                  </Typography>
                  <Typography
                    variant="caption"
                    component="div"
                    color="text.secondary"
                  >
                    {t('settings.moduleManagement.counts', {
                      rules: mod.rewriteCount,
                      scripts: mod.scriptCount,
                    })}
                  </Typography>
                </Box>
                <Stack
                  direction="row"
                  spacing={1}
                  sx={{ alignItems: 'center' }}
                >
                  <Chip
                    size="small"
                    label={t(`settings.moduleManagement.${mod.state}`)}
                  />
                  {needsApproval && mod.enabled && (
                    <Button
                      size="small"
                      disabled={busyId !== null}
                      onClick={() => void updateApproval(mod, false)}
                    >
                      {t('settings.moduleManagement.disable')}
                    </Button>
                  )}
                  {canRevert(mod) && (
                    <Button
                      size="small"
                      disabled={busyId !== null}
                      onClick={() => void revertApproval(mod)}
                    >
                      {t('settings.moduleManagement.restore')}
                    </Button>
                  )}
                  {needsApproval ? (
                    <Button
                      size="small"
                      variant="outlined"
                      disabled={busyId !== null}
                      onClick={() => void updateApproval(mod, true)}
                    >
                      {t('settings.moduleManagement.approve')}
                    </Button>
                  ) : (
                    <Switch
                      checked={mod.enabled}
                      disabled={busyId !== null}
                      slotProps={{
                        input: {
                          'aria-label': t('settings.moduleManagement.enable', {
                            id: mod.id,
                          }),
                        },
                      }}
                      onChange={(_, checked) =>
                        void updateApproval(mod, checked)
                      }
                    />
                  )}
                </Stack>
              </Stack>
              {mod.scriptCount > 0 && (
                <Stack
                  direction="row"
                  spacing={1}
                  sx={{ alignItems: 'center', flexWrap: 'wrap' }}
                >
                  <Typography variant="caption" color="text.secondary">
                    {!canRunScripts
                      ? t('settings.moduleManagement.scriptUnsupported')
                      : mod.scriptAuthorized
                        ? t('settings.moduleManagement.consentGranted')
                        : t('settings.moduleManagement.consentRequired')}
                  </Typography>
                  <Button
                    size="small"
                    disabled={
                      busyId !== null ||
                      (canRunScripts &&
                        !mod.scriptAuthorized &&
                        !mod.scriptAuthorizationReady)
                    }
                    onClick={() => {
                      if (!data.profileUid) return
                      if (canRunScripts && mod.scriptAuthorized) {
                        void updateScriptAuthorization(
                          data.profileUid,
                          mod,
                          false,
                        )
                      } else {
                        setReview({ profileUid: data.profileUid, module: mod })
                      }
                    }}
                  >
                    {!canRunScripts
                      ? t('settings.moduleManagement.reviewSource')
                      : mod.scriptAuthorized
                        ? t('settings.moduleManagement.revoke')
                        : t('settings.moduleManagement.reviewConsent')}
                  </Button>
                  {canRunScripts && !mod.scriptAuthorizationReady && (
                    <Typography variant="caption" color="text.secondary">
                      {t('settings.moduleManagement.consentNotReady')}
                    </Typography>
                  )}
                </Stack>
              )}
              {mod.missingMitmHostnames.length > 0 && (
                <Alert severity="info">
                  {t('settings.moduleManagement.missingHosts', {
                    hosts: mod.missingMitmHostnames.join(', '),
                  })}
                </Alert>
              )}
            </Stack>
          )
        })}
      </Stack>
      <Dialog
        open={review !== null}
        onClose={() => setReview(null)}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>
          {t(
            canRunScripts
              ? 'settings.moduleManagement.authorizeTitle'
              : 'settings.moduleManagement.reviewSource',
          )}
        </DialogTitle>
        <DialogContent>
          {review && (
            <Stack spacing={1.5}>
              <Alert severity="warning">
                {t(
                  canRunScripts
                    ? 'settings.moduleManagement.scriptWarning'
                    : 'settings.moduleManagement.scriptUnsupported',
                )}
              </Alert>
              <Typography variant="body2" sx={{ overflowWrap: 'anywhere' }}>
                {review.module.id} · {review.module.version} · SHA256:{' '}
                {review.module.contentSha256}
              </Typography>
              {review.module.scripts.map((script) => (
                <Box key={script.id} sx={{ overflowWrap: 'anywhere' }}>
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {script.id} · {script.phase}
                  </Typography>
                  <Typography variant="caption" component="div">
                    {script.method ?? t('settings.moduleManagement.anyMethod')}{' '}
                    · {script.host}
                    {script.path ?? t('settings.moduleManagement.anyPath')}
                  </Typography>
                  {script.regex && (
                    <Typography variant="caption" component="div">
                      {t('settings.moduleManagement.regex', {
                        regex: script.regex,
                      })}
                    </Typography>
                  )}
                  <Typography variant="caption" component="div">
                    {script.sourcePath} · SHA256: {script.sourceSha256}
                  </Typography>
                  <Typography variant="caption" component="div">
                    {script.requiresBody
                      ? t('settings.moduleManagement.bodyAccess', {
                          bytes: script.maxSize,
                        })
                      : t('settings.moduleManagement.noBody')}{' '}
                    ·{' '}
                    {t('settings.moduleManagement.timeout', {
                      seconds: script.timeout,
                    })}
                  </Typography>
                </Box>
              ))}
            </Stack>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setReview(null)}>
            {t(
              canRunScripts
                ? 'settings.moduleManagement.cancel'
                : 'settings.moduleManagement.close',
            )}
          </Button>
          {canRunScripts && (
            <Button
              variant="contained"
              disabled={
                !review ||
                busyId !== null ||
                review.profileUid !== data.profileUid
              }
              onClick={() => {
                if (review)
                  void updateScriptAuthorization(
                    review.profileUid,
                    review.module,
                    true,
                  )
              }}
            >
              {t('settings.moduleManagement.authorize')}
            </Button>
          )}
        </DialogActions>
      </Dialog>
    </Card>
  )
}
