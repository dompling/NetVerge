import { Alert, Button, Card, Stack, Typography } from '@mui/material'
import { useTranslation } from 'react-i18next'
import useSWR from 'swr'

import { BasePage } from '@/components/base'
import { canPreviewMitmSubscription } from '@/components/mitm/mitm-view-model'
import { ModuleListCard } from '@/components/mitm/module-list-card'
import {
  ModuleSubscriptionHistoryButton,
  ModuleSubscriptionPreviewButton,
} from '@/components/mitm/module-subscription-preview'
import { useProfiles } from '@/hooks/use-profiles'
import { getMitmStatus } from '@/services/cmds'
import getSystem from '@/utils/get-system'

export default function ModuleManagementPage() {
  const { t } = useTranslation()
  const {
    current,
    error: profileError,
    isLoading: profilesLoading,
  } = useProfiles()
  const {
    data: status,
    error,
    isValidating,
    mutate,
  } = useSWR('netverge-module-management-capability', getMitmStatus, {
    shouldRetryOnError: false,
  })
  const profileUid =
    (current?.type === 'local' || current?.type === 'remote') &&
    current.file === `${current.uid}/config.yaml`
      ? current.uid
      : null
  const available = !error && canPreviewMitmSubscription(status)
  const macOS = getSystem() === 'macos'

  return (
    <BasePage title={t('settings.moduleManagement.title')}>
      <Stack spacing={1.5}>
        {error || profileError ? (
          <Alert
            severity="error"
            action={
              error && (
                <Button onClick={() => void mutate()}>
                  {t('settings.moduleManagement.refresh')}
                </Button>
              )
            }
          >
            {t('settings.moduleManagement.readError')}
          </Alert>
        ) : (!status && isValidating) || (!current && profilesLoading) ? (
          <Alert severity="info">
            {t('settings.moduleManagement.loading')}
          </Alert>
        ) : !current ? (
          <Alert severity="info">
            {t('settings.moduleManagement.noProfile')}
          </Alert>
        ) : (
          !profileUid && (
            <Alert severity="info">
              {t('settings.moduleManagement.noWorkspace')}
            </Alert>
          )
        )}
        {status && !available && !error && (
          <Alert severity="info">
            {t('settings.moduleManagement.unavailable')}
          </Alert>
        )}
        {macOS && available && (
          <>
            <Alert severity="info">
              {t('settings.moduleManagement.macLocalOnly')}
            </Alert>
            <Alert severity="warning">
              {t('settings.moduleManagement.scriptUnsupported')}
            </Alert>
          </>
        )}
        {profileUid && !profileError && (
          <Card variant="outlined" sx={{ p: 2 }}>
            <Stack
              direction="row"
              spacing={1}
              sx={{ alignItems: 'center', justifyContent: 'space-between' }}
            >
              <Typography variant="subtitle2">
                {t('settings.moduleManagement.subscription')}
              </Typography>
              {available ? (
                <ModuleSubscriptionPreviewButton
                  key={profileUid}
                  profileUid={profileUid}
                />
              ) : (
                <ModuleSubscriptionHistoryButton
                  key={profileUid}
                  profileUid={profileUid}
                />
              )}
            </Stack>
          </Card>
        )}
        {profileUid && !profileError && available && (
          <ModuleListCard
            key={profileUid}
            profileUid={profileUid}
            canRunScripts={!macOS}
          />
        )}
      </Stack>
    </BasePage>
  )
}
