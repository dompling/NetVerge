import { Typography } from '@mui/material'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import type { ActiveProfileStorage } from '@/services/bindings'
import { getActiveProfileStorage } from '@/services/cmds'

type StorageStatus = ActiveProfileStorage | 'checking' | 'unknown'

const statusKeys = {
  checking: 'profiles.page.storageStatus.checking',
  no_selection: 'profiles.page.storageStatus.noSelection',
  legacy_file: 'profiles.page.storageStatus.legacyFile',
  workspace_file: 'profiles.page.storageStatus.workspaceFile',
  unavailable: 'profiles.page.storageStatus.unavailable',
  unknown: 'profiles.page.storageStatus.unknown',
} as const satisfies Record<StorageStatus, string>

export function ProfileStorageStatus({ switching }: { switching: boolean }) {
  const { t } = useTranslation()
  const [status, setStatus] = useState<StorageStatus>('checking')

  useEffect(() => {
    if (switching) return

    // A response can complete after this profile's status has unmounted.
    let cancelled = false
    void getActiveProfileStorage().then(
      (value) => {
        if (!cancelled) setStatus(value)
      },
      () => {
        if (!cancelled) setStatus('unknown')
      },
    )
    return () => {
      cancelled = true
    }
  }, [switching])

  return (
    <Typography
      role="status"
      variant="body2"
      color="text.secondary"
      sx={{ mx: '10px', mt: 0.5 }}
    >
      {t('profiles.page.storageStatus.label')}: {t(statusKeys[status])}
    </Typography>
  )
}
