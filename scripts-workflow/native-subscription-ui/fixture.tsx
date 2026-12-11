import { useState } from 'react'
import { createRoot } from 'react-dom/client'

import { ModuleSubscriptionPreviewButton } from '@/components/mitm/module-subscription-preview'

function Fixture() {
  const [profile, setProfile] = useState('profile-a')

  return (
    <>
      <button type="button" onClick={() => setProfile('profile-a')}>
        Profile A
      </button>
      <button type="button" onClick={() => setProfile('profile-b')}>
        Profile B
      </button>
      <ModuleSubscriptionPreviewButton key={profile} profileUid={profile} />
    </>
  )
}

const root = document.getElementById('root')
if (!root) throw new Error('Missing fixture root')
createRoot(root).render(<Fixture />)
