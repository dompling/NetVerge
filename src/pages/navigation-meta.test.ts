import { describe, expect, it } from 'vitest'

import en from '@/locales/en/settings.json'
import zh from '@/locales/zh/settings.json'

import { isNavigationItemAvailable, navigationItems } from './_navigation-meta'

describe('MITM navigation', () => {
  it('has a dedicated unique route', () => {
    expect(navigationItems.mitm.path).toBe('/mitm')
    const paths = Object.values(navigationItems).map(({ path }) => path)
    expect(new Set(paths).size).toBe(paths.length)
  })

  it('only exposes MITM on current desktop targets', () => {
    expect(isNavigationItemAvailable('/mitm', 'windows')).toBe(true)
    expect(isNavigationItemAvailable('/mitm', 'macos')).toBe(true)
    expect(isNavigationItemAvailable('/mitm', 'linux')).toBe(false)
    expect(isNavigationItemAvailable('/settings', 'linux')).toBe(true)
  })
})

describe('module management navigation', () => {
  it('offers a separate route in both supported desktop builds', () => {
    const { path, label } = navigationItems.moduleManagement
    expect(path).toBe('/module-management')
    expect(label).toBe('settings.moduleManagement.title')
    expect(isNavigationItemAvailable(path, 'macos')).toBe(true)
    expect(isNavigationItemAvailable(path, 'windows')).toBe(true)
    expect(isNavigationItemAvailable(path, 'linux')).toBe(false)
  })

  it('keeps English and Simplified Chinese copy and placeholders in sync', () => {
    expect(Object.keys(zh.moduleManagement)).toEqual(
      Object.keys(en.moduleManagement),
    )
    for (const key of Object.keys(
      en.moduleManagement,
    ) as (keyof typeof en.moduleManagement)[]) {
      const placeholders = (label: string) =>
        (label.match(/{{\w+}}/g) ?? []).sort()
      expect(zh.moduleManagement[key].trim()).not.toBe('')
      expect(placeholders(zh.moduleManagement[key])).toEqual(
        placeholders(en.moduleManagement[key]),
      )
    }
  })
})
