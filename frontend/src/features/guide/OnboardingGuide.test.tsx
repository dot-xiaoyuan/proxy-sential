import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryRouter, useLocation } from 'react-router-dom'

import type { Session } from '../../shared/api/types'
import { GUIDE_STEPS, resolveGuideSteps } from './guideSteps'
import { OnboardingGuide } from './OnboardingGuide'

const adminSession: Session = {
  user: { id: 'u-admin', name: '系统管理员' },
  role: 'admin',
  permissions: [
    'risks:read',
    'identity:read',
    'cases:read',
    'policies:read',
    'policies:manage',
    'actions:read',
    'ingest:read',
    'notifications:read',
    'behavior-reports:read',
    'audit:read',
    'users:manage',
  ],
}

const limitedSession: Session = {
  user: { id: 'u-reviewer', name: '值班研判员' },
  role: 'reviewer',
  permissions: ['cases:read'],
}

function LocationProbe() {
  const loc = useLocation()
  return <div data-testid="location-probe">{loc.pathname + loc.search}</div>
}

afterEach(() => {
  cleanup()
})

describe('跨页使用引导', () => {
  it('按登录角色权限过滤可访问的引导步骤', () => {
    const adminSteps = resolveGuideSteps(adminSession)
    expect(adminSteps).toHaveLength(GUIDE_STEPS.length)
    expect(adminSteps.every((s) => s.accessible)).toBe(true)

    const limitedSteps = resolveGuideSteps(limitedSession)
    const accessibleIds = limitedSteps.filter((s) => s.accessible).map((s) => s.id)
    expect(accessibleIds).toEqual(['shared-access', 'shared-trace'])
    expect(limitedSteps.find((s) => s.id === 'sources')?.accessible).toBe(false)
    expect(limitedSteps.find((s) => s.id === 'policies')?.accessible).toBe(false)
  })

  it('点击顶栏按钮展示 7 步全流程抽屉并支持跳转', () => {
    render(
      <MemoryRouter initialEntries={['/overview']}>
        <OnboardingGuide session={adminSession} />
        <LocationProbe />
      </MemoryRouter>,
    )

    fireEvent.click(screen.getByTestId('onboarding-guide-button'))
    expect(screen.getByText('共享上网治理 · 使用引导')).toBeTruthy()
    expect(screen.getByTestId('onboarding-start-tour')).toBeTruthy()
    expect(screen.getByTestId('onboarding-step-card-sources')).toBeTruthy()
    expect(screen.getByTestId('onboarding-step-card-shared-trace')).toBeTruthy()
    expect(screen.getByTestId('onboarding-step-card-policies')).toBeTruthy()
    expect(screen.getByTestId('onboarding-step-card-notifications')).toBeTruthy()

    // 点击「从头开始跨页引导」应自动跳转至第 1 步路由 /settings/sources
    fireEvent.click(screen.getByTestId('onboarding-start-tour'))
    expect(screen.getByTestId('location-probe').textContent).toBe('/settings/sources')
  })
})
