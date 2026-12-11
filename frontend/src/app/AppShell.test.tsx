import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { AppShell } from './AppShell'

const mockState = {
  session: {
    data: undefined as unknown,
    isLoading: false,
    isError: false,
  },
  license: {
    data: undefined as unknown,
    isLoading: false,
  },
}

const useLicenseStatusSpy = vi.fn((_enabled?: boolean) => mockState.license)

vi.mock('../shared/api/queries', () => ({
  useSession: () => mockState.session,
  useLicenseStatus: (enabled?: boolean) => useLicenseStatusSpy(enabled),
  useLogout: () => ({ mutate: vi.fn(), isPending: false }),
}))

vi.mock('../pages/LoginPage', () => ({
  LoginPage: () => <div>MOCK_LOGIN_PAGE</div>,
}))

vi.mock('../features/guide/OnboardingGuide', () => ({
  OnboardingGuide: () => null,
}))

vi.mock('../shared/ui/OperationTaskProgress', () => ({
  OperationTaskProgress: () => null,
}))

afterEach(() => {
  cleanup()
  useLicenseStatusSpy.mockClear()
})

describe('AppShell 会话与授权加载守卫', () => {
  it('会话已过期且残留旧缓存数据时应立即回退登录页，不陷入检查授权死循环', () => {
    mockState.session = {
      data: {
        user: { id: 'admin', name: '系统管理员' },
        role: 'admin',
        permissions: ['cases:read', 'risks:read'],
      },
      isLoading: false,
      isError: true,
    }
    mockState.license = {
      data: undefined,
      isLoading: true,
    }

    render(
      <MemoryRouter initialEntries={['/shared-access']}>
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/shared-access" element={<div>SHARED_ACCESS_VIEW</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    )

    expect(screen.getByText('MOCK_LOGIN_PAGE')).toBeTruthy()
    expect(screen.queryByText('正在检查授权状态…')).toBeNull()
    expect(useLicenseStatusSpy).toHaveBeenCalledWith(false)
  })

  it('会话有效时即使授权接口仍在后台加载，也不阻断业务页面渲染', () => {
    mockState.session = {
      data: {
        user: { id: 'admin', name: '系统管理员' },
        role: 'admin',
        permissions: ['cases:read', 'risks:read'],
      },
      isLoading: false,
      isError: false,
    }
    mockState.license = {
      data: undefined,
      isLoading: true,
    }

    render(
      <MemoryRouter initialEntries={['/shared-access']}>
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/shared-access" element={<div>SHARED_ACCESS_VIEW</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    )

    expect(screen.getByText('SHARED_ACCESS_VIEW')).toBeTruthy()
    expect(screen.queryByText('正在检查授权状态…')).toBeNull()
    expect(useLicenseStatusSpy).toHaveBeenCalledWith(true)
  })
})
