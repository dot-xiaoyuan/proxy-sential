import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { App } from 'antd'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { LicensePage } from './LicensePage'
import type { LicenseStatus } from '../shared/api/types'

const baseStatus: LicenseStatus = {
  enforced: true,
  valid: true,
  blocked: false,
  state: 'valid',
  project: 'srun-dpi',
  machine_id: '03000200-0400-0500-0006-000700080009',
  machine_id_source: 'dmi_product_uuid',
  algorithm: 'rsa',
  license_type: 'prod',
  issued_at: '2026-12-01T00:00:00Z',
  expires_at: '2027-12-01T23:59:59Z',
  permanent: false,
  days_remaining: 359,
  warning: false,
  warning_days: 15,
  qr_url:
    'https://applink.dingtalk.com/page/link?url=https%3A%2F%2Flicense.srun.com%3Fproject%3Dsrun-dpi%26machine_id%3D03000200-0400-0500-0006-000700080009',
  online_check_enabled: true,
  online_status: 'ok',
  activated_at: '2026-12-01T00:10:00Z',
  activated_by: 'admin',
  clock_status: 'ok',
  checked_at: '2026-12-07T05:30:00Z',
}

const mocks = vi.hoisted(() => ({
  current: null as LicenseStatus | null,
  session: null as { user: { id: string; name: string }; role: string; permissions: string[] } | null,
  activate: vi.fn(),
  sync: vi.fn(),
}))

vi.mock('../shared/api/client', () => ({
  api: {
    session: vi.fn(
      async () =>
        mocks.session ?? {
          user: { id: 'admin', name: '系统管理员' },
          role: 'admin',
          permissions: ['users:manage'],
        },
    ),
    licenseStatus: vi.fn(async () => mocks.current ?? baseStatus),
    activateLicense: vi.fn(async (code: string) => mocks.activate(code)),
    syncLicenseOnline: vi.fn(async () => mocks.sync()),
  },
}))

afterEach(() => {
  mocks.session = null
  cleanup()
})

function renderLicensePage() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <App>
        <LicensePage />
      </App>
    </QueryClientProvider>,
  )
}

describe('LicensePage', () => {
  it('展示设备机器码与当前授权状态，并支持激活永久授权', async () => {
    mocks.current = baseStatus
    mocks.activate.mockImplementation(async () => {
      const next: LicenseStatus = {
        ...baseStatus,
        permanent: true,
        expires_at: undefined,
        days_remaining: null,
      }
      mocks.current = next
      return next
    })

    renderLicensePage()

    expect(await screen.findByText('srun-dpi')).toBeInTheDocument()
    expect(screen.getByText('03000200-0400-0500-0006-000700080009')).toBeInTheDocument()
    expect(screen.getByText('授权有效')).toBeInTheDocument()

    const user = userEvent.setup({ delay: null })
    const textarea = screen.getByLabelText('授权码')
    await user.type(textarea, 'MOCK-RSA-LICENSE-CODE')
    await user.click(screen.getByRole('button', { name: /立即激活/ }))

    await waitFor(() => {
      expect(mocks.activate).toHaveBeenCalledWith('MOCK-RSA-LICENSE-CODE')
      expect(screen.getByText('永久有效')).toBeInTheDocument()
    })
  })

  it('只读角色可查看授权摘要，隐藏写入激活与同步操作', async () => {
    mocks.current = baseStatus
    mocks.session = {
      user: { id: 'viewer', name: '只读值班员' },
      role: 'viewer',
      permissions: ['risks:read'],
    }

    renderLicensePage()

    expect(await screen.findByText('srun-dpi')).toBeInTheDocument()
    expect(screen.getByText('只读查看')).toBeInTheDocument()
    expect(screen.getByText('仅系统管理员可执行授权激活或在线同步')).toBeInTheDocument()
    expect(screen.queryByLabelText('授权码')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /立即激活/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /在线同步授权/ })).not.toBeInTheDocument()
  })
})
