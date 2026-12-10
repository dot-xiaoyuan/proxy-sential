import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { App } from 'antd'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { PoliciesPage } from './PoliciesPage'
import type { Policy } from '../features/policies/api'

const samplePolicies: Policy[] = [
  {
    policy_id: 'ncu-shared-defer',
    name: '学生宿舍跨天错峰观察策略',
    enabled: true,
    priority: 10,
    mode: 'observe',
    record_only: true,
    trigger: 'shared_access',
    scope: {},
    exempt: {},
    limits: { total: null, mobile: null, pc: null, router: null, sessions: null },
    sustain_seconds: 300,
    window_seconds: 86400,
    recovery_seconds: 300,
    cooldown_seconds: 600,
    defer_observation_days: 2,
    execution_window: { start_minute: 23 * 60, end_minute: 7 * 60 },
    stages: [{ action: 'disconnect', connector_id: 'srun4k-dorm', after_seconds: 300, min_episodes: 1, duration_seconds: 0, rate_kbps: 0, template: '' }],
  },
]

const saveSpy = vi.fn(async (p: Policy, _creating: boolean) => p)

vi.mock('../features/policies/api', () => ({
  policiesAPI: {
    list: vi.fn(async () => ({ items: samplePolicies })),
    executions: vi.fn(async () => ({ items: [] })),
    fourKDirectory: vi.fn(async () => ({
      source: 'srun4k:dorm',
      products: [],
      groups: [],
      accounts: [],
      vlans: [],
      identity_sessions: 0,
      controls: 0,
    })),
    save: (p: Policy, creating: boolean) => saveSpy(p, creating),
    simulate: vi.fn(),
  },
}))

vi.mock('../shared/api/client', () => ({
  request: vi.fn(async () => ({ items: [] })),
}))

const mockSession = {
  data: { permissions: ['policies:read', 'policies:manage', 'actions:read', 'notifications:read'] },
}

const mockConnectors = {
  data: {
    items: [
      {
        connector_id: 'srun4k-dorm',
        name: '宿舍区 4K 网关',
        connector_type: 'srun4k',
        enabled: true,
        mode: 'active',
        action_mapping: { account_policy_v1: 'supported', 'account.disconnect': 'disconnect' },
      },
    ],
  },
}

vi.mock('../shared/api/queries', () => ({
  useSession: () => mockSession,
  useGlobalReadOnly: () => false,
  useActionConnectors: () => mockConnectors,
  useLicenseStatus: () => ({ data: { blocked: false, valid: true } }),
}))

afterEach(() => {
  cleanup()
  saveSpy.mockClear()
})

function renderPoliciesPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <MemoryRouter>
      <QueryClientProvider client={client}>
        <App>
          <PoliciesPage />
        </App>
      </QueryClientProvider>
    </MemoryRouter>,
  )
}

describe('PoliciesPage', () => {
  it('列表展示跨天延迟观察期与夜间错峰窗口标签', async () => {
    renderPoliciesPage()
    expect(await screen.findByText('学生宿舍跨天错峰观察策略')).toBeInTheDocument()
    expect(screen.getByText('延迟 2 天复验')).toBeInTheDocument()
    expect(screen.getByText('错峰 23:00–07:00')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /评分规则配置/ })).toBeInTheDocument()
  })

  it(
    '编辑策略时支持一键设置夜间错峰窗口并保留延迟观察期配置',
    async () => {
      renderPoliciesPage()
      const editText = await screen.findByText('编辑策略')
      fireEvent.click(editText.closest('button')!)

      await screen.findByText('编辑防代理策略')
      fireEvent.click(screen.getByText('下一步').closest('button')!)
      await waitFor(() =>
        expect(document.querySelectorAll('.policy-editor-step')[1]).toHaveClass('is-active'),
      )
      fireEvent.click(screen.getByText('下一步').closest('button')!)
      await waitFor(() =>
        expect(document.querySelectorAll('.policy-editor-step')[2]).toHaveClass('is-active'),
      )

      const presetText = await screen.findByText('夜间错峰（23:00–07:00）')
      fireEvent.click(presetText.closest('button')!)
      fireEvent.click(screen.getByText('保存设置').closest('button')!)

      await waitFor(() => expect(saveSpy).toHaveBeenCalledTimes(1))
      const saved = saveSpy.mock.calls[0][0]
      expect(saved.defer_observation_days).toBe(2)
      expect(saved.execution_window).toEqual({ start_minute: 1380, end_minute: 420 })
    },
    30_000,
  )
})
