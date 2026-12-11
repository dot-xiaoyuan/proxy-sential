import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { App } from 'antd'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { request } from '../shared/api/client'
import { fullPolicyDemoBehavior, sharedBehavior } from '../mocks/sharedAccess'
import { SharedAccessPage } from './SharedAccessPage'

vi.mock('../shared/api/client', () => ({
  request: vi.fn(),
  requestBlob: vi.fn(),
}))

vi.mock('../shared/api/queries', () => ({
  useSession: () => ({
    data: {
      permissions: [
        'cases:read',
        'policies:read',
        'policies:manage',
        'actions:read',
        'identity:read',
        'behavior-reports:read',
      ],
    },
  }),
  useGlobalReadOnly: () => false,
}))

const extraDevicesBehavior = {
  ...sharedBehavior,
  observation_id: 'obs-multi-devices',
  ip: '10.133.9.20',
  account_id: '2024090020',
  confidence: 72,
  status: 'likely' as const,
  known_device_count: 4,
  device_lower_bound: 4,
  known_devices: [
    {
      identity_id: 'd1',
      brand: 'Honor',
      model: 'MAA-AN00',
      os_family: 'Android',
      device_type: 'phone',
      observations: 11,
      first_seen: '2026-12-10T01:00:00Z',
      last_seen: '2026-12-10T02:00:00Z',
    },
    {
      identity_id: 'd2',
      brand: 'vivo',
      model: 'V2454DA',
      os_family: 'Android',
      device_type: 'phone',
      observations: 7,
      first_seen: '2026-12-10T01:05:00Z',
      last_seen: '2026-12-10T02:01:00Z',
    },
    {
      identity_id: 'd3',
      brand: 'Apple',
      model: 'iPhone 15',
      os_family: 'iOS',
      device_type: 'phone',
      observations: 5,
      first_seen: '2026-12-10T01:10:00Z',
      last_seen: '2026-12-10T02:02:00Z',
    },
    {
      identity_id: 'd4',
      brand: 'Lenovo',
      model: 'ThinkPad X1',
      os_family: 'Windows',
      device_type: 'laptop',
      observations: 3,
      first_seen: '2026-12-10T01:12:00Z',
      last_seen: '2026-12-10T02:03:00Z',
    },
  ],
}

function renderSharedAccessPage(initialEntry = '/shared-access') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <QueryClientProvider client={client}>
        <App>
          <SharedAccessPage />
        </App>
      </QueryClientProvider>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(request).mockImplementation(async (path) => {
    const url = String(path)
    if (url.startsWith('/shared-access/observations/summary')) {
      const isToday = url.includes('window=today')
      return {
        as_of: '2026-12-10T02:10:00Z',
        outlets: isToday ? 86 : 12,
        confirmed: isToday ? 14 : 4,
        pending_review: isToday ? 22 : 5,
        router: isToday ? 9 : 3,
        router_pending: 1,
        exempt: 1,
      }
    }
    if (url.startsWith('/shared-access/observations?')) {
      return {
        items: [fullPolicyDemoBehavior, extraDevicesBehavior],
        page: {
          limit: 20,
          page: 1,
          total: 10000,
          total_capped: true,
          has_more: true,
          next_cursor: null,
        },
      }
    }
    if (url === '/shared-access/scoring-config') {
      return {
        version: 1,
        signals: [
          {
            key: 'ttl_path',
            label: 'TTL 跳数特征',
            category: 'protocol',
            enabled: true,
            weight: 35,
            default_weight: 35,
            min_weight: 0,
            max_weight: 100,
            description: 'TTL 路径差异',
          },
        ],
      }
    }
    return { items: [] }
  })
})

afterEach(() => {
  cleanup()
})

describe('SharedAccessPage', () => {
  it('使用统一数字页码分页、封顶总数展示、15 分钟实时汇总与终端直达链接', async () => {
    renderSharedAccessPage()

    expect(await screen.findByText('当前在线（15 分钟）')).toBeInTheDocument()
    expect(screen.getByText(/今日累计 86/)).toBeInTheDocument()
    expect(screen.queryByText(/活跃出口|共享出口|认证出口|强锚点|本页观测对象/)).not.toBeInTheDocument()
    expect(screen.getAllByText('共 10,000+ 条').length).toBeGreaterThanOrEqual(2)
    expect(request).toHaveBeenCalledWith(
      expect.stringContaining('sort=confidence_desc'),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    )
    expect(request).toHaveBeenCalledWith('/shared-access/observations/summary?window=15m', expect.anything())
    expect(request).toHaveBeenCalledWith('/shared-access/observations/summary?window=today', expect.anything())

    // 直接展示具体设备芯片与 +1 台 Popover，并提供直达终端档案链接
    expect(screen.getByText('荣耀 MAA-AN00')).toBeInTheDocument()
    expect(screen.getByText('vivo V2454DA')).toBeInTheDocument()
    expect(screen.getByText('+1 台')).toBeInTheDocument()
    const deviceLinks = screen.getAllByRole('link', { name: '查看终端档案' })
    expect(deviceLinks[0]).toHaveAttribute('href', expect.stringMatching(/^\/devices\//))

    // 点击手动刷新按钮触发列表与汇总重查
    const callsBeforeRefresh = vi.mocked(request).mock.calls.length
    fireEvent.click(screen.getByRole('button', { name: /刷新/ }))
    await waitFor(() =>
      expect(vi.mocked(request).mock.calls.length).toBeGreaterThan(callsBeforeRefresh),
    )

    // 点击第 3 页触发 page=3 请求
    fireEvent.click(screen.getByTitle('3'))
    await waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        expect.stringContaining('page=3'),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    )
  })

  it('支持共享评分表头排序、与顶部排序选择器同步并在历史视图开放，同时兼容旧 sort=confidence', async () => {
    renderSharedAccessPage('/shared-access?behavior_view=history&sort=confidence')

    await waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        expect.stringMatching(/view=history.*sort=confidence_desc|sort=confidence_desc.*view=history/),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    )

    // 历史视图仍可看到排序选择器，且当前同步为评分从高到低
    expect(screen.getByRole('combobox', { name: '排序方式' })).toBeInTheDocument()

    // 点击表头“共享置信度”切换排序：从 descend 切为 ascend -> confidence_asc
    const sortHeaders = await screen.findAllByText('共享置信度')
    fireEvent.click(sortHeaders[0])
    await waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        expect.stringContaining('sort=confidence_asc'),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    )

    // 再次点击表头回到默认排序 -> last_seen
    fireEvent.click((await screen.findAllByText('共享置信度'))[0])
    await waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        expect.stringContaining('sort=last_seen'),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    )
  })

  it('可从操作区打开共享评分规则配置抽屉', async () => {
    renderSharedAccessPage()
    const btn = await screen.findByRole('button', { name: /评分规则配置/ })
    fireEvent.click(btn)

    expect(await screen.findByText('共享评分规则配置')).toBeInTheDocument()
    expect(await screen.findByText('TTL 跳数特征')).toBeInTheDocument()
  })

  it('当前在线列表详情链接携带 live=1，且时段钻取态显式标识并支持一键返回当前在线', async () => {
    const { unmount } = renderSharedAccessPage('/shared-access')
    const detailLinks = await screen.findAllByRole('link', { name: '详情' })
    expect(detailLinks[0]).toHaveAttribute(
      'href',
      expect.stringMatching(/^\/shared-access\/observations\/.*&live=1$/),
    )
    unmount()

    renderSharedAccessPage(
      '/shared-access?from=2026-12-10T01:00:00Z&to=2026-12-10T02:00:00Z&outcome=outlets',
    )
    expect(await screen.findByText('时段共享上网排查')).toBeInTheDocument()
    expect(screen.getByText('时段钻取')).toBeInTheDocument()

    const periodLinks = await screen.findAllByRole('link', { name: '详情' })
    expect(periodLinks[0].getAttribute('href')).not.toContain('live=1')

    fireEvent.click(screen.getByRole('button', { name: '返回当前在线' }))
    await waitFor(() =>
      expect(screen.getByText('实时共享上网监测与处置')).toBeInTheDocument(),
    )
  })
})
