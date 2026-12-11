import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { SharedBehaviorDetailsPage } from './SharedBehaviorDetailsPage'
import { request } from '../shared/api/client'

vi.mock('../shared/api/client', () => ({ request: vi.fn() }))
vi.mock('../shared/api/queries', () => ({
  useSession: () => ({ data: { permissions: ['cases:read', 'policies:read', 'actions:read'] } }),
}))

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('共享上网详情页', () => {
  it('feature_samples 含空特征族时正常渲染且不崩溃', async () => {
    vi.mocked(request).mockImplementation(async (path) => {
      if (String(path).startsWith('/shared-access/observations/')) {
        return {
          current: true,
          observation_id: 'shared-behavior-null-family',
          sensor_id: 'anti-proxy-219',
          ip: '10.100.111.74',
          endpoint_id: 'mac:18:f2:2c:13:5a:8c',
          status: 'candidate',
          confidence: 59,
          signal_groups: ['tls_stack', 'ttl_path'],
          reasons: ['协议差异仅供复核，缺少当前窗口的多终端接入证据'],
          conflicts: [],
          coverage_state: 'verified',
          rule_version: 'shared-behavior/v15',
          first_seen: '2026-12-08T01:50:00Z',
          last_seen: '2026-12-08T01:59:30Z',
          window_start: '2026-12-08T01:50:00Z',
          window_end: '2026-12-08T02:00:00Z',
          router: {
            assessment_id: 'router-1',
            brand: 'TP-Link',
            model: 'TL-WR886N',
            role: 'router',
            status: 'candidate',
            confidence: 35,
          },
          score_components: [
            { signal: 'ttl_path', score: 35, explanation: '同一方向反复共现不同初始 TTL 簇' },
          ],
          // 模拟老数据中空的 device_model 序列化为 null 的场景
          feature_samples: {
            device_model: null,
            ttl_path: {
              'initial=128,hops=1,observed=127': { count: 3, buckets: [1, 2] },
            },
          },
          event_ids: ['evt-1'],
          known_device_count: 1,
          known_devices: [
            {
              identity_id: 'mac:18:f2:2c:13:5a:8c',
              brand: 'TP-Link',
              model: 'TL-WR886N',
              device_type: 'router',
              observations: 1,
              first_seen: '2026-12-08T02:03:00Z',
              last_seen: '2026-12-08T02:03:00Z',
            },
          ],
          device_lower_bound: 0,
          history: [],
        }
      }
      return { items: [] }
    })

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/shared-access/observations/shared-behavior-null-family']}>
          <Routes>
            <Route
              path="/shared-access/observations/:observationId"
              element={<SharedBehaviorDetailsPage />}
            />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('共享上网详情：10.100.111.74')).toBeInTheDocument()
    expect(screen.getByText(/initial=128,hops=1,observed=127/)).toBeInTheDocument()
  })

  it('从当前在线进入旧快照(live=1)时自动无缝跳转到最新在线记录', async () => {
    vi.mocked(request).mockImplementation(async (path) => {
      const url = String(path)
      if (url === '/shared-access/observations/obs-old') {
        return {
          current: false,
          latest_active_observation_id: 'obs-latest',
          observation_id: 'obs-old',
          sensor_id: 'anti-proxy-184',
          ip: '210.35.150.93',
          status: 'confirmed',
          confidence: 95,
          signal_groups: ['router_identity', 'ttl_path'],
          reasons: [],
          conflicts: [],
          coverage_state: 'verified',
          rule_version: 'shared-behavior/v15',
          first_seen: '2026-12-10T07:40:00Z',
          last_seen: '2026-12-10T07:50:00Z',
          window_start: '2026-12-10T07:40:00Z',
          window_end: '2026-12-10T07:50:00Z',
          router: {},
          score_components: [],
          feature_samples: {},
          event_ids: [],
          known_device_count: 0,
          known_devices: [],
          history: [],
        }
      }
      if (url === '/shared-access/observations/obs-latest') {
        return {
          current: true,
          observation_id: 'obs-latest',
          sensor_id: 'anti-proxy-184',
          ip: '210.35.150.93',
          status: 'confirmed',
          confidence: 95,
          signal_groups: ['router_identity', 'ttl_path'],
          reasons: [],
          conflicts: [],
          coverage_state: 'verified',
          rule_version: 'shared-behavior/v15',
          first_seen: '2026-12-10T07:45:00Z',
          last_seen: '2026-12-10T07:55:00Z',
          window_start: '2026-12-10T07:45:00Z',
          window_end: '2026-12-10T07:55:00Z',
          router: {},
          score_components: [],
          feature_samples: {},
          event_ids: [],
          known_device_count: 0,
          known_devices: [],
          history: [],
        }
      }
      return { items: [] }
    })

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/shared-access/observations/obs-old?live=1']}>
          <Routes>
            <Route
              path="/shared-access/observations/:observationId"
              element={<SharedBehaviorDetailsPage />}
            />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('共享上网详情：210.35.150.93')).toBeInTheDocument()
    expect(screen.queryByText(/当前状态已下线/)).not.toBeInTheDocument()
    expect(request).toHaveBeenCalledWith(
      '/shared-access/observations/obs-latest',
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    )
    // 详情页与时间线共享同一缓存键并跳过二次详情拉取，每个 observationId 仅请求一次。
    const latestDetailCalls = vi
      .mocked(request)
      .mock.calls.filter(([path]) => path === '/shared-access/observations/obs-latest')
    expect(latestDetailCalls).toHaveLength(1)
  })

  it('非 live 入口查看旧快照时提示已有最新在线记录，无最新在线时提示监测窗口已结束', async () => {
    vi.mocked(request).mockImplementation(async (path) => {
      const url = String(path)
      if (url === '/shared-access/observations/obs-with-latest') {
        return {
          current: false,
          latest_active_observation_id: 'obs-latest',
          observation_id: 'obs-with-latest',
          sensor_id: 'anti-proxy-184',
          ip: '210.35.150.93',
          status: 'confirmed',
          confidence: 95,
          signal_groups: ['router_identity'],
          reasons: [],
          conflicts: [],
          coverage_state: 'verified',
          rule_version: 'shared-behavior/v15',
          first_seen: '2026-12-10T07:40:00Z',
          last_seen: '2026-12-10T07:50:00Z',
          window_start: '2026-12-10T07:40:00Z',
          window_end: '2026-12-10T07:50:00Z',
          router: {},
          score_components: [],
          feature_samples: {},
          event_ids: [],
          known_device_count: 0,
          known_devices: [],
          history: [],
        }
      }
      if (url === '/shared-access/observations/obs-ended') {
        return {
          current: false,
          observation_id: 'obs-ended',
          sensor_id: 'anti-proxy-184',
          ip: '210.35.150.99',
          status: 'confirmed',
          confidence: 95,
          signal_groups: ['router_identity'],
          reasons: [],
          conflicts: [],
          coverage_state: 'verified',
          rule_version: 'shared-behavior/v15',
          first_seen: '2026-12-10T06:00:00Z',
          last_seen: '2026-12-10T06:10:00Z',
          window_start: '2026-12-10T06:00:00Z',
          window_end: '2026-12-10T06:10:00Z',
          router: {},
          score_components: [],
          feature_samples: {},
          event_ids: [],
          known_device_count: 0,
          known_devices: [],
          history: [],
        }
      }
      return { items: [] }
    })

    const client1 = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const { unmount } = render(
      <QueryClientProvider client={client1}>
        <MemoryRouter initialEntries={['/shared-access/observations/obs-with-latest']}>
          <Routes>
            <Route
              path="/shared-access/observations/:observationId"
              element={<SharedBehaviorDetailsPage />}
            />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(
      await screen.findByText('当前查看的是历史快照，该地址目前仍在线共享'),
    ).toBeInTheDocument()
    const latestLink = screen.getByRole('link', { name: '查看最新在线记录' })
    expect(latestLink).toHaveAttribute('href', '/shared-access/observations/obs-latest?live=1')
    unmount()

    const client2 = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client2}>
        <MemoryRouter initialEntries={['/shared-access/observations/obs-ended']}>
          <Routes>
            <Route
              path="/shared-access/observations/:observationId"
              element={<SharedBehaviorDetailsPage />}
            />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('该条共享监测窗口已结束（历史留档）')).toBeInTheDocument()
    expect(screen.queryByText(/当前状态已下线/)).not.toBeInTheDocument()
  })
})
