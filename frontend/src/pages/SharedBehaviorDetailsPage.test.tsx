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
})
