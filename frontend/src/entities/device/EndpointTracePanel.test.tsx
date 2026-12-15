import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactElement } from 'react'
import { afterEach, expect, it, vi } from 'vitest'
import { cleanup, render as baseRender, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { AssociationOverview, EndpointTracePanel } from './EndpointTracePanel'
function render(ui: ReactElement) {
  return baseRender(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      {ui}
    </QueryClientProvider>,
  )
}
vi.mock('../../shared/api/client', async (original) => ({
  ...(await original<typeof import('../../shared/api/client')>()),
  request: vi.fn(async () => ({ total: 1, as_of: '2026-10-12T12:00:00Z' })),
}))
const fixture = vi.hoisted(() => ({
  data: {
    items: [] as object[] | null,
    state: { complete: true, updating: false, as_of: '2026-10-12T12:00:00Z' },
  },
  refetch: vi.fn(),
}))
vi.mock('../../shared/api/queries', () => ({
  useEndpointObservations: () => ({
    data: fixture.data,
    isFetching: false,
    isError: false,
    refetch: fixture.refetch,
  }),
}))
afterEach(() => {
  cleanup()
  fixture.data.items = []
  fixture.data.state.complete = true
})
it('does not present incomplete coverage as zero observations', () => {
  fixture.data.state.complete = false
  render(
    <MemoryRouter>
      <EndpointTracePanel endpointId="test" />
    </MemoryRouter>,
  )
  expect(screen.getByText('历史记录同步中')).toBeInTheDocument()
  expect(screen.queryByText('所选条件没有观测记录')).not.toBeInTheDocument()
})
it('handles null arrays without crashing', () => {
  fixture.data.items = null
  render(
    <MemoryRouter>
      <EndpointTracePanel endpointId="test" />
    </MemoryRouter>,
  )
  expect(screen.getByText('所选条件没有观测记录')).toBeInTheDocument()
})
it('keeps retained observations after raw payload expiry and invents no interval', async () => {
  fixture.data.items = [
    {
      record_id: 'ip:1',
      kind: 'ip',
      value: '192.0.2.1',
      source: 'dhcp',
      observed_at: '2026-09-01T00:00:00Z',
      confidence: 0.9,
      event_id: 'retained-fact',
      evidence_state: 'outside_retention',
    },
  ]
  render(
    <MemoryRouter>
      <EndpointTracePanel endpointId="test" />
    </MemoryRouter>,
  )
  expect(await screen.findByText('192.0.2.1')).toBeInTheDocument()
  expect(screen.getByText('原始事件超出 7 天保留期')).toBeInTheDocument()
  expect(screen.queryByText(/会话起点/)).not.toBeInTheDocument()
})
it('distinguishes observation summaries from continuous occupancy', () => {
  render(<AssociationOverview />)
  expect(screen.getByText('关联概览整理中')).toBeInTheDocument()
  expect(screen.queryByText('0')).not.toBeInTheDocument()
})

it('隐藏观测 0 次并格式化深澜 VLAN 接入串', () => {
  render(
    <MemoryRouter>
      <AssociationOverview
        detail={{
          profile: {
            endpoint_id: 'mac:9c:47:82:fa:15:fa',
            summary: '',
            endpoint: {
              endpoint_id: 'mac:9c:47:82:fa:15:fa',
              entity_role: 'endpoint',
              identity_confidence: 1,
              registration_status: 'unregistered',
              ownership_class: 'unknown',
              merge_status: 'active',
              first_seen: '2026-12-01T00:00:00Z',
              last_seen: '2026-12-15T00:00:00Z',
            },
            accounts: [],
            sessions: [],
            ip_history: [],
            access_history: [],
          },
          associations: [
            {
              kind: 'account',
              value: '416100260049',
              source: 'ncu-srun4k',
              first_seen: '2026-12-10T01:32:28Z',
              last_seen: '2026-12-15T01:32:28Z',
              observation_count: 0,
              session_count: 1,
              confidence: 1,
            },
            {
              kind: 'access',
              value: 'slot=0;subslot=0;port=1;vlanid=3391;',
              source: 'ncu-srun4k',
              first_seen: '2026-11-30T05:58:26Z',
              last_seen: '2026-12-15T01:32:28Z',
              observation_count: 0,
              session_count: 1,
              confidence: 1,
            },
          ],
          state: { complete: true, updating: false, as_of: '2026-12-15T01:32:28Z' },
        }}
      />
    </MemoryRouter>,
  )
  expect(screen.queryByText('观测 0 次')).toBeNull()
  expect(screen.getAllByText('1 个会话').length).toBe(2)
  expect(screen.getByText('VLAN 3391 · slot=0 / subslot=0 / port=1')).toBeVisible()
})
