import { render, screen, waitFor, cleanup, fireEvent } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { SharedPolicyRecords, sharedReason } from './SharedPolicyRecords'
import { sharedDecisionFixture } from '../mocks/sharedPolicyRecords'
import { request } from '../shared/api/client'

vi.mock('../shared/api/client', () => ({ request: vi.fn() }))
vi.mock('../shared/api/queries', () => ({
  useSession: () => ({ data: { permissions: ['cases:read', 'policies:read', 'actions:read'] } }),
}))

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

function setup(url = '/actions?tab=decisions') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[url]}>
        <SharedPolicyRecords />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('共享策略打击记录', () => {
  it('无效 URL 时间显示校验提示且不发送查询', () => {
    setup('/actions?tab=decisions&decision_from=invalid-date')
    expect(screen.getByText('请填写有效时间，且结束时间晚于开始时间')).toBeInTheDocument()
    expect(request).not.toHaveBeenCalled()
  })

  it('默认查询策略命中并展示时间线抽屉，始终没有执行入口', async () => {
    vi.mocked(request).mockImplementation(async (path) => {
      const url = String(path)
      if (url.startsWith('/policy-decisions?')) {
        return { items: [sharedDecisionFixture], next_cursor: '' }
      }
      if (url.startsWith('/shared-access/observations/')) {
        return {
          observation_id: sharedDecisionFixture.observation_id,
          ip: sharedDecisionFixture.ip,
          account_id: sharedDecisionFixture.account_id,
          status: 'confirmed',
          confidence: 0.95,
          signal_groups: ['router_identity'],
          reasons: [],
          conflicts: [],
          coverage_state: 'verified',
          first_seen: '2026-11-11T08:40:00Z',
          last_seen: '2026-11-11T09:00:00Z',
          window_start: '2026-11-11T08:40:00Z',
          window_end: '2026-11-11T09:00:00Z',
          rule_version: 'v2',
          event_ids: [],
          score_components: [],
          feature_samples: {},
          known_device_count: 2,
          known_devices: [
            {
              identity_id: 'dev-1',
              brand: 'Apple',
              model: 'iPhone 15',
              os_family: 'iOS',
              device_type: '手机',
              observations: 5,
              first_seen: '2026-11-11T08:40:00Z',
              last_seen: '2026-11-11T09:00:00Z',
            },
          ],
        }
      }
      return { items: [] }
    })
    setup()
    expect(await screen.findByText('campus-student-001')).toBeInTheDocument()
    expect(screen.getByText('仅记录，未执行')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /确认执行|下线|撤销/ })).toBeNull()
    expect(
      vi.mocked(request).mock.calls.every(([url]) => !String(url).includes('include_processing')),
    ).toBe(true)

    fireEvent.click(screen.getByRole('button', { name: '查看时间线' }))
    expect(await screen.findByText('共享与打击时间线')).toBeInTheDocument()
    expect(await screen.findByText('Apple iPhone 15')).toBeInTheDocument()
    expect(screen.getByText('技术明细（供开发/排障展开）')).toBeInTheDocument()
    await waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        expect.stringContaining('result=matched'),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    )
  })

  it('旧弱证据记录清晰标示为旧规则记录且不显示已执行', async () => {
    vi.mocked(request).mockResolvedValue({
      items: [
        {
          ...sharedDecisionFixture,
          evidence_review_status: 'insufficient_evidence',
          evidence_review_reason: 'strong_anchor_missing',
        },
      ],
      next_cursor: '',
    })
    setup()
    expect(await screen.findByText('旧规则记录')).toBeInTheDocument()
    expect(screen.getByText('证据不足，未执行')).toBeInTheDocument()
  })

  it('关联观察可按 observation_id 筛选且保留中文原因翻译', async () => {
    vi.mocked(request).mockResolvedValue({ items: [], next_cursor: '' })
    setup('/actions?tab=decisions&decision_result=insufficient&observation_id=raw-proof')
    expect(await screen.findByText(/当前筛选下暂无记录/)).toBeInTheDocument()
    await waitFor(() =>
      expect(
        vi
          .mocked(request)
          .mock.calls.some(
            ([path]) =>
              String(path).startsWith('/policy-decisions?') &&
              String(path).includes('observation_id=raw-proof'),
          ),
      ).toBe(true),
    )
    expect(sharedReason('capture_interval_incomplete:handshake-sidecar')).toContain(
      '采集时间段覆盖不足',
    )
  })

  it('大表计数不可用时仍按记录游标翻页', async () => {
    vi.mocked(request).mockImplementation(async (path) => {
      const url = String(path)
      if (!url.startsWith('/policy-decisions?')) throw new Error('不应请求全量计数或页码定位')
      if (url.includes('cursor=next-record'))
        return {
          items: [
            {
              ...sharedDecisionFixture,
              decision_id: 'second-decision',
              account_id: 'second-account',
            },
          ],
          next_cursor: '',
          snapshot: '2026-11-11T09:00:00Z',
        }
      return {
        items: [sharedDecisionFixture],
        next_cursor: 'next-record',
        snapshot: '2026-11-11T09:00:00Z',
      }
    })
    setup()
    expect(await screen.findByText('campus-student-001')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: '下一页' }))
    expect(await screen.findByText('second-account')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: '上一页' }))
    expect(await screen.findByText('campus-student-001')).toBeInTheDocument()
  })
})
