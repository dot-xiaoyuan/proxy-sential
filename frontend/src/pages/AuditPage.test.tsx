import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { request } from '../shared/api/client'
import { formatAuditAction, formatAuditOutcome } from './auditLabels'
import { AuditPage } from './AuditPage'

vi.mock('../shared/api/client', () => ({
  request: vi.fn(),
  requestBlob: vi.fn(),
}))

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

function renderAuditPage(initialEntry = '/audit') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <AuditPage />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('AuditPage', () => {
  it('搜索框 300ms 防抖且请求期间保持挂载不失焦并保底展示旧数据', async () => {
    let resolveSearch: ((value: unknown) => void) | undefined
    vi.mocked(request).mockImplementation(async (path: string) => {
      const url = String(path)
      if (url.includes('q=admin')) {
        return new Promise((resolve) => {
          resolveSearch = resolve
        })
      }
      return {
        logs: [
          {
            audit_id: 'aud-1',
            created_at: '2026-12-11T08:00:00Z',
            actor: 'system',
            action: 'policy.update',
            target: 'policy-1',
            outcome: 'succeeded',
          },
        ],
        next_cursor: '',
      }
    })

    renderAuditPage()
    expect(await screen.findByText('policy-1')).toBeInTheDocument()
    expect(request).toHaveBeenCalledWith(
      expect.stringContaining('/audit-logs?'),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    )

    const initialCalls = vi.mocked(request).mock.calls.length
    const input = screen.getByPlaceholderText('搜索操作者、操作类型、对象或结果')
    input.focus()

    // 连续输入多个字符，在 300ms 防抖窗口内不应立即触发请求。
    fireEvent.change(input, { target: { value: 'a' } })
    fireEvent.change(input, { target: { value: 'ad' } })
    fireEvent.change(input, { target: { value: 'admin' } })
    expect(vi.mocked(request).mock.calls.length).toBe(initialCalls)

    // 等待防抖生效后仅合并为 1 次检索请求。
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 380))
    })
    await waitFor(() => expect(vi.mocked(request).mock.calls.length).toBe(initialCalls + 1))
    expect(vi.mocked(request).mock.lastCall?.[0]).toContain('q=admin')
    expect(vi.mocked(request).mock.lastCall?.[1]).toEqual(
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    )

    // 检索请求未返回期间，搜索框保持挂载且保留上次结果（不闪骨架屏、不卸载失焦）。
    expect(screen.getByPlaceholderText('搜索操作者、操作类型、对象或结果')).toBe(input)
    expect(screen.getByText('policy-1')).toBeInTheDocument()

    resolveSearch?.({
      logs: [
        {
          audit_id: 'aud-2',
          created_at: '2026-12-11T08:05:00Z',
          actor: 'admin',
          action: 'policy.update',
          target: 'policy-admin',
          outcome: 'succeeded',
        },
      ],
      next_cursor: '',
    })
    expect(await screen.findByText('policy-admin')).toBeInTheDocument()
  })

  it('将 API Token 签发和同步哈希结果渲染为易读中文描述', async () => {
    vi.mocked(request).mockResolvedValueOnce({
      logs: [
        {
          audit_id: 'aud-tok-1',
          created_at: '2026-12-15T06:23:08Z',
          actor: '系统管理员 (admin)',
          action: 'api_token.create',
          target: 'tok_7e5d3c5c7c5d6a91',
          outcome: 'name=n8n;scopes=open-api:read',
        },
        {
          audit_id: 'aud-cat-1',
          created_at: '2026-12-15T02:58:15Z',
          actor: 'identity-bridge',
          action: 'integration.identity_bridge.catalog',
          target: 'ncu-legacy-4k',
          outcome: 'completed:80cac8bf05f958f4f46307d80ac8b531',
        },
      ],
      next_cursor: '',
    })

    renderAuditPage()
    expect(await screen.findByText('系统管理员 (admin)')).toBeInTheDocument()
    expect(screen.getByText('凭证「n8n」（开放查询 API）')).toBeInTheDocument()
    expect(screen.getByText('已签发')).toBeInTheDocument()
    expect(screen.getByText('身份同步服务')).toBeInTheDocument()
    expect(screen.getByText('同步 4K 身份目录')).toBeInTheDocument()
    expect(screen.getByText('已完成')).toBeInTheDocument()
  })

  it('正确映射白名单、黑名单、异常配置、特征库与结果码并支持失败重试', async () => {
    expect(formatAuditAction('policy.whitelist.create').label).toBe('白名单管理')
    expect(formatAuditAction('policy.blacklist.create').label).toBe('黑名单管理')
    expect(formatAuditAction('behavior_anomaly.config').label).toBe('更新异常检测配置')
    expect(formatAuditAction('device-fingerprint-library.update').label).toBe('更新设备特征库')
    expect(formatAuditAction('shared_access.review.conclude').label).toBe('保存共享复核结论')
    expect(formatAuditOutcome('findings:12').label).toBe('发现 12 条异常')
    expect(formatAuditOutcome('false_positive').label).toBe('已忽略')
    expect(formatAuditOutcome('updated:v2026.12').label).toBe('已更新（v2026.12）')
    expect(formatAuditOutcome('{"entry_id":"wl-1"}').label).toBe('已生效')

    vi.mocked(request)
      .mockRejectedValueOnce(new Error('操作日志查询超时或暂不可用，请稍后重试'))
      .mockResolvedValueOnce({
        logs: [
          {
            audit_id: 'aud-retry-1',
            created_at: '2026-12-16T03:10:32Z',
            actor: 'admin',
            action: 'policy.whitelist.create',
            target: 'wl-1',
            outcome: '{"entry_id":"wl-1"}',
          },
        ],
        next_cursor: '',
      })

    renderAuditPage()
    expect(await screen.findByText('操作日志读取失败')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: '重 试' }))
    expect(await screen.findByText('白名单管理')).toBeInTheDocument()
    expect(screen.getByText('已生效')).toBeInTheDocument()
  })
})
