import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { App } from 'antd'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { OpenApiPage } from './OpenApiPage'
import type { APITokenRecord, OpenIPRouterStatusResponse } from '../shared/api/types'

const sampleToken: APITokenRecord = {
  token_id: 'tok_test_1',
  name: '校内网管只读查询',
  description: '查询 IP 是否使用路由器',
  token_prefix: 'ps_live_11223344...',
  scopes: ['open-api:read', 'mcp:read'],
  status: 'active',
  created_by: 'admin',
  created_at: '2026-12-15T02:00:00Z',
}

const sampleIPResponse: OpenIPRouterStatusResponse = {
  query: { ip: '10.133.3.149', days: 7 },
  as_of: '2026-12-15T04:15:00Z',
  router_verdict: 'confirmed',
  shared_proxy_verdict: 'none',
  verdict_scope: 'current',
  summary: '当前在线且已确认使用 TP-Link TL-XDR3010 路由器（当前绑定账号 416100260049）',
  current: {
    online: true,
    ip: '10.133.3.149',
    ip_family: 'ipv4',
    account_id: '416100260049',
    mac: '9c:47:82:fa:15:fa',
    router_verdict: 'confirmed',
    shared_proxy_verdict: 'none',
    is_router: true,
    brand: 'TP-Link',
    model: 'TL-XDR3010',
    confidence: 88,
    evidence_summary: ['命中路由器协议指纹与 OUI 特征'],
  },
  history: {
    window_days: 7,
    router_verdict: 'confirmed',
    shared_proxy_verdict: 'none',
    record_count: 1,
    records: [],
  },
}

const mocks = vi.hoisted(() => ({
  tokens: [] as APITokenRecord[],
  createApiToken: vi.fn(),
  revokeApiToken: vi.fn(),
  deleteApiToken: vi.fn(),
  openRouterStatusByIP: vi.fn(),
  openRouterStatusByAccount: vi.fn(),
}))

vi.mock('../shared/api/client', () => ({
  api: {
    session: vi.fn(async () => ({
      user: { id: 'admin', name: '系统管理员' },
      role: 'admin',
      permissions: ['users:manage', 'risks:read', 'identity:read'],
    })),
    apiTokens: vi.fn(async () => ({ items: mocks.tokens })),
    createApiToken: vi.fn(async (payload: unknown) => mocks.createApiToken(payload)),
    revokeApiToken: vi.fn(async (id: string) => mocks.revokeApiToken(id)),
    deleteApiToken: vi.fn(async (id: string) => mocks.deleteApiToken(id)),
    openRouterStatusByIP: vi.fn(async (ip: string, days: number) =>
      mocks.openRouterStatusByIP(ip, days),
    ),
    openRouterStatusByAccount: vi.fn(async (account: string, days: number) =>
      mocks.openRouterStatusByAccount(account, days),
    ),
  },
}))

afterEach(() => {
  mocks.tokens = []
  vi.clearAllMocks()
  cleanup()
})

function renderOpenApiPage() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <App>
        <OpenApiPage />
      </App>
    </QueryClientProvider>,
  )
}

describe('OpenApiPage', () => {
  it('展示 API Token 列表并支持在线试查 IP 路由器状态与查看 MCP 配置', async () => {
    mocks.tokens = [sampleToken]
    mocks.openRouterStatusByIP.mockResolvedValue(sampleIPResponse)
    const user = userEvent.setup()

    renderOpenApiPage()

    expect(await screen.findByText('校内网管只读查询')).toBeInTheDocument()
    expect(screen.getByText('ps_live_11223344...')).toBeInTheDocument()

    // 切换到「开放查询 API 与在线试查」并试查真实 IP
    await user.click(screen.getByText('开放查询 API 与在线试查'))
    const input = await screen.findByPlaceholderText('输入 IP，例如 10.133.3.149')
    await user.type(input, '10.133.3.149')
    await user.click(screen.getByRole('button', { name: /立即试查/ }))

    await waitFor(() => {
      expect(mocks.openRouterStatusByIP).toHaveBeenCalledWith('10.133.3.149', 7)
    })
    const matches = await screen.findAllByText(/已确认使用 TP-Link TL-XDR3010 路由器/)
    expect(matches.length).toBeGreaterThanOrEqual(1)

    // 切换到「MCP 服务接入」确认展示 Streamable HTTP 地址与工具列表
    await user.click(screen.getByText('MCP 服务接入'))
    const mcpEndpoints = await screen.findAllByText(/\/api\/v1\/mcp/)
    expect(mcpEndpoints.length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText('check_ip_router_status')).toBeInTheDocument()
  })
})
