import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { App } from 'antd'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { request } from '../../shared/api/client'
import {
  SharedScoringConfigDrawer,
  type SharedScoringConfig,
} from './SharedScoringConfigDrawer'

const mockState = vi.hoisted(() => ({
  permissions: ['policies:read', 'policies:manage', 'risks:read'] as string[],
}))

vi.mock('../../shared/api/client', () => ({
  request: vi.fn(),
}))

vi.mock('../../shared/api/queries', () => ({
  useSession: () => ({ data: { permissions: mockState.permissions } }),
}))

const baseConfig: SharedScoringConfig = {
  version: 2,
  updated_at: '2026-12-10T08:00:00Z',
  updated_by: 'admin',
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
      description: '不同初始 TTL 与跳数路径',
    },
    {
      key: 'tls_stack',
      label: 'TLS 指纹特征',
      category: 'protocol',
      enabled: true,
      weight: 30,
      default_weight: 30,
      min_weight: 0,
      max_weight: 100,
      description: '多套 TLS 握手指纹',
    },
    {
      key: 'tcp_stack',
      label: 'TCP 协议栈特征',
      category: 'protocol',
      enabled: true,
      weight: 30,
      default_weight: 30,
      min_weight: 0,
      max_weight: 100,
      description: '多套 TCP SYN 协议栈参数',
    },
    {
      key: 'ua_os',
      label: '操作系统 UA 特征',
      category: 'protocol',
      enabled: true,
      weight: 30,
      default_weight: 30,
      min_weight: 0,
      max_weight: 100,
      description: '多种操作系统 User-Agent',
    },
    {
      key: 'dhcp_stack',
      label: 'DHCP 协议栈特征',
      category: 'protocol',
      enabled: true,
      weight: 25,
      default_weight: 25,
      min_weight: 0,
      max_weight: 100,
      description: '多种 DHCP 请求指纹',
    },
    {
      key: 'router_identity',
      label: '路由器画像佐证',
      category: 'device',
      enabled: true,
      weight: 30,
      default_weight: 30,
      min_weight: 0,
      max_weight: 100,
      description: '路由器角色识别或直连认证',
    },
    {
      key: 'ieee1905_association',
      label: 'EasyMesh/1905 关联',
      category: 'device',
      enabled: true,
      weight: 90,
      default_weight: 90,
      min_weight: 0,
      max_weight: 100,
      description: '组网协议关联下挂终端',
    },
  ],
}

function renderDrawer(onClose = vi.fn()) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <App>
        <SharedScoringConfigDrawer open onClose={onClose} />
      </App>
    </QueryClientProvider>,
  )
  return { onClose, client }
}

beforeEach(() => {
  mockState.permissions = ['policies:read', 'policies:manage', 'risks:read']
  vi.clearAllMocks()
  vi.mocked(request).mockImplementation(async (path, init) => {
    if (path === '/shared-access/scoring-config' && (!init?.method || init.method === 'GET')) {
      return baseConfig
    }
    if (path === '/shared-access/scoring-config' && init?.method === 'PUT') {
      const parsed = JSON.parse(String(init.body)) as {
        signals: { key: string; enabled: boolean; weight: number }[]
      }
      const patchMap = new Map(parsed.signals.map((item) => [item.key, item]))
      return {
        ...baseConfig,
        version: baseConfig.version + 1,
        signals: baseConfig.signals.map((sig) => {
          const patch = patchMap.get(sig.key)
          return patch ? { ...sig, enabled: patch.enabled, weight: patch.weight } : sig
        }),
      }
    }
    if (path === '/shared-access/scoring-config/reset' && init?.method === 'POST') {
      return { ...baseConfig, version: baseConfig.version + 2 }
    }
    return {}
  })
})

afterEach(() => {
  cleanup()
})

describe('SharedScoringConfigDrawer', () => {
  it('展示 7 项评分来源并支持开关、改分与保存生效', async () => {
    const onClose = vi.fn()
    renderDrawer(onClose)

    expect(await screen.findByText('TTL 跳数特征')).toBeInTheDocument()
    expect(screen.getByText('TLS 指纹特征')).toBeInTheDocument()
    expect(screen.getByText('TCP 协议栈特征')).toBeInTheDocument()
    expect(screen.getByText('操作系统 UA 特征')).toBeInTheDocument()
    expect(screen.getByText('DHCP 协议栈特征')).toBeInTheDocument()
    expect(screen.getByText('路由器画像佐证')).toBeInTheDocument()
    expect(screen.getByText('EasyMesh/1905 关联')).toBeInTheDocument()

    const saveBtn = screen.getByRole('button', { name: /保存生效/ })
    expect(saveBtn).toBeDisabled()

    // 关闭 TTL 跳数特征，并将 TLS 指纹特征分值调低为 15
    fireEvent.click(screen.getByRole('switch', { name: 'TTL 跳数特征开关' }))
    const tlsInput = screen.getByRole('spinbutton', { name: 'TLS 指纹特征分值' })
    fireEvent.change(tlsInput, { target: { value: '15' } })

    expect(saveBtn).not.toBeDisabled()
    fireEvent.click(saveBtn)

    await waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        '/shared-access/scoring-config',
        expect.objectContaining({
          method: 'PUT',
        }),
      ),
    )

    const putCall = vi
      .mocked(request)
      .mock.calls.find(([url, init]) => url === '/shared-access/scoring-config' && init?.method === 'PUT')
    const sent = JSON.parse(String(putCall?.[1]?.body)) as {
      signals: { key: string; enabled: boolean; weight: number }[]
    }
    expect(sent.signals.find((s) => s.key === 'ttl_path')).toEqual({
      key: 'ttl_path',
      enabled: false,
      weight: 35,
    })
    expect(sent.signals.find((s) => s.key === 'tls_stack')).toEqual({
      key: 'tls_stack',
      enabled: true,
      weight: 15,
    })
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1))
  })

  it('支持确认恢复默认评分规则', async () => {
    renderDrawer()
    await screen.findByText('TTL 跳数特征')

    fireEvent.click(screen.getByRole('button', { name: /恢复默认/ }))
    fireEvent.click(await screen.findByRole('button', { name: '确认恢复' }))

    await waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        '/shared-access/scoring-config/reset',
        expect.objectContaining({ method: 'POST' }),
      ),
    )
  })

  it('只读角色仅可查看，不可编辑保存或重置', async () => {
    mockState.permissions = ['policies:read', 'risks:read']
    renderDrawer()

    expect(
      await screen.findByText('当前角色仅支持查看评分规则，需策略管理权限才能修改或恢复默认。'),
    ).toBeInTheDocument()
    expect(await screen.findByText('TTL 跳数特征')).toBeInTheDocument()
    expect(screen.getByRole('switch', { name: 'TTL 跳数特征开关' })).toBeDisabled()
    expect(screen.getByRole('spinbutton', { name: 'TTL 跳数特征分值' })).toBeDisabled()
    expect(screen.getByRole('button', { name: /恢复默认/ })).toBeDisabled()
    expect(screen.getByRole('button', { name: /保存生效/ })).toBeDisabled()
  })
})
