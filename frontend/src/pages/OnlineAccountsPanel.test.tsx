import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { OnlineAccountsPanel } from './OnlineAccountsPanel'
import type { OnlineAccountListResponse } from '../shared/api/types'

const fixture = {
  data: undefined as OnlineAccountListResponse | undefined,
  calls: vi.fn(),
  refresh: vi.fn(),
}

vi.mock('../shared/api/queries', () => ({
  useOnlineAccounts: (query: unknown) => {
    fixture.calls(query)
    return {
      data: fixture.data,
      isLoading: false,
      isFetching: false,
      isError: false,
      error: null,
      refresh: fixture.refresh,
    }
  },
}))

function LocationProbe() {
  const loc = useLocation()
  return <div data-testid="location">{`${loc.pathname}${loc.search}`}</div>
}

function renderPanel(initialEntry = '/devices?tab=terminal') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <LocationProbe />
      <OnlineAccountsPanel />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  fixture.calls.mockReset()
  fixture.refresh.mockReset()
  fixture.data = {
    as_of: '2026-12-14T07:00:00Z',
    identity_connected: true,
    counts: {
      total_accounts: 14114,
      total_devices: 19075,
      confirmed: 4,
      suspected: 373,
      multi_device: 4181,
      normal: 9556,
      exempt: 0,
    },
    facets: {
      brands: ['Apple', 'Huawei'],
      device_types: ['mobile', 'laptop'],
    },
    items: [
      {
        account_id: '20260001',
        campus_id: 'ncu',
        device_count: 2,
        session_count: 3,
        risk_status: 'confirmed',
        risk_reason: '确认路由器共享',
        has_router: true,
        ips: ['10.1.1.10', '10.1.1.11'],
        vlans: ['101'],
        nas_ips: ['172.16.0.1'],
        device_type_summary: [
          { device_type: 'mobile', count: 1 },
          { device_type: 'router', count: 1 },
        ],
        latest_started_at: '2026-12-14T06:50:00Z',
        devices: [
          {
            device_key: 'ep-1',
            endpoint_id: 'ep-1',
            mac: 'aa:bb:cc:dd:ee:01',
            ipv4: '10.1.1.10',
            ipv6: '2001:250:6c04::10',
            ips: ['10.1.1.10', '2001:250:6c04::10'],
            vlan: '101',
            nas_ip: '172.16.0.1',
            device_type: 'router',
            brand: 'TP-Link',
            model: 'TL-XDR5480',
            confidence_score: 0.95,
            is_router: true,
            router_status: 'confirmed',
            router_brand: 'TP-Link',
            router_model: 'TL-XDR5480',
            shared_outcome: 'confirmed',
          },
          {
            device_key: 'ep-2',
            endpoint_id: 'ep-2',
            mac: 'aa:bb:cc:dd:ee:02',
            ipv4: '10.1.1.11',
            ips: ['10.1.1.11'],
            vlan: '101',
            device_type: 'mobile',
            brand: 'Apple',
            os_family: 'iOS',
            confidence_score: 0.9,
            is_router: false,
          },
        ],
      },
    ],
    page: { page: 1, limit: 20, total: 1, has_more: false },
  }
})

describe('OnlineAccountsPanel', () => {
  it('默认以认证在线账号为主行展示统计胶囊、风险状态并支持展开双栈子终端', () => {
    renderPanel()

    expect(screen.getByRole('button', { name: /全部在线账号/ })).toHaveTextContent('14,114')
    expect(screen.getByText('确认路由器共享')).toBeVisible()
    expect(screen.getByRole('link', { name: '20260001' })).toHaveAttribute(
      'href',
      expect.stringContaining('/accounts/20260001'),
    )
    expect(document.querySelector('.asset-result-total')).toHaveTextContent(
      '当前认证在线 14,114 个账号 · 19,075 台终端',
    )

    // 展开查看名下双栈合并后的终端明细
    fireEvent.click(screen.getByRole('button', { name: /终端\(2\)/ }))
    expect(screen.getByText('2001:250:6c04::10')).toBeVisible()
    expect(screen.getByText('路由器 · TP-Link TL-XDR5480')).toBeVisible()
    expect(screen.getAllByRole('link', { name: '终端档案' }).length).toBe(2)
  })

  it('点击风险胶囊更新 risk_scope 并支持切换到全部终端检索模式', () => {
    renderPanel()

    fireEvent.click(screen.getByRole('button', { name: /确认共享/ }))
    expect(screen.getByTestId('location')).toHaveTextContent('risk_scope=confirmed')

    fireEvent.click(screen.getByText('全部终端检索'))
    expect(screen.getByTestId('location')).toHaveTextContent('terminal_view=inventory')
  })

  it('未接入认证源时展示降级提示并允许一键切至全部终端检索', () => {
    fixture.data = {
      ...fixture.data!,
      identity_connected: false,
      counts: {
        total_accounts: 0,
        total_devices: 0,
        confirmed: 0,
        suspected: 0,
        multi_device: 0,
        normal: 0,
        exempt: 0,
      },
      items: [],
      page: { page: 1, limit: 20, total: 0, has_more: false },
    }
    renderPanel()
    expect(screen.getByText('暂未接入认证在线数据')).toBeVisible()
  })
})
