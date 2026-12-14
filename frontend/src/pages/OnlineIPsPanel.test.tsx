import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { OnlineIPsPanel } from './OnlineIPsPanel'
import type { OnlineIPListResponse } from '../shared/api/types'

const fixture = {
  data: undefined as OnlineIPListResponse | undefined,
  calls: vi.fn(),
  refresh: vi.fn(),
}

vi.mock('../shared/api/queries', () => ({
  useOnlineIPs: (query: unknown) => {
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
      <OnlineIPsPanel />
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
      total_ips: 34131,
      ipv4_ips: 19098,
      ipv6_ips: 15033,
      total_accounts: 14114,
      total_devices: 19075,
      confirmed: 4,
      suspected: 426,
      normal: 33701,
      exempt: 0,
    },
    facets: {
      brands: ['Apple', 'TP-Link'],
      device_types: ['router', 'mobile'],
    },
    items: [
      {
        ip: '10.1.1.10',
        ip_family: 'ipv4',
        account_id: '20260001',
        campus_id: 'ncu',
        mac: 'aa:bb:cc:dd:ee:01',
        vlan: '101',
        nas_ip: '172.16.0.1',
        endpoint_id: 'ep-1',
        device_type: 'router',
        brand: 'TP-Link',
        model: 'TL-XDR5480',
        os_family: 'OpenWrt',
        confidence_score: 0.95,
        risk_status: 'confirmed',
        risk_reason: '确认路由器共享',
        is_router: true,
        router_status: 'confirmed',
        router_brand: 'TP-Link',
        router_model: 'TL-XDR5480',
        shared_outcome: 'confirmed',
        started_at: '2026-12-14T06:50:00Z',
      },
      {
        ip: '2001:250:6c04::10',
        ip_family: 'ipv6',
        account_id: '20260001',
        campus_id: 'ncu',
        mac: 'aa:bb:cc:dd:ee:01',
        vlan: '101',
        nas_ip: '172.16.0.1',
        endpoint_id: 'ep-1',
        device_type: 'mobile',
        brand: 'Apple',
        os_family: 'iOS',
        confidence_score: 0.88,
        risk_status: 'normal',
        is_router: false,
        started_at: '2026-12-14T06:51:00Z',
      },
    ],
    page: { page: 1, limit: 20, total: 2, has_more: false },
  }
})

describe('OnlineIPsPanel', () => {
  it('默认平铺展示认证在线 IP（IPv4 与 IPv6 各自成行）并呈现风险胶囊与统计摘要', () => {
    renderPanel()

    expect(screen.getByRole('button', { name: /全部在线 IP/ })).toHaveTextContent('34,131')
    expect(screen.getByRole('button', { name: /确认共享/ })).toHaveTextContent('4')
    expect(screen.getByRole('button', { name: /疑似共享 \/ 路由/ })).toHaveTextContent('426')
    expect(screen.getByRole('link', { name: '10.1.1.10' })).toHaveAttribute(
      'href',
      expect.stringContaining('/ips/10.1.1.10'),
    )
    expect(screen.getByRole('link', { name: '2001:250:6c04::10' })).toHaveAttribute(
      'href',
      expect.stringContaining('/ips/2001%3A250%3A6c04%3A%3A10'),
    )
    expect(screen.getByText('确认路由器共享')).toBeVisible()
    expect(screen.getAllByRole('link', { name: '终端档案' }).length).toBe(2)
    expect(document.querySelector('.asset-result-total')).toHaveTextContent(
      '当前认证在线 34,131 个 IP（IPv4 19,098 · IPv6 15,033）· 14,114 个账号 · 19,075 台设备',
    )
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
        total_ips: 0,
        ipv4_ips: 0,
        ipv6_ips: 0,
        total_accounts: 0,
        total_devices: 0,
        confirmed: 0,
        suspected: 0,
        normal: 0,
        exempt: 0,
      },
      items: [],
      page: { page: 1, limit: 20, total: 0, has_more: false },
    }
    renderPanel()
    expect(screen.getByText('暂未接入认证在线数据')).toBeVisible()
  })

  it('过滤 unknown 占位文本，不向终端识别列透出原始占位值', () => {
    fixture.data = {
      ...fixture.data!,
      items: [
        {
          ip: '10.186.0.34',
          ip_family: 'ipv4',
          account_id: '092703',
          mac: '80:ae:54:88:c3:a6',
          endpoint_id: 'mac:80:ae:54:88:c3:a6',
          device_type: 'router',
          brand: 'unknown',
          model: 'unknown',
          os_family: 'unknown',
          device_name: 'unknown',
          confidence_score: 0.88,
          risk_status: 'confirmed',
          risk_reason: '确认路由器共享',
          is_router: true,
          router_brand: 'unknown',
        },
      ],
      page: { page: 1, limit: 20, total: 1, has_more: false },
    }
    renderPanel()
    expect(screen.queryByText(/unknown/i)).toBeNull()
    expect(screen.getByText('88%')).toBeVisible()
  })
})
