import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { DeviceCenterPage } from './DeviceCenterPage'

vi.mock('../shared/api/queries', () => ({
  useSession: () => ({ data: { permissions: ['identity:read', 'cases:read'] } }),
}))
vi.mock('./DevicesPage', () => ({
  DevicesPage: () => <div data-testid="inventory-panel">全部终端检索</div>,
}))
vi.mock('./OnlineAccountsPanel', () => ({
  OnlineAccountsPanel: () => <div data-testid="online-accounts-panel">认证在线账号</div>,
}))
vi.mock('./RouterObservationsPanel', () => ({
  RouterObservationsPanel: () => <div data-testid="network-panel">路由器列表</div>,
}))

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/devices" element={<DeviceCenterPage />} />
      </Routes>
    </MemoryRouter>,
  )

describe('设备中心子菜单页面', () => {
  it('默认展示认证在线账号主表，不再出现标签页', () => {
    renderAt('/devices?tab=terminal')
    expect(screen.getByTestId('online-accounts-panel')).toBeVisible()
    expect(screen.queryByRole('tab')).toBeNull()
  })
  it('显式切换全部终端检索或携带历史窗口深链时进入原终端台账', () => {
    renderAt('/devices?tab=terminal&terminal_view=inventory')
    expect(screen.getByTestId('inventory-panel')).toBeVisible()
  })
  it('路由器独立展示且不再出现重复标签页', () => {
    renderAt('/devices?tab=network')
    expect(screen.getByTestId('network-panel')).toBeVisible()
    expect(screen.queryByRole('tab')).toBeNull()
  })
  it('旧的多Tab路由器参数自动收口到单一路由器列表', () => {
    renderAt('/devices?tab=network&network_view=candidates')
    expect(screen.getByTestId('network-panel')).toBeVisible()
    expect(screen.queryByRole('tab')).toBeNull()
  })
  it('旧的 IP 流量观察参数回退到在线账号与终端主视图', () => {
    renderAt('/devices?tab=ip&ip=10.157.2.191')
    expect(screen.getByTestId('online-accounts-panel')).toBeVisible()
  })
  it('旧的发现设备参数自动重定向到在线账号与终端主视图', () => {
    for (const tab of ['discovery', 'iot', 'records']) {
      const { unmount } = renderAt(`/devices?tab=${tab}`)
      expect(screen.getByTestId('online-accounts-panel')).toBeVisible()
      unmount()
    }
  })
})
