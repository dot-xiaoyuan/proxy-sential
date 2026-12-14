import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { Navigate, useSearchParams } from 'react-router-dom'
import { deviceCenterTab } from '../shared/routing/returnTo'
import { DevicesPage } from './DevicesPage'
import { OnlineIPsPanel } from './OnlineIPsPanel'
import { RouterObservationsPanel } from './RouterObservationsPanel'

const legacyDiscoveryTabs = new Set(['discovery', 'iot', 'records'])

function shouldRenderInventoryMode(params: URLSearchParams): boolean {
  const mode = params.get('terminal_view')
  if (mode === 'inventory') return true
  if (mode === 'ips' || mode === 'accounts') return false
  // 兼容从共享/案件/详情页按精确条件或历史窗口直达原终端台账的深链。
  return Boolean(
    params.get('view') ||
      params.get('window') ||
      params.get('search_type') ||
      params.get('confidence_level') ||
      params.get('os_family') ||
      params.get('ecosystem') ||
      params.get('auth_online'),
  )
}

// 资产台账默认以「认证在线 IP」为主表（?tab=terminal），保留全部终端检索与路由器台账（?tab=network）。
export function DeviceCenterPage() {
  const [params] = useSearchParams()
  const rawTab = params.get('tab') || ''
  if (legacyDiscoveryTabs.has(rawTab)) {
    return <Navigate replace to="/devices?tab=terminal" />
  }
  const tab = deviceCenterTab(params)
  const legacyNetworkView = params.get('network_view')
  if (tab === 'network' && (legacyNetworkView === 'candidates' || legacyNetworkView === 'profiles')) {
    const next = new URLSearchParams(params)
    next.delete('network_view')
    if (legacyNetworkView === 'candidates' && !next.has('router_has_auth_binding')) {
      next.set('router_has_auth_binding', 'true')
    }
    return <Navigate replace to={`/devices?${next.toString()}`} />
  }
  const showInventory = tab === 'terminal' && shouldRenderInventoryMode(params)
  return (
    <main className="page device-center-page">
      {tab === 'network' ? (
        <section className="device-center-network" data-guide="devices-network">
          <RouterObservationsPanel />
        </section>
      ) : showInventory ? (
        <DevicesPage embedded />
      ) : (
        <OnlineIPsPanel />
      )}
    </main>
  )
}
