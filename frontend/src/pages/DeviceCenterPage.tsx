import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { Navigate, useSearchParams } from 'react-router-dom'
import { deviceCenterTab } from '../shared/routing/returnTo'
import { DevicesPage } from './DevicesPage'
import { RouterObservationsPanel } from './RouterObservationsPanel'

const legacyDiscoveryTabs = new Set(['discovery', 'iot', 'records'])

// 资产台账只保留两个唯一主表：终端列表（?tab=terminal）与路由器台账（?tab=network），不再嵌套或并列重复表。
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
  return (
    <main className="page device-center-page">
      {tab === 'network' ? (
        <section className="device-center-network" data-guide="devices-network">
          <RouterObservationsPanel />
        </section>
      ) : (
        <DevicesPage embedded />
      )}
    </main>
  )
}
