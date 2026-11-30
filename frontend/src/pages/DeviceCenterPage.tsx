import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { lazy, Suspense } from 'react'
import { Tabs } from 'antd'
import { Navigate, useSearchParams } from 'react-router-dom'
import { deviceCenterTab } from '../shared/routing/returnTo'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import { AppLoadingState } from '../shared/ui'
import { useUrlState } from '../shared/ui/useUrlState'
import { DevicesPage } from './DevicesPage'
import { RouterObservationsPanel } from './RouterObservationsPanel'

const RouterSharingCandidates = lazy(() =>
  import('./RouterSharingCandidates').then((m) => ({ default: m.RouterSharingCandidates })),
)
const SharedDeviceProfiles = lazy(() =>
  import('./SharedDeviceProfiles').then((m) => ({ default: m.SharedDeviceProfiles })),
)

const legacyDiscoveryTabs = new Set(['discovery', 'iot', 'records'])

// 设备中心的每个子菜单是独立页面：终端列表与路由器各自展示。
// 路由器视图下提供单层切换：路由器台账、路由器核验与涉共享设备档案。
export function DeviceCenterPage() {
  const session = useSession()
  const canReadCases = can(session.data, 'cases:read')
  const [params] = useSearchParams()
  const [networkView, setNetworkView] = useUrlState(
    'network_view',
    'observations',
    canReadCases ? ['observations', 'candidates', 'profiles'] : ['observations'],
    [
      'router_sharing_page',
      'router_sharing_cursors',
      'shared_devices_page',
      'shared_devices_cursors',
    ],
  )
  const rawTab = params.get('tab') || ''
  if (legacyDiscoveryTabs.has(rawTab)) {
    return <Navigate replace to="/devices?tab=terminal" />
  }
  const tab = deviceCenterTab(params)
  const effectiveNetworkView = canReadCases ? networkView : 'observations'
  const networkTabItems = [
    { key: 'observations', label: '已发现路由器' },
    ...(canReadCases
      ? [
          { key: 'candidates', label: '疑似路由复核' },
          { key: 'profiles', label: '多设备关联档案' },
        ]
      : []),
  ]
  return (
    <main className="page device-center-page">
      {tab === 'network' ? (
        <section className="device-center-network">
          {networkTabItems.length > 1 && (
            <div className="page-tabs-row">
              <Tabs
                className="page-section-tabs"
                activeKey={effectiveNetworkView}
                onChange={setNetworkView}
                items={networkTabItems}
              />
            </div>
          )}
          {effectiveNetworkView === 'candidates' ? (
            <Suspense fallback={<AppLoadingState rows={6} />}>
              <RouterSharingCandidates />
            </Suspense>
          ) : effectiveNetworkView === 'profiles' ? (
            <Suspense fallback={<AppLoadingState rows={6} />}>
              <SharedDeviceProfiles />
            </Suspense>
          ) : (
            <RouterObservationsPanel />
          )}
        </section>
      ) : (
        <DevicesPage embedded />
      )}
    </main>
  )
}
